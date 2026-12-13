from __future__ import annotations

import importlib.util
import json
import struct
from contextlib import asynccontextmanager
from pathlib import Path


class FakeStreamableHttpClient:
    async def __aenter__(self):
        return ("read-stream", "write-stream", None)

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeAsyncClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeClientSession:
    def __init__(self, read_stream, write_stream):
        self.read_stream = read_stream
        self.write_stream = write_stream

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def initialize(self):
        return None

    async def call_tool(self, name, arguments):
        return {"name": name, "arguments": arguments}


@asynccontextmanager
async def async_context(value):
    yield value


def load_module(script_path: str | Path, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, Path(script_path))
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FakeTextContent:
    def __init__(self, text: str) -> None:
        self.text = text


class FakeCallToolResult:
    def __init__(self, payload: dict[str, object]) -> None:
        self.content = [FakeTextContent(json.dumps(payload))]


def py_eval_payload(payload: object) -> FakeCallToolResult:
    return FakeCallToolResult(
        {
            "result": json.dumps(payload),
            "stdout": "",
            "stderr": "",
        }
    )


def build_elf_import_fixture(jump_name: bytes, global_name: bytes):
    """Minimal shared object with two external function relocations and one PLT section."""
    section_names = b"\0.shstrtab\0.dynstr\0.dynsym\0.rela.plt\0.plt\0"
    strings = b"\0" + jump_name + b"\0" + global_name + b"\0"
    symbol = struct.Struct("<IBBHQQ")
    symbols = bytes(symbol.size) + symbol.pack(1, 0x12, 0, 0, 0, 0) + symbol.pack(len(jump_name) + 2, 0x12, 0, 0, 0, 0)
    rela = struct.pack("<QQqQQq", 0x9000, (1 << 32) | 7, 0, 0x9008, (2 << 32) | 6, 0)
    contents = [b"", section_names, strings, symbols, rela, bytes(16)]
    section_count, section_size, header_size = len(contents), 64, 64
    data = bytearray(header_size + section_count * section_size)
    offsets = []
    specs = [
        ("", 0, 0, 0, 0),
        (".shstrtab", 3, 0, 0, 0),
        (".dynstr", 3, 0, 0, 0),
        (".dynsym", 11, 0, 2, 24),
        (".rela.plt", 4, 0, 3, 24),
        (".plt", 1, 0x8000, 0, 0),
    ]
    for index, (content, (name, kind, address, link, entry_size)) in enumerate(zip(contents, specs)):
        offset = len(data)
        offsets.append(offset)
        data.extend(content)
        struct.pack_into(
            "<IIQQQQIIQQ",
            data,
            header_size + index * section_size,
            section_names.index(name.encode() + b"\0"),
            kind,
            0,
            address,
            offset,
            len(content),
            link,
            0,
            1,
            entry_size,
        )
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        data,
        0,
        b"\x7fELF\x02\x01\x01" + bytes(9),
        3,
        62,
        1,
        0,
        0,
        header_size,
        0,
        header_size,
        0,
        0,
        section_size,
        section_count,
        1,
    )
    return data, offsets
