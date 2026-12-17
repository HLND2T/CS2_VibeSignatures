#!/usr/bin/env python3
"""Locate snapshot networking records from signatures and current engine2 instructions."""

import json
from pathlib import Path

import yaml

from ida_analyze_util import (
    parse_mcp_result,
    preprocess_gen_func_sig_via_mcp,
    preprocess_gen_struct_offset_sig_via_mcp,
    write_func_yaml,
    write_struct_offset_yaml,
)

# Seed only the search patterns when the runner has no previous artifact.
REFERENCE_DIR = Path(__file__).resolve().parents[1] / "bin_artifacts" / "14201b" / "engine"
SEND = "CServerSideClientBase_SendSnapshot_Job"
DELETE = "CFrameSnapshotManager_DeleteFrameSnapshot"
ACK = "CServerSideClientBase_ProcessBaselineAck_Internal"
FUNCTIONS = (SEND, DELETE, ACK)
LOOKUPS = ("CFrameSnapshotManager_GetPackedEntity", "CDeltaEntityCache_FindDeltaBits")
SERVER_CLASS = "PackedEntity_m_pServerClass"
SERIALIZER = "ServerClass_m_flattenedSerializer"
POINTER_SIZE = 8
LOOKUP_ENTRY_BYTES = 14

# Sizes describe the fields, not necessarily the width of the locating instruction.
MEMBERS = {
    "CServerSideClientBase_m_pBaseline": POINTER_SIZE,
    "CServerSideClientBase_m_nBaselineUpdateTick": 4,
    "CServerSideClientBase_m_BaselinesSent": 2048,
    "SendSnapshotJob_m_pFrame": POINTER_SIZE,
    "CFrameSnapshot_m_nTickCount": 4,
    "CFrameSnapshot_m_pEntityBlocks": 16 * POINTER_SIZE,
    "CFrameSnapshot_m_nNumEntities": 4,
    "PackedEntity_m_pChangeFrameList": POINTER_SIZE,
    "PackedEntity_m_nRefCount": 4,
    "PackedEntity_m_pSerializedEntity": POINTER_SIZE,
    SERIALIZER: 16,
}


def _signature(name, output, old_yaml_map):
    previous = (old_yaml_map or {}).get(output)
    source = Path(previous) if previous and Path(previous).is_file() else REFERENCE_DIR / Path(output).name
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid reference for {name}")
    if name in MEMBERS:
        if f"{data.get('struct_name')}_{data.get('member_name')}" != name:
            raise ValueError(f"wrong member in {source}")
        pattern = data.get("offset_sig")
        displacement = int(str(data.get("offset_sig_disp", 0)), 0)
    else:
        if data.get("func_name") != name:
            raise ValueError(f"wrong function in {source}")
        pattern = data.get("func_sig")
        displacement = 0
    if not isinstance(pattern, str) or not 0 <= displacement < len(pattern.split()):
        raise ValueError(f"missing or invalid signature for {name}")
    return pattern, displacement


async def _match_sites(session, signatures):
    patterns = [pattern for pattern, _ in signatures.values()]
    result = parse_mcp_result(await session.call_tool("find_bytes", {"patterns": patterns, "limit": 2}))
    if not isinstance(result, list) or len(result) != len(patterns):
        raise ValueError("incomplete snapshot signature search")
    sites = {}
    for (name, (pattern, displacement)), row in zip(signatures.items(), result, strict=True):
        if not isinstance(row, dict):
            raise ValueError(f"invalid signature search result for {name}")
        matches = row.get("matches") or []
        if row.get("pattern") != pattern or len(matches) != 1 or row.get("n", 1) != 1:
            raise ValueError(f"{name} needs one exact match, got {matches}")
        sites[name] = int(matches[0], 0) + displacement
    if len(set(sites.values())) != len(sites):
        raise ValueError("snapshot targets share a site")
    return sites


async def _decode_offsets(session, sites, functions, platform):
    # Validate related sites together. The Windows delete entry can dispatch
    # a separate release worker, while Linux performs the release inline.
    owners = {
        "SendSnapshotJob_m_pFrame": SEND,
        "CServerSideClientBase_m_pBaseline": ACK,
        "CServerSideClientBase_m_nBaselineUpdateTick": ACK,
        "CFrameSnapshot_m_nTickCount": ACK,
        "PackedEntity_m_pChangeFrameList": "PackedEntity_m_pSerializedEntity",
        "PackedEntity_m_nRefCount": "CFrameSnapshot_m_nNumEntities",
    }
    if platform == "windows":
        owners["CServerSideClientBase_m_BaselinesSent"] = ACK
        owners["CFrameSnapshot_m_pEntityBlocks"] = "CFrameSnapshot_m_nNumEntities"
    else:
        owners["CFrameSnapshot_m_nNumEntities"] = DELETE
        if LOOKUPS[0] in functions:
            owners["CFrameSnapshot_m_pEntityBlocks"] = LOOKUPS[0]

    code = f"""
import ida_bytes, ida_funcs, ida_ua, idautils, idc, json
sites = {sites!r}
functions = {functions!r}
owners = {owners!r}
starts = {{}}
offsets = {{}}
for name, ea in sites.items():
    func = ida_funcs.get_func(ea)
    if not func or not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        raise ValueError("Not an instruction in a function: " + name)
    starts[name] = func.start_ea
    if name in functions:
        if func.start_ea != ea or not list(idautils.CodeRefsTo(ea, False)):
            raise ValueError("Unconfirmed function entry: " + name)
        if name in {LOOKUPS!r}:
            if func.end_ea - ea < {LOOKUP_ENTRY_BYTES}:
                raise ValueError("Short lookup function: " + name)
            for inner in range(ea + 1, ea + {LOOKUP_ENTRY_BYTES}):
                for ref in idautils.CodeRefsTo(inner, False):
                    if not ea <= ref < func.end_ea:
                        raise ValueError("External reference into lookup entry: " + name)
        continue
    insn = idautils.DecodeInstruction(ea)
    memory = [op for op in insn.ops if op.type == ida_ua.o_displ]
    if len(memory) != 1 or memory[0].addr <= 0:
        raise ValueError("Invalid member access: " + name)
    offsets[name] = memory[0].addr

for name, owner in owners.items():
    if starts[name] != starts[owner]:
        raise ValueError("Unexpected containing function: " + name)

# The preceding load must read a pointer at [packed] and supply the base
# register for the serializer read. There is no displacement byte to sign.
ea = sites[{SERIALIZER!r}]
prev = ida_bytes.prev_head(ea, starts[{SERIALIZER!r}])
load = idautils.DecodeInstruction(prev)
read = idautils.DecodeInstruction(ea)
if not (load and prev + load.size == ea and idc.print_insn_mnem(prev) == 'mov'
        and load.Op1.type == ida_ua.o_reg and load.Op2.type == ida_ua.o_phrase
        and load.Op2.dtype == ida_ua.dt_qword and read.Op2.type == ida_ua.o_displ
        and read.Op2.phrase == load.Op1.reg):
    raise ValueError("Unverified PackedEntity server class load")
result = json.dumps(offsets)
"""
    reply = parse_mcp_result(await session.call_tool("py_eval", {"code": code}))
    if not isinstance(reply, dict) or not reply.get("result"):
        raise ValueError(f"snapshot instruction verification failed: {reply}")
    offsets = json.loads(reply["result"])
    _validate_layout(offsets)
    return offsets


def _validate_layout(offsets):
    if not isinstance(offsets, dict) or offsets.keys() != MEMBERS.keys():
        raise ValueError("incomplete snapshot member evidence")
    # Wildcarded operands can still match after a layout change. Reject
    # incompatible field extents, including the verified leading pointer.
    fields = {"PackedEntity": [(0, POINTER_SIZE, SERVER_CLASS)]}
    for name, size in MEMBERS.items():
        start = offsets[name]
        if not isinstance(start, int) or start <= 0:
            raise ValueError(f"invalid displacement for {name}")
        struct = name.split("_", 1)[0]
        ranges = fields.setdefault(struct, [])
        for left, right, other in ranges:
            if start < right and left < start + size:
                raise ValueError(f"{name} overlaps {other}")
        ranges.append((start, start + size, name))


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    outputs = {Path(path).name.removesuffix(f".{platform}.yaml"): path for path in expected_outputs}
    functions = list(FUNCTIONS)
    for name in LOOKUPS:
        if name in outputs:
            prior = (old_yaml_map or {}).get(outputs[name])
            if platform == "linux" or (prior and Path(prior).is_file()):
                functions.append(name)
    try:
        if SERVER_CLASS not in outputs:
            raise ValueError(f"missing output for {SERVER_CLASS}")
        signatures = {name: _signature(name, outputs[name], old_yaml_map) for name in (*functions, *MEMBERS)}
        sites = await _match_sites(session, signatures)
        offsets = await _decode_offsets(session, sites, functions, platform)
    except (KeyError, OSError, TypeError, ValueError, yaml.YAMLError) as exc:
        if debug:
            print(f"    Preprocess: {skill_name} ({platform}): {exc}")
        return False

    records = []
    for name in functions:
        payload = await preprocess_gen_func_sig_via_mcp(session, sites[name], image_base, debug=debug)
        if not payload:
            return False
        records.append((write_func_yaml, outputs[name], {"func_name": name, **payload}))

    for name, size in MEMBERS.items():
        struct, member = name.split("_", 1)
        payload = await preprocess_gen_struct_offset_sig_via_mcp(
            session, struct, member, offsets[name], sites[name], image_base, size=size, debug=debug
        )
        if not payload:
            return False
        records.append((write_struct_offset_yaml, outputs[name], payload))

    server_class = {
        "struct_name": "PackedEntity",
        "member_name": "m_pServerClass",
        "offset": "0x0",
        "size": POINTER_SIZE,
    }
    records.append((write_struct_offset_yaml, outputs[SERVER_CLASS], server_class))
    for writer, path, payload in records:
        writer(path, payload)
    return True
