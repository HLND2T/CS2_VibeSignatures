import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as N
from unittest.mock import Mock, patch

from ida_preprocessor_test_support import build_elf_import_fixture, load_module, py_eval_payload


SCRIPT = Path(__file__).resolve().parents[1] / "ida_preprocessor_scripts/find-CBaseGameStats_Driver.py"
FATAL = b"_Z28Assert_ConditionFailed_FatalRK34_AssertCompileTimeConstantStruct_t"
FATAL_FORMAT = FATAL + b"PKcz"
TABLE, SLOT = 0x1000, 21
START, ENTRY, END = 0x2000, 0x2020, 0x2100
CALL = ENTRY - 5
PLT, GOT = 0x8000, 0x9000


class TestGameStatsDriverRepair(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.finder = load_module(SCRIPT, "game_stats_driver")
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.binary = Path(directory.name, "libclient.so")
        self.database = self.binary.with_suffix(".so.i64")
        self.database.write_bytes(b"IDB")
        self.owner = N(start_ea=START, end_ea=END)
        self.funcs = N(
            get_func=lambda ea: self.owner if ea == ENTRY else None,
            set_func_end=Mock(return_value=True),
            add_func=Mock(side_effect=self.add_func),
            set_noret_insn=Mock(),
        )
        self.idc = N(
            prev_head=lambda ea, start: CALL,
            print_insn_mnem=lambda ea: "call",
            o_near=7,
            get_operand_type=lambda ea, index: self.idc.o_near,
            get_operand_value=lambda ea, index: PLT,
            get_name=lambda ea: "sub_8000",
        )

    def add_func(self, start, end):
        self.owner = N(start_ea=start, end_ea=end)
        return True

    async def repair(self, symbol=FATAL_FORMAT, *, stale=False):
        data, _ = build_elf_import_fixture(symbol, b"OtherFunction")
        self.binary.write_bytes(data)
        digest = bytes(16) if stale else hashlib.md5(data).digest()
        # The GOT still points at the lazy resolver. No IDB xrefs identify the import.
        pointers = {TABLE + (2 + SLOT) * 8: ENTRY, GOT: PLT - 16}
        features = N(CF_JUMP=1, CF_STOP=2, CF_CALL=4)

        def decode(insn, ea):
            # Tagged PLT entry: mov r11d, tag followed by jmp [rip + disp32].
            if ea == PLT:
                insn.get_canon_feature = lambda: 0
            elif ea == PLT + 6:
                insn.get_canon_feature = lambda: features.CF_JUMP | features.CF_STOP
                insn.ops = [N(type=2, addr=GOT)]
            else:
                return 0
            return 6

        modules = {
            "ida_idaapi": N(BADADDR=-1),
            "ida_name": N(get_name_ea=lambda base, name: TABLE),
            "ida_funcs": self.funcs,
            "ida_bytes": N(get_qword=pointers.__getitem__, get_item_end=lambda ea: ENTRY),
            "ida_auto": N(auto_wait=lambda: None),
            "ida_loader": N(get_path=lambda kind: str(self.database), PATH_TYPE_CMD=0),
            "ida_nalt": N(
                get_input_file_path=lambda: str(self.binary),
                retrieve_input_file_md5=lambda: digest,
                get_imagebase=lambda: 0,
            ),
            "ida_ua": N(insn_t=N, decode_insn=decode, o_mem=2),
            "ida_segment": N(getseg=lambda ea: None),
            "ida_idp": features,
            "idautils": N(CodeRefsFrom=lambda ea, flow: (), DataRefsFrom=lambda ea: ()),
            "idc": self.idc,
        }

        async def call_tool(name, arguments):
            self.assertEqual("py_eval", name)
            namespace = {}
            with patch.dict("sys.modules", modules):
                exec(arguments["code"], {}, namespace)
            return py_eval_payload(json.loads(namespace["result"]))

        return await self.finder._repair_linux_callback_entry(N(call_tool=call_tool), SLOT, debug=False)

    async def test_repairs_unnamed_plt_call_with_lazy_got_only_once(self):
        self.assertTrue(await self.repair())
        self.assertTrue(await self.repair())
        self.funcs.set_func_end.assert_called_once_with(START, ENTRY)
        self.funcs.add_func.assert_called_once_with(ENTRY, END)
        self.funcs.set_noret_insn.assert_called_once_with(CALL, True)

    async def test_accepts_fatal_assert_without_format_arguments(self):
        self.assertTrue(await self.repair(FATAL))
        self.funcs.add_func.assert_called_once_with(ENTRY, END)

    async def test_rejects_misleading_name_and_mismatched_binary_before_editing(self):
        self.idc.get_name = lambda ea: FATAL_FORMAT.decode()
        self.assertFalse(await self.repair(FATAL + b"Other"))
        self.assertFalse(await self.repair(stale=True))
        self.funcs.set_func_end.assert_not_called()
        self.funcs.add_func.assert_not_called()
        self.funcs.set_noret_insn.assert_not_called()
