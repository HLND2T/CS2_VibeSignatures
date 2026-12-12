import importlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

import yaml

from ida_preprocessor_test_support import load_module, py_eval_payload


SCRIPTS = Path(__file__).resolve().parents[1] / "ida_preprocessor_scripts"
NAME = "CNetChan_InstallMessageFilter"
ANCHOR = "CNetChan_ProcessMessages"
FINDER = load_module(SCRIPTS / f"find-{NAME}.py", "cnetchan_install_message_filter")
SLOT_ANCHOR = importlib.import_module("ida_preprocessor_scripts._vtable_slot_anchor_common")

ANCHOR_SLOT = 73
INSTALL_VA = 0x28F3A0
REMOVE_VA = 0x28BA80
FILTER_FIELDS = [36992, 36996, 37000]


class TestFilterSlotSelection(unittest.TestCase):
    def test_selects_install_and_remove_after_anchor(self):
        entries = {ANCHOR_SLOT: 0x100, ANCHOR_SLOT + 1: 0x200, ANCHOR_SLOT + 2: 0x300}

        self.assertEqual((ANCHOR_SLOT + 1, ANCHOR_SLOT + 2), FINDER.select_filter_slots(entries, ANCHOR_SLOT))

    def test_rejects_missing_or_folded_slots(self):
        for entries in (
            {ANCHOR_SLOT: 0x100, ANCHOR_SLOT + 1: 0x200},
            {ANCHOR_SLOT: 0x100, ANCHOR_SLOT + 1: 0x200, ANCHOR_SLOT + 2: 0x200},
            {ANCHOR_SLOT: 0x100, ANCHOR_SLOT + 1: 0x100, ANCHOR_SLOT + 2: 0x300},
        ):
            with self.subTest(entries=entries):
                self.assertIsNone(FINDER.select_filter_slots(entries, ANCHOR_SLOT))

    def test_filter_pair_requires_identical_non_empty_fields(self):
        self.assertTrue(FINDER.is_filter_pair([FILTER_FIELDS, FILTER_FIELDS]))
        for offsets in (None, [], [FILTER_FIELDS], [[], []], [FILTER_FIELDS, [36024, 36984]]):
            with self.subTest(offsets=offsets):
                self.assertFalse(FINDER.is_filter_pair(offsets))


class TestInstallMessageFilterFinder(unittest.IsolatedAsyncioTestCase):
    async def _run(self, *, probed=(FILTER_FIELDS, FILTER_FIELDS), anchor_va=0x29ED50):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            table = {ANCHOR_SLOT: "0x29ed50", ANCHOR_SLOT + 1: hex(INSTALL_VA), ANCHOR_SLOT + 2: hex(REMOVE_VA)}
            anchor = dict(
                func_name=ANCHOR,
                func_va=hex(anchor_va),
                vtable_name="CNetChan",
                vfunc_index=ANCHOR_SLOT,
                vfunc_offset=hex(ANCHOR_SLOT * 8),
            )
            (root / "CNetChan_vtable.linux.yaml").write_text(
                yaml.safe_dump({"vtable_entries": table}), encoding="utf-8"
            )
            (root / f"{ANCHOR}.linux.yaml").write_text(yaml.safe_dump(anchor), encoding="utf-8")
            output = root / f"{NAME}.linux.yaml"
            session = AsyncMock()
            session.call_tool.return_value = py_eval_payload([list(fields) for fields in probed])
            generated = {"func_sig": "55 48 89 E5", "func_rva": hex(INSTALL_VA), "func_size": "0x220"}
            with patch.object(SLOT_ANCHOR, "preprocess_gen_func_sig_via_mcp", AsyncMock(return_value=generated)):
                ok = await FINDER.preprocess_skill(session, "skill", [str(output)], {}, str(root), "linux", 0)
            payload = yaml.safe_load(output.read_text(encoding="utf-8")) if output.exists() else None
            return ok, payload, session

    async def test_writes_slot_after_anchor(self):
        ok, payload, session = await self._run()

        self.assertTrue(ok)
        self.assertEqual(
            {
                "func_name": NAME,
                "func_va": hex(INSTALL_VA),
                "func_rva": hex(INSTALL_VA),
                "func_size": "0x220",
                "func_sig": "55 48 89 E5",
                "vtable_name": "CNetChan",
                "vfunc_offset": hex((ANCHOR_SLOT + 1) * 8),
                "vfunc_index": ANCHOR_SLOT + 1,
            },
            payload,
        )
        probe_code = session.call_tool.await_args_list[0].kwargs["arguments"]["code"]
        self.assertIn(f"[{INSTALL_VA}, {REMOVE_VA}]", probe_code)

    async def test_fails_closed_on_stale_anchor(self):
        ok, payload, _ = await self._run(anchor_va=0x9999)

        self.assertFalse(ok)
        self.assertIsNone(payload)

    async def test_fails_closed_when_remover_uses_other_fields(self):
        ok, payload, _ = await self._run(probed=(FILTER_FIELDS, [36024, 36984]))

        self.assertFalse(ok)
        self.assertIsNone(payload)


if __name__ == "__main__":
    unittest.main()
