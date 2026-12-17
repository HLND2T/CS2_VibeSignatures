import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml

from tests.ida_preprocessor_test_support import load_module


class SnapshotNetworkingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.finder = load_module(
            Path("ida_preprocessor_scripts/find-CS2FOW-SnapshotNetworking.py"), "snapshot_networking"
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    async def test_missing_or_ambiguous_signature_rejects_group(self):
        for matches in ([], ["0x1000", "0x2000"]):
            with self.subTest(matches=matches):
                reply = [{"pattern": "AB CD", "matches": matches, "n": len(matches)}]
                with patch.object(self.finder, "parse_mcp_result", return_value=reply):
                    with self.assertRaisesRegex(ValueError, "SendSnapshot"):
                        await self.finder._match_sites(AsyncMock(), {"SendSnapshot": ("AB CD", 0)})

    async def test_old_signature_and_instruction_displacement_override_reference(self):
        name = "CFrameSnapshot_m_nTickCount"
        output = self.root / f"{name}.linux.yaml"
        previous = self.root / "old.yaml"
        previous.write_text(
            "struct_name: CFrameSnapshot\nmember_name: m_nTickCount\noffset_sig: AB CD EF\noffset_sig_disp: 2\n"
        )
        with patch.object(
            self.finder, "parse_mcp_result", return_value=[{"pattern": "AB CD EF", "matches": ["0x8000"]}]
        ):
            signature = self.finder._signature(name, output, {output: previous})
            self.assertEqual(("AB CD EF", 2), signature)
            sites = await self.finder._match_sites(AsyncMock(), {name: signature})
            self.assertEqual({name: 0x8002}, sites)

    def test_shifted_and_overlapping_fields(self):
        module = self.finder
        offsets = {
            name: int(yaml.safe_load((module.REFERENCE_DIR / f"{name}.linux.yaml").read_text())["offset"], 0)
            for name in module.MEMBERS
        }
        offsets["CFrameSnapshot_m_pEntityBlocks"] += 8
        with self.assertRaisesRegex(ValueError, "overlaps"):
            module._validate_layout(offsets)
        offsets["CFrameSnapshot_m_nNumEntities"] += 8
        module._validate_layout(offsets)
        offsets["PackedEntity_m_pChangeFrameList"] = 4
        with self.assertRaisesRegex(ValueError, "m_pServerClass"):
            module._validate_layout(offsets)

    async def test_unconfirmed_linux_evidence_returns_false_without_writes(self):
        module = self.finder
        names = [*module.FUNCTIONS, *module.LOOKUPS, *module.MEMBERS, module.SERVER_CLASS]
        outputs = [self.root / f"{name}.linux.yaml" for name in names]
        with (
            patch.object(module, "_match_sites", return_value={}) as match,
            patch.object(module, "parse_mcp_result", return_value={"error": "unverified class load"}),
        ):
            success = await module.preprocess_skill(
                AsyncMock(), "find-CS2FOW-SnapshotNetworking", outputs, None, self.root, "linux", 0
            )
        self.assertFalse(success)
        self.assertEqual(set(names) - {module.SERVER_CLASS}, set(match.await_args.args[1]))
        self.assertEqual([], list(self.root.iterdir()))

    async def test_changed_layout_and_late_failure(self):
        module = self.finder
        names = [*module.FUNCTIONS, *module.MEMBERS, module.SERVER_CLASS]
        outputs = [self.root / f"{name}.windows.yaml" for name in names]
        sites = {name: 0x1000 * index for index, name in enumerate(names, 1)}
        offsets = {name: index * 8 for index, name in enumerate(module.MEMBERS, 1)}
        offsets["SendSnapshotJob_m_pFrame"] = 0x28

        async def generate(session, struct, member, offset, *args, **kwargs):
            return {"struct_name": struct, "member_name": member, "offset": hex(offset), "size": kwargs["size"]}

        with (
            patch.object(module, "_match_sites", return_value=sites),
            patch.object(module, "_decode_offsets", return_value=offsets),
            patch.object(module, "preprocess_gen_func_sig_via_mcp", return_value={"func_va": "0x1000"}),
            patch.object(module, "preprocess_gen_struct_offset_sig_via_mcp", return_value=None) as sign,
        ):
            args = (AsyncMock(), "find-CS2FOW-SnapshotNetworking", outputs, None, self.root, "windows", 0)
            self.assertFalse(await module.preprocess_skill(*args))
            self.assertEqual([], list(self.root.iterdir()))
            sign.side_effect = generate
            self.assertTrue(await module.preprocess_skill(*args))
        self.assertEqual(15, len(list(self.root.iterdir())))
        frame = yaml.safe_load((self.root / "SendSnapshotJob_m_pFrame.windows.yaml").read_text())
        self.assertEqual("0x28", frame["offset"])
        server_class = yaml.safe_load((self.root / "PackedEntity_m_pServerClass.windows.yaml").read_text())
        self.assertEqual("0x0", server_class["offset"])
        self.assertNotIn("offset_sig", server_class)
