#!/usr/bin/env python3
"""Build snapshot networking records from an audited engine2 binary."""

import json
from pathlib import Path

from ida_analyze_util import (
    parse_mcp_result,
    preprocess_gen_func_sig_via_mcp,
    preprocess_gen_struct_offset_sig_via_mcp,
    write_func_yaml,
    write_struct_offset_yaml,
)


# Keep the sites bound to the audited binary. A matching byte signature on
# another build cannot establish that the surrounding callers stayed out of line.
AUDITED_SHA256 = {
    "linux": "aae5ad5982d2350ac452a4f536a2ae1723a4d074db163b0bf4edd3e67b1fd402",
    "windows": "8db14ab85e412fc481b9f43c9cba503abb991bca006fec69a677c82ba5d31cb1",
}

# Function entries and member-access instructions, relative to the image base.
FUNCTIONS = {
    "CFrameSnapshotManager_GetPackedEntity": {"linux": 0x551580},
    "CDeltaEntityCache_FindDeltaBits": {"linux": 0x5CF4C0},
    "CServerSideClientBase_SendSnapshot_Job": {"linux": 0x5412D0, "windows": 0xBC1D0},
    "CFrameSnapshotManager_DeleteFrameSnapshot": {"linux": 0x550E40, "windows": 0xD53D0},
    "CServerSideClientBase_ProcessBaselineAck_Internal": {"linux": 0x52C670, "windows": 0xC67B0},
}

MEMBERS = (
    # Class, member, offset, size, Linux instruction, Windows instruction.
    ("CServerSideClientBase", "m_pBaseline", 0x1C8, 8, 0x52C710, 0xC6921),
    ("CServerSideClientBase", "m_nBaselineUpdateTick", 0x1D0, 4, 0x52C830, 0xC69D4),
    ("CServerSideClientBase", "m_BaselinesSent", 0x1D4, 2048, 0x54BFE0, 0xC68B6),
    ("SendSnapshotJob", "m_pFrame", 0x8, 8, 0x54133F, 0xBC265),
    ("CFrameSnapshot", "m_nTickCount", 0x4, 4, 0x52C823, 0xC69C8),
    ("CFrameSnapshot", "m_pEntityBlocks", 0x10, 128, 0x5515B1, 0xD5713),
    ("CFrameSnapshot", "m_nNumEntities", 0x90, 4, 0x550E51, 0xD56C0),
    ("PackedEntity", "m_pServerClass", 0x0, 8, 0x55627C, 0xCE527),
    ("PackedEntity", "m_pChangeFrameList", 0x10, 8, 0x59FE7B, 0xD9D3C),
    ("PackedEntity", "m_nRefCount", 0x1C, 4, 0x550EE5, 0xD5784),
    ("PackedEntity", "m_pSerializedEntity", 0x20, 8, 0x59FE57, 0xD9D1D),
    ("ServerClass", "m_flattenedSerializer", 0x18, 16, 0x549073, 0xCE52A),
)


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    del skill_name, old_yaml_map, new_binary_dir
    code = "import ida_nalt, json\nresult = json.dumps(ida_nalt.retrieve_input_file_sha256().hex())"
    identity = parse_mcp_result(await session.call_tool("py_eval", {"code": code}))
    if json.loads(identity.get("result") or "null") != AUDITED_SHA256[platform]:
        if debug:
            print(f"    Preprocess: CS2FOW snapshot networking needs an engine2 audit for {platform}")
        return False

    outputs = {Path(path).name.removesuffix(f".{platform}.yaml"): path for path in expected_outputs}
    records = []
    for name, entries in FUNCTIONS.items():
        if platform not in entries:
            continue
        payload = await preprocess_gen_func_sig_via_mcp(
            session, image_base + entries[platform], image_base, debug=debug
        )
        if not payload:
            return False
        records.append((write_func_yaml, outputs[name], {"func_name": name, **payload}))

    for struct, member, offset, size, linux_site, windows_site in MEMBERS:
        site = linux_site if platform == "linux" else windows_site
        if offset:
            payload = await preprocess_gen_struct_offset_sig_via_mcp(
                session, struct, member, offset, image_base + site, image_base, size=size, debug=debug
            )
            if not payload:
                return False
        else:
            # A base-register memory operand has no encoded displacement to sign.
            payload = {"struct_name": struct, "member_name": member, "offset": "0x0", "size": size}
        records.append((write_struct_offset_yaml, outputs[f"{struct}_{member}"], payload))

    for writer, path, payload in records:
        writer(path, payload)
    return True
