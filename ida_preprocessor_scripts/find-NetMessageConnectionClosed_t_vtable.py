#!/usr/bin/env python3
"""Resolve the NetMessageConnectionClosed_t vtable by class name."""

from pathlib import Path

from ida_analyze_util import write_vtable_yaml
from ida_preprocessor_scripts._ordinal_vtable_common import preprocess_ordinal_vtable_via_mcp

CLASS_NAME = "NetMessageConnectionClosed_t"
# Both Windows vtables are referenced by Shutdown. Select the message table explicitly.
SYMBOLS = {
    "windows": "??_7NetMessageConnectionClosed_t@@6B@_0",
    "linux": "_ZTV28NetMessageConnectionClosed_t",
}


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    filename = f"{CLASS_NAME}_vtable.{platform}.yaml"
    outputs = [path for path in expected_outputs if Path(path).name == filename]
    if len(outputs) != 1 or platform not in SYMBOLS:
        return False

    result = await preprocess_ordinal_vtable_via_mcp(
        session=session,
        class_name=CLASS_NAME,
        ordinal=0,
        symbol_aliases=[SYMBOLS[platform]],
        platform=platform,
        image_base=image_base,
        debug=debug,
    )
    if not result:
        return False
    write_vtable_yaml(outputs[0], result)
    return True
