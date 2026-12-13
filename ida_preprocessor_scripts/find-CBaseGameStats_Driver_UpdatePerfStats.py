#!/usr/bin/env python3
"""Follow the direct jump from OnClientPreRender to an out-of-line UpdatePerfStats."""

from pathlib import Path

from ida_preprocessor_scripts._direct_branch_target_common import (
    _call_py_eval_json,
    _read_yaml,
    preprocess_direct_branch_target_skill,
)


SOURCE_FUNCTION_NAME = "CBaseGameStats_Driver_OnClientPreRender"
TARGET_FUNCTION_NAMES = ["CBaseGameStats_Driver_UpdatePerfStats"]
GENERATE_YAML_DESIRED_FIELDS = [
    ("CBaseGameStats_Driver_UpdatePerfStats", ["func_name", "func_sig", "func_va", "func_rva", "func_size"]),
]


async def preprocess_skill(
    session,
    skill_name,
    expected_outputs,
    old_yaml_map,
    new_binary_dir,
    platform,
    image_base,
    debug=False,
):
    source_path = Path(new_binary_dir) / f"{SOURCE_FUNCTION_NAME}.{platform}.yaml"
    source = _read_yaml(source_path)
    if not isinstance(source, dict) or not source.get("func_va"):
        return False
    source_va = int(str(source["func_va"]), 0)
    # A body with internal jumps is not a direct thunk.
    entry_code = f"""
import idc, json
entry = {source_va}
result = json.dumps(
    idc.print_insn_mnem(entry).lower() == "jmp"
    and idc.get_operand_type(entry, 0) in (idc.o_near, idc.o_far)
    and idc.get_operand_value(entry, 0) != entry
)
"""
    is_direct_thunk = await _call_py_eval_json(session, entry_code, debug=debug)
    if is_direct_thunk is False:
        return "absent_ok"
    if not is_direct_thunk:
        return False

    return await preprocess_direct_branch_target_skill(
        session=session,
        expected_outputs=expected_outputs,
        new_binary_dir=new_binary_dir,
        platform=platform,
        image_base=image_base,
        source_yaml_stem=SOURCE_FUNCTION_NAME,
        target_name=TARGET_FUNCTION_NAMES[0],
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        allowed_mnemonics=("jmp",),
        debug=debug,
    )
