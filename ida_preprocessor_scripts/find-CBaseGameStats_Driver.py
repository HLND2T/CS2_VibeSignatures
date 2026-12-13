#!/usr/bin/env python3
"""Find the CBaseGameStats_Driver vtable by its RTTI class name."""

from ida_analyze_util import _read_inherited_vfunc_index, preprocess_common_skill
from ida_preprocessor_scripts._direct_branch_target_common import _call_py_eval_json


TARGET_CLASS_NAMES = ["CBaseGameStats_Driver"]
GENERATE_YAML_DESIRED_FIELDS = [
    (
        "CBaseGameStats_Driver",
        [
            "vtable_class",
            "vtable_symbol",
            "vtable_va",
            "vtable_rva",
            "vtable_size",
            "vtable_numvfunc",
            "vtable_entries",
        ],
    ),
]


async def _repair_linux_callback_entry(session, index, debug):
    # The raw vtable can point past a fatal assertion that IDA treated as returning.
    code = f"""
import ida_idaapi, ida_name, json

def repair(table, index):
    # MCP py_eval executes with separate globals and locals.
    import ida_auto, ida_bytes, ida_funcs, ida_idaapi, idc

    if table == ida_idaapi.BADADDR:
        return False
    pointer_size = 8
    header_slots = 2
    entry = ida_bytes.get_qword(table + (header_slots + index) * pointer_size)
    function = ida_funcs.get_func(entry)
    if function is None or function.start_ea == entry:
        return True
    start, end = function.start_ea, function.end_ea
    if not start < entry < end:
        return False
    prev = idc.prev_head(entry, start)
    if (
        prev == ida_idaapi.BADADDR
        or ida_bytes.get_item_end(prev) != entry
        or idc.print_insn_mnem(prev).lower() != "call"
        or idc.get_operand_type(prev, 0) != idc.o_near
        or "Assert_ConditionFailed_Fatal" not in idc.get_name(idc.get_operand_value(prev, 0))
    ):
        return False
    if not ida_funcs.set_func_end(start, entry):
        return False
    if not ida_funcs.add_func(entry, end):
        ida_funcs.set_func_end(start, end)
        return False
    ida_funcs.set_noret_insn(prev, True)
    ida_auto.auto_wait()
    repaired = ida_funcs.get_func(entry)
    return repaired is not None and repaired.start_ea == entry

table = ida_name.get_name_ea(ida_idaapi.BADADDR, "_ZTV21CBaseGameStats_Driver")
result = json.dumps(repair(table, {index}))
"""
    return await _call_py_eval_json(session, code, debug=debug)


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
    if platform == "linux":
        index = _read_inherited_vfunc_index(new_binary_dir, "IGameSystem_OnClientPreRender", platform)
        if index is None or not await _repair_linux_callback_entry(session, index, debug):
            return False

    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        vtable_class_names=TARGET_CLASS_NAMES,
        platform=platform,
        image_base=image_base,
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
