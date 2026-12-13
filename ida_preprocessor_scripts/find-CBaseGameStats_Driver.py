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

def resolves_fatal_assert_import(target_ea, assert_name):
    import ida_bytes, ida_nalt, ida_segment, ida_ua

    plt = ida_segment.getseg(target_ea)
    if plt is None or ida_segment.get_segm_name(plt) not in (".plt", ".plt.sec", ".plt.got"):
        return False

    jump_ea = target_ea
    # This ELF's PLT can load an import index into r11d before the jump.
    mov_r11d_immediate = bytes.fromhex("41 bb")
    if ida_bytes.get_bytes(jump_ea, len(mov_r11d_immediate)) == mov_r11d_immediate:
        mov = ida_ua.insn_t()
        jump_ea += ida_ua.decode_insn(mov, jump_ea)
    jump = ida_ua.insn_t()
    size = ida_ua.decode_insn(jump, jump_ea)
    rip_relative_jump = bytes.fromhex("ff 25")
    if (
        not size
        or jump_ea + size > plt.end_ea
        or ida_bytes.get_bytes(jump_ea, len(rip_relative_jump)) != rip_relative_jump
        or jump.ops[0].type != ida_ua.o_mem
    ):
        return False

    got_ea = jump.ops[0].addr
    got = ida_segment.getseg(got_ea)
    if got is None or ida_segment.get_segm_name(got) not in (".got", ".got.plt"):
        return False
    import_ea = ida_bytes.get_qword(got_ea)

    def keep_searching(ea, name, _ordinal):
        return not (ea in (got_ea, import_ea) and name and assert_name in name)

    for module_index in range(ida_nalt.get_import_module_qty()):
        if ida_nalt.enum_import_names(module_index, keep_searching) == 0:
            return True
    return False

def repair(table, index, resolves_fatal_assert_import):
    # MCP py_eval executes with separate globals and locals.
    import ida_auto, ida_bytes, ida_funcs, ida_idaapi, idc

    if table == ida_idaapi.BADADDR:
        return "vtable symbol _ZTV21CBaseGameStats_Driver was not found"
    pointer_size = 8
    header_slots = 2
    entry = ida_bytes.get_qword(table + (header_slots + index) * pointer_size)
    function = ida_funcs.get_func(entry)
    if function is None or function.start_ea == entry:
        return None
    start, end = function.start_ea, function.end_ea
    context = "slot %d entry %#x, containing function [%#x, %#x)" % (index, entry, start, end)
    if not start < entry < end:
        return context + ": entry is outside the function interior"
    prev = idc.prev_head(entry, start)
    if prev == ida_idaapi.BADADDR or ida_bytes.get_item_end(prev) != entry:
        return context + ": no adjacent instruction before the entry"
    mnemonic = idc.print_insn_mnem(prev)
    operand_type = idc.get_operand_type(prev, 0)
    if mnemonic.lower() != "call" or operand_type != idc.o_near:
        return context + ": preceding instruction at %#x is %r (operand type %s), expected a direct near call" % (
            prev, mnemonic, operand_type
        )
    target_ea = idc.get_operand_value(prev, 0)
    target = idc.get_name(target_ea)
    assert_name = "Assert_ConditionFailed_Fatal"
    if assert_name not in target and not resolves_fatal_assert_import(target_ea, assert_name):
        return context + ": call at %#x targets %r (%#x), could not verify %s import" % (
            prev, target, target_ea, assert_name
        )
    if not ida_funcs.set_func_end(start, entry):
        return context + ": IDA could not shorten the containing function"
    if not ida_funcs.add_func(entry, end):
        restored = ida_funcs.set_func_end(start, end)
        return context + ": IDA could not create the callback function (restored original end: %s)" % restored
    ida_funcs.set_noret_insn(prev, True)
    ida_auto.auto_wait()
    repaired = ida_funcs.get_func(entry)
    if repaired is None or repaired.start_ea != entry:
        actual_start = hex(repaired.start_ea) if repaired is not None else "none"
        return context + ": callback start after reanalysis was " + actual_start
    return None

table = ida_name.get_name_ea(ida_idaapi.BADADDR, "_ZTV21CBaseGameStats_Driver")
result = json.dumps(dict(failure=repair(table, {index}, resolves_fatal_assert_import)))
"""
    result = await _call_py_eval_json(session, code, debug=debug, error_label="Linux callback repair py_eval")
    if isinstance(result, dict) and "failure" in result:
        reason = result["failure"]
        if reason is None:
            return True
    else:
        reason = "py_eval returned no valid repair result"
    print(f"    Preprocess: Linux callback repair failed for vtable slot {index}: {reason}")
    return False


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
        if index is None:
            print("    Preprocess: missing or invalid vfunc index in IGameSystem_OnClientPreRender.linux.yaml")
            return False
        if not await _repair_linux_callback_entry(session, index, debug):
            return False

    generated = await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        vtable_class_names=TARGET_CLASS_NAMES,
        platform=platform,
        image_base=image_base,
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
    if not generated:
        print(f"    Preprocess: CBaseGameStats_Driver vtable generation failed on {platform}")
    return generated
