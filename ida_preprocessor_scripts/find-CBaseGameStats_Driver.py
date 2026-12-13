#!/usr/bin/env python3
"""Find the CBaseGameStats_Driver vtable by its RTTI class name."""

import inspect

from ida_analyze_util import _read_inherited_vfunc_index, preprocess_common_skill
from ida_preprocessor_scripts._direct_branch_target_common import _call_py_eval_json
from ida_preprocessor_scripts._elf_import_common import (
    _read_elf_import_bindings,
    _resolve_imported_comparison_names,
)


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
    code = inspect.getsource(_read_elf_import_bindings) + "\n" + inspect.getsource(_resolve_imported_comparison_names)
    code += f"""
import ida_idaapi, ida_name, json

def repair(table, index, read_elf_imports, resolve_imports):
    # MCP py_eval executes with separate globals and locals.
    import ida_auto, ida_bytes, ida_funcs, ida_idaapi, ida_loader, ida_nalt, idc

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
    # A lazy GOT slot can still point at the PLT resolver in a clean Linux IDB.
    paths = [ida_loader.get_path(ida_loader.PATH_TYPE_CMD), ida_nalt.get_input_file_path()]
    try:
        elf = read_elf_imports(
            [path for path in paths if path and not path.lower().endswith((".idb", ".i64"))],
            ida_nalt.get_imagebase(),
            ida_nalt.retrieve_input_file_md5(),
        )
        imports = resolve_imports(target_ea, dict(), elf)
    except (OSError, ValueError) as exc:
        return context + ": ELF import lookup for %#x failed: %s" % (target_ea, exc)
    fatal_assert_names = (
        "_Z28Assert_ConditionFailed_FatalRK34_AssertCompileTimeConstantStruct_tPKcz",
        "_Z28Assert_ConditionFailed_FatalRK34_AssertCompileTimeConstantStruct_t",
    )
    if (
        len(imports) != 1
        or imports[0].get("binding_kind") != "elf_relocation"
        or imports[0].get("name") not in fatal_assert_names
    ):
        return context + ": call at %#x targets %r (%#x), expected Assert_ConditionFailed_Fatal, got %r" % (
            prev, idc.get_name(target_ea), target_ea, imports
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
result = json.dumps(dict(failure=repair(table, {index}, _read_elf_import_bindings, _resolve_imported_comparison_names)))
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
