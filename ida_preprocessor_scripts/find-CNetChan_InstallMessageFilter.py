#!/usr/bin/env python3
"""Locate InstallMessageFilter from its INetChannel slot next to ProcessMessages.

The filter installer owns no string, callee or in-module caller, so its own bytes
are the only thing left to sign. Instead, its slot is derived from the current
``CNetChan_ProcessMessages`` anchor (INetChannel declares ProcessMessages,
InstallMessageFilter, RemoveMessageFilter in order), and the pairing with the
remover is proven by both functions accessing the same filter vector on ``this``.
"""

import inspect
import json

from ida_analyze_util import parse_mcp_result
from ida_preprocessor_scripts._vtable_slot_anchor_common import (
    _load_vfunc_anchor_slot,
    _load_vtable_entries,
    _write_slot_func_yaml,
)

TARGET = "CNetChan_InstallMessageFilter"
ANCHOR = "CNetChan_ProcessMessages"
VTABLE_CLASS = "CNetChan"
# INetChannel declares InstallMessageFilter and RemoveMessageFilter right after ProcessMessages.
INSTALL_SLOT_DELTA = 1
REMOVE_SLOT_DELTA = 2
TARGET_FUNCTION_NAMES = [TARGET]
GENERATE_YAML_DESIRED_FIELDS = [
    (
        TARGET,
        [
            "func_name",
            "func_va",
            "func_rva",
            "func_size",
            "func_sig",
            "vtable_name",
            "vfunc_offset",
            "vfunc_index",
        ],
    ),
]


def _probe_receiver_field_offsets(func_vas):
    """Run inside IDA: constant offsets added to the first argument of each function."""
    import ida_hexrays as hx

    def uncast(expr):
        while expr.op == hx.cot_cast:
            expr = expr.x
        return expr

    results = []
    for func_va in func_vas:
        cfunc = hx.decompile(func_va)
        if cfunc is None or not len(cfunc.argidx):
            return None
        receiver = cfunc.argidx[0]
        offsets = set()

        class Visitor(hx.ctree_visitor_t):
            def __init__(self):
                hx.ctree_visitor_t.__init__(self, hx.CV_FAST)

            def visit_expr(self, expr):
                if expr.op == hx.cot_add:
                    base, delta = uncast(expr.x), uncast(expr.y)
                    if base.op == hx.cot_var and base.v.idx == receiver and delta.op == hx.cot_num:
                        offsets.add(int(delta.numval()))
                return 0

        Visitor().apply_to(cfunc.body, None)
        results.append(sorted(offsets))
    return results


def select_filter_slots(vtable_entries, anchor_slot):
    """Return the (install, remove) slots after ``anchor_slot``, or None when they are not distinct entries."""
    slots = (anchor_slot + INSTALL_SLOT_DELTA, anchor_slot + REMOVE_SLOT_DELTA)
    if any(slot not in vtable_entries for slot in slots):
        return None
    funcs = {vtable_entries[anchor_slot], *(vtable_entries[slot] for slot in slots)}
    if len(funcs) != len(slots) + 1:
        return None
    return slots


def is_filter_pair(field_offsets):
    """Installer and remover must touch the same non-empty set of receiver fields."""
    if not isinstance(field_offsets, list) or len(field_offsets) != 2:
        return False
    install, remove = field_offsets
    return bool(install) and install == remove


async def _probe_field_offsets(session, func_vas, debug=False):
    code = (
        inspect.getsource(_probe_receiver_field_offsets)
        + f"\nimport json\nresult = json.dumps(_probe_receiver_field_offsets({list(func_vas)}))\n"
    )
    try:
        parsed = parse_mcp_result(await session.call_tool(name="py_eval", arguments={"code": code}))
        return json.loads(parsed.get("result") or "null")
    except Exception as exc:
        if debug:
            print(f"    Preprocess: receiver field probe failed for {[hex(va) for va in func_vas]}: {exc}")
        return None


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
    _ = skill_name, old_yaml_map
    entries = _load_vtable_entries(new_binary_dir, VTABLE_CLASS, platform, debug=debug)
    if entries is None:
        return False
    anchor = _load_vfunc_anchor_slot(new_binary_dir, platform, ANCHOR, VTABLE_CLASS, entries, debug=debug)
    if anchor is None:
        return False
    slots = select_filter_slots(entries, anchor)
    if slots is None:
        if debug:
            print(f"    Preprocess: no distinct filter slots after {ANCHOR} slot {anchor}")
        return False
    field_offsets = await _probe_field_offsets(session, [entries[slot] for slot in slots], debug=debug)
    if not is_filter_pair(field_offsets):
        if debug:
            print(f"    Preprocess: slots {slots} do not share a filter vector: {field_offsets}")
        return False
    return await _write_slot_func_yaml(
        session,
        expected_outputs,
        platform,
        image_base,
        TARGET,
        VTABLE_CLASS,
        entries,
        slots[0],
        GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
