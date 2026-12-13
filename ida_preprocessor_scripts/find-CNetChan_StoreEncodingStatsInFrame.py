#!/usr/bin/env python3
"""Locate CNetChan::StoreEncodingStatsInFrame via the vcon_NetworkEncodingStats_t vtable."""

from ida_preprocessor_scripts._netchan_vtable_xref_common import find_netchan_vfunc


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    return await find_netchan_vfunc(
        session,
        expected_outputs,
        old_yaml_map,
        new_binary_dir,
        platform,
        image_base,
        func_name="CNetChan_StoreEncodingStatsInFrame",
        anchor="vcon_NetworkEncodingStats_t_vtable",
        debug=debug,
    )
