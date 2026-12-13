#!/usr/bin/env python3
"""Resolve the vcon_NetworkEncodingStats_t vtable by class name."""

from ida_analyze_util import preprocess_common_skill

CLASS_NAME = "vcon_NetworkEncodingStats_t"


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        vtable_class_names=[CLASS_NAME],
        platform=platform,
        image_base=image_base,
        generate_yaml_desired_fields=[
            (
                CLASS_NAME,
                [
                    "vtable_class",
                    "vtable_symbol",
                    "vtable_va",
                    "vtable_rva",
                    "vtable_size",
                    "vtable_numvfunc",
                    "vtable_entries",
                ],
            )
        ],
        debug=debug,
    )
