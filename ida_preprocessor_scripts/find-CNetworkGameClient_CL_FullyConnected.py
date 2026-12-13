#!/usr/bin/env python3
"""Locate CNetworkGameClient::CL_FullyConnected from its signon traffic log."""

from ida_analyze_util import preprocess_common_skill


FUNCTION_NAME = "CNetworkGameClient_CL_FullyConnected"
FUNC_XREFS = [
    {
        "func_name": "CNetworkGameClient_CL_FullyConnected",
        "xref_strings": ["CL:  Signon traffic"],
    },
]
GENERATE_YAML_DESIRED_FIELDS = [
    (FUNCTION_NAME, ["func_name", "func_sig", "func_va", "func_rva", "func_size"]),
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
    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        old_yaml_map=old_yaml_map,
        new_binary_dir=new_binary_dir,
        platform=platform,
        image_base=image_base,
        func_names=[FUNCTION_NAME],
        func_xrefs=FUNC_XREFS,
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
