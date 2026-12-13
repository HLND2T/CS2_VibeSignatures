#!/usr/bin/env python3
"""Find INetChannel virtual calls in the fully connected signon traffic log."""

from ida_analyze_util import preprocess_common_skill


PREDECESSOR = "CNetworkGameClient_CL_FullyConnected.{platform}.yaml"
TARGET_FUNCTION_NAMES = [
    "INetChannel_GetName",
    "INetChannel_GetTotalData",
    "INetChannel_GetTotalPackets",
]
FUNC_VTABLE_RELATIONS = [
    ("INetChannel_GetName", "INetChannel"),
    ("INetChannel_GetTotalData", "INetChannel"),
    ("INetChannel_GetTotalPackets", "INetChannel"),
]
GENERATE_YAML_DESIRED_FIELDS = [
    (name, ["func_name", "vfunc_sig", "vfunc_offset", "vfunc_index", "vtable_name"]) for name in TARGET_FUNCTION_NAMES
]
LLM_DECOMPILE = [
    {
        "symbol_name": name,
        "prompt_path": "prompt/call_llm_decompile.md",
        "reference_yaml_paths": ["references/engine/CNetworkGameClient_CL_FullyConnected.{platform}.yaml"],
        "expected_result_sections": ["found_vcall"],
        "dependency_policy": {PREDECESSOR: "required"},
    }
    for name in TARGET_FUNCTION_NAMES
]


async def preprocess_skill(
    session,
    skill_name,
    expected_outputs,
    old_yaml_map,
    new_binary_dir,
    platform,
    image_base,
    llm_config=None,
    debug=False,
):
    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        old_yaml_map=old_yaml_map,
        new_binary_dir=new_binary_dir,
        platform=platform,
        image_base=image_base,
        func_names=TARGET_FUNCTION_NAMES,
        func_vtable_relations=FUNC_VTABLE_RELATIONS,
        llm_decompile_specs=LLM_DECOMPILE,
        llm_config=llm_config,
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
