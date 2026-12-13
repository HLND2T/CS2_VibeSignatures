#!/usr/bin/env python3
"""Find the INetChannel latency getter used by the client performance sampler."""

from ida_preprocessor_scripts._llm_helper_chain_common import make_helper_loader, preprocess_call_chain


TARGET_FUNCTION_NAMES = ["INetChannel_GetAvgLatency"]
FUNC_VTABLE_RELATIONS = [("INetChannel_GetAvgLatency", "INetChannel")]
GENERATE_YAML_DESIRED_FIELDS = [
    ("INetChannel_GetAvgLatency", ["func_name", "vfunc_sig", "vfunc_offset", "vfunc_index", "vtable_name"]),
]
LLM_DECOMPILE = [
    {
        "symbol_name": "INetChannel_GetAvgLatency",
        "prompt_path": "prompt/call_llm_decompile.md",
        # Show both compiler layouts regardless of which platform is being analyzed.
        "reference_yaml_paths": [
            "references/client/CBaseGameStats_Driver_UpdatePerfStats.windows.yaml",
            "references/client/CBaseGameStats_Driver_OnClientPreRender.linux.yaml",
        ],
        "expected_result_sections": ["found_vcall"],
        "dependency_policy": {
            "CBaseGameStats_Driver_UpdatePerfStats.{platform}.yaml": "optional",
            "CBaseGameStats_Driver_OnClientPreRender.{platform}.yaml": "required",
        },
    },
]
_load_callback_chain = make_helper_loader("CBaseGameStats_Driver_UpdatePerfStats")


async def load_helper_details(session, target_func_names, **kwargs):
    # Follow the callback even when the optional helper artifact also resolved.
    return await _load_callback_chain(session, ["CBaseGameStats_Driver_OnClientPreRender"], **kwargs)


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
    return await preprocess_call_chain(
        helper_loader=load_helper_details,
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
