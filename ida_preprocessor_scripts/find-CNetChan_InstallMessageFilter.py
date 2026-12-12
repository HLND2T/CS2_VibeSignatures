"""Locate the Windows filter registration function and verify CNetChan membership."""

from ida_analyze_util import preprocess_common_skill

NAME = "CNetChan_InstallMessageFilter"
TARGET_FUNCTION_NAMES = [NAME]
FUNC_XREFS = [
    {
        "func_name": NAME,
        "xref_strings": [],
        "xref_gvs": [],
        "xref_signatures": ["48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 33 F6 48 8D 99 ? ? ? ? F7 43 04 FF FF FF 7F 48 8B EA 44 8B C6"],
        "xref_funcs": [],
        "exclude_funcs": [],
        "exclude_strings": [],
        "exclude_gvs": [],
        "exclude_signatures": [],
    },
]
FUNC_VTABLE_RELATIONS = [(NAME, "CNetChan")]
GENERATE_YAML_DESIRED_FIELDS = [
    (NAME, [
        "func_name", "func_va", "func_rva", "func_size", "func_sig",
        "vtable_name", "vfunc_offset", "vfunc_index",
    ]),
]


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir,
    platform, image_base, debug=False,
):
    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        old_yaml_map=old_yaml_map,
        new_binary_dir=new_binary_dir,
        platform=platform,
        image_base=image_base,
        func_names=TARGET_FUNCTION_NAMES,
        func_xrefs=FUNC_XREFS,
        func_vtable_relations=FUNC_VTABLE_RELATIONS,
        generate_yaml_desired_fields=GENERATE_YAML_DESIRED_FIELDS,
        debug=debug,
    )
