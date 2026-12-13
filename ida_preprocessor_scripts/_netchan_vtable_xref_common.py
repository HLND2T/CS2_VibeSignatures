"""Find CNetChan virtual methods that reference a message or stats vtable."""

from pathlib import Path

import yaml

from ida_analyze_util import preprocess_common_skill


async def find_netchan_vfunc(
    session,
    expected_outputs,
    old_yaml_map,
    new_binary_dir,
    platform,
    image_base,
    func_name,
    anchor,
    debug=False,
):
    path = Path(new_binary_dir) / f"{anchor}.{platform}.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        if debug:
            print(f"    Preprocess: cannot read {path}: {exc}")
        return False
    if not isinstance(data, dict) or not data.get("vtable_va"):
        if debug:
            print(f"    Preprocess: missing vtable_va in {path}")
        return False

    return await preprocess_common_skill(
        session=session,
        expected_outputs=expected_outputs,
        old_yaml_map=old_yaml_map,
        new_binary_dir=new_binary_dir,
        platform=platform,
        image_base=image_base,
        func_names=[func_name],
        func_xrefs=[{"func_name": func_name, "xref_gvs": [str(data["vtable_va"])]}],
        func_vtable_relations=[(func_name, "CNetChan")],
        generate_yaml_desired_fields=[
            (
                func_name,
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
            )
        ],
        debug=debug,
    )
