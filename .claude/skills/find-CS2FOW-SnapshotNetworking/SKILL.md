---
name: find-CS2FOW-SnapshotNetworking
description: |
  Recover CS2FOW snapshot networking functions and member offsets in engine2.dll or libengine2.so
  when the snapshot networking preprocessor cannot verify the current layout.
disable-model-invocation: true
---

# Find CS2FOW snapshot networking records

Use the assigned IDA MCP session. Call `idb_list`, pass the assigned database ID to each analysis
call and confirm the input path, platform and image base. Leave the runner's database open.
Resolve the active engine module directory from `CS2VIBE_ARTIFACT_DIR` in the assigned session.
Stop if the directory or platform is unclear. Write only the requested platform's missing
records there. Preserve valid existing outputs and report conflicting evidence.

## Realworld Function References

Read the [annotated Windows and Linux disassembly](../../../docs/cs2fow-snapshot-networking.md#annotated-disassembly-for-fallback-analysis)
in `docs/cs2fow-snapshot-networking.md`. Compare the argument flow, caller relationships and
field accesses for each unresolved record with the current binary. Check the caller inventory
above the examples when a lookup may have been inlined.
Use the prior platform YAMLs or `bin_artifacts/14201b/engine/` as search hints. A signature
can drift, collide, or land inside a different function. Verify each candidate against current
callers, the decompiled body and decoded operands. Never transfer a historical RVA, size or
offset without evidence. Do not rerun the failed preprocessor as the recovery method.

## Recover functions

Each name below is an artifact stem and the exact `func_name`. Follow direct calls, tail jumps
and callback registrations using IDA xrefs, disassembly and decompilation. Recover these three
required entries on both platforms.

- `CServerSideClientBase_SendSnapshot_Job` receives the send job argument structure. Follow
  regular send-job wrappers into the shared worker. Trace the destination client frame through
  the worker into snapshot construction. Distinguish the job argument from its enclosing wrapper.
- `CFrameSnapshotManager_DeleteFrameSnapshot` owns the snapshot deletion decision. Follow
  the "Delete Frame Snapshot" string xrefs and the release path that walks entity blocks and
  decrements packed references. On Windows distinguish the scheduling entry with a deletion
  mode argument from the separate worker that releases the entries.
- `CServerSideClientBase_ProcessBaselineAck_Internal` handles the baseline acknowledgement.
  Trace the current `CServerSideClientBase_ProcessBaselineAck` wrapper and the delayed callback
  to their common target. Verify baseline selection, tick comparison and update-tick reset.

Check both optional lookups independently. The reference Linux build has both standalone
entries. Windows inlines both in the reference send paths. Inspect current callers for changes.

- `CFrameSnapshotManager_GetPackedEntity` checks the frame and entity index, selects a block,
  then reads the packed pointer from the indexed entry. Trace enter-PVS and WriteDeltaEntities.
- `CDeltaEntityCache_FindDeltaBits` looks up cached delta bits and writes an output count.
  Follow the delta operation selector and confirm how its caller consumes the result.

Verify actual function heads, incoming calls and boundaries. For a standalone lookup check
that the first 14 bytes fit within its body and have no external branches into their interior.
Omit inlined lookups and report the supporting caller evidence. Never publish a caller or
an interior code range as a lookup. Report uncertainty if standalone coverage cannot be established.

## Recover members

Use each stem below as `<struct_name>_<member_name>`. Verify the base object and the byte
displacement in the current instruction. Check the field extent independently of operand width.
The byte sizes below describe the reference layout. Investigate any changes before writing.

| Required stem | Bytes | Evidence |
| --- | ---: | --- |
| `CServerSideClientBase_m_pBaseline` | 8 | Pointer used for indexed baseline access in the ACK helper |
| `CServerSideClientBase_m_nBaselineUpdateTick` | 4 | Pending tick checked then reset to -1 in the ACK helper |
| `CServerSideClientBase_m_BaselinesSent` | 2048 | Address of the sent bitset in ACK processing or delta writing |
| `SendSnapshotJob_m_pFrame` | 8 | Destination frame loaded from the worker argument |
| `CFrameSnapshot_m_nTickCount` | 4 | Frame tick written during the baseline update |
| `CFrameSnapshot_m_pEntityBlocks` | 128 | Table of 16 block pointers in lookup or release code |
| `CFrameSnapshot_m_nNumEntities` | 4 | Entity loop bound in the release path |
| `PackedEntity_m_pServerClass` | 8 | Class pointer loaded from the packed object before accessing the serializer |
| `PackedEntity_m_pChangeFrameList` | 8 | Nullable change list in packed cleanup or memory accounting |
| `PackedEntity_m_nRefCount` | 4 | Atomic decrement before the last-reference release |
| `PackedEntity_m_pSerializedEntity` | 8 | Serialized data pointer passed to release or memory accounting |
| `ServerClass_m_flattenedSerializer` | 16 | Embedded serializer descriptor read through the class pointer |

## Generate and verify

1. Resolve all required evidence before writing. For each function use
   `/generate-signature-for-function` and `/write-func-as-yaml`. Require a unique signature
   at the current entry within the function, plus current VA, RVA and size.
2. Use `/generate-signature-for-structoffset` and `/write-structoffset-as-yaml` for members.
   Verify that the sole signature hit plus `offset_sig_disp` decodes to the intended field.
   For a verified bare register dereference at offset zero, emit the name, offset and size
   without signature fields. Distinguish a zero displacement from a missing result.
3. Use the writers' IDA `py_eval` implementations for `<stem>.<platform>.yaml`. Read back
   all 15 required records and any verified optional records. Check names, platform, sizes,
   offsets and function addresses against the active database. Report unresolved stems and
   conflicting candidates explicitly. Never fabricate a placeholder or modify configuration.
