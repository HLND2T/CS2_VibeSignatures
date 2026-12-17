# CS2FOW snapshot networking on 14201b

The `engine` records are bound to the Windows and Linux binaries in [the 14201b binary lock](../binary_locks/14201b.json). The Linux build is 11,044,736 bytes with CRC32 `82c8122e`. The Windows build is 7,457,432 bytes with CRC32 `4cba5d5e`. All addresses below are RVAs.

## Functions

| Record | Linux RVA / size | Windows RVA / size |
| --- | --- | --- |
| `CFrameSnapshotManager_GetPackedEntity` | `0x551580` / `0x43` | Inlined in the verified send paths |
| `CDeltaEntityCache_FindDeltaBits` | `0x5cf4c0` / `0x49` | Inlined at `0xcd77d`–`0xcd7f4` in the delta operation selector `0xcd670` |
| `CServerSideClientBase_SendSnapshot_Job` | `0x5412d0` / `0x5ad` | `0xbc1d0` / `0x3db` |
| `CFrameSnapshotManager_DeleteFrameSnapshot` | `0x550e40` / `0x1f5` | `0xd53d0` / `0x2de` |
| `CServerSideClientBase_ProcessBaselineAck_Internal` | `0x52c670` / `0x324` | `0xc67b0` / `0x292` |

On Windows, `SendSnapshot_Job` passes `[job+0x8]` as the destination `CClientFrame*` at `0xbc265`. The two wrappers supply the address of this argument structure at offset `0xd0` in `CServerSideClient::CSendJob_Regular`. `SendSnapshotJob` is the name used for that argument structure in the records.

The Windows `DeleteFrameSnapshot` entry takes a third argument for the deletion mode and can queue a `Delete Frame Snapshot` job. The entity-release body is at `0xd56b0`. The Windows ACK wrapper calls its internal helper at `0xc674e`, and the delayed callback tail-jumps to the same helper at `0xca75a`.

## Packed-entity lookup coverage

On Linux, the first 14 bytes of each lookup lie inside its own function. The code cross-references target the entries, with no external references found into either overwritten range. The full set of direct calls to `GetPackedEntity` in the analyzed image is:

| Caller | Call sites |
| --- | --- |
| Enter PVS `0x548240` | `0x548629` |
| `WriteDeltaEntities` `0x54a900` | `0x54b498`, `0x54b50a`, `0x54b7a7`, `0x54b809`, `0x54c378`, `0x54c437` |
| `0x5a62d0` | `0x5a6370` |
| `0x5c23e0` | `0x5c25d1`, `0x5c2771` |

Linux also has direct block-table accesses. `0x544db0`, `0x544f30`, `0x545710`, the enter-PVS path at `0x54828e` and `WriteDeltaEntities` at `0x54b8b1` use entry metadata such as server class and serial. Other accesses read or copy the packed pointer itself. In particular, `0x5c23e0` can compare the original packed pointers before reaching its calls to the lookup. The entry hook therefore covers the calls in the table and leaves those direct reads in place.

On Windows, `WriteDeltaEntities` at `0xcfc20` loads packed pointers from indexed entries at `0xd026a`–`0xd02ec` and `0xd058b`–`0xd063e`. Enter PVS at `0xcd850` reads the baseline packed pointer through the block table at `0xcda75`. The selector at `0xcd670` and the path at `0xcddf0` use direct class and serial lookups. The static scan also found the same block-table indexing in the ACK helper `0xc67b0`, and at `0xced60`, `0xd5010`, `0xd59d0`, `0xd6a70`, `0xd7440`, `0xd83c0`, `0xd9b00`, `0xd9c10`, `0xe2c30`, `0xe4900`, `0x11fb50`, `0x120000`, `0x1212e0`, `0x121a50`, `0x12aba0`, `0x131fd0`, and `0x134680`. These sites include metadata reads, allocation and copying as well as packed reads. Runtime coverage of the send paths remains untested.

## Members and generation

All 12 requested member offsets match across the two binaries. The snapshot block table occupies `0x10` through `0x8f` and contains 16 pointers. Each block holds 1,024 entries of 32 bytes, with the packed pointer, serial and server class at `+0`, `+8` and `+16`. `ServerClass.m_pFlattenedSerializer` in the issue maps to `ServerClass_m_flattenedSerializer`, the SDK name for the embedded 16-byte `FlattenedSerializerDesc_t` at `+0x18`.

The CS2FOW generator emits the engine binary size and CRC32 with the available function RVAs and member offsets for each platform. For 14201b, this includes all 11 runtime keys on Linux and 9 on Windows, plus all eight P1 offsets on both platforms. The current CS2FOW consumer still requires both lookup hooks to enable off-map encoding and uses snapshot removal on Windows. The P1 offsets are also available in the game-symbol snapshot. The current plugin still uses its header constants for those members.

## Cross-version discovery

The [finder](../ida_preprocessor_scripts/find-CS2FOW-SnapshotNetworking.py) searches the current engine binary using the previous platform's signatures. When a previous artifact is absent, the 14201b YAML supplies a search pattern. The finder checks unique hits, function entries, callers and related member accesses, then regenerates the records from current instructions. The load feeding the serializer read verifies the zero-offset server class pointer.

If a signature or a structural check fails, use the [fallback Skill](../.claude/skills/find-CS2FOW-SnapshotNetworking/SKILL.md) to review the changed code. Review standalone lookup coverage when compiler inlining changes. Static checks cannot establish runtime hook compatibility.
