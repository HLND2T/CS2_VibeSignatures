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

## Annotated disassembly for fallback analysis

These selected x86-64 instructions come from the locked 14201b binaries. Each cell starts with an RVA. Branch targets are also RVAs. Rows show related operations and can skip instructions or cross function boundaries. Match the flow of values in the current build. Registers, instruction order and displacements can change.

### SendSnapshot_Job and the destination frame

Trace both regular job wrappers to their shared callee. In the worker, follow the second argument to the frame load and then to the third argument of `WriteDeltaEntities`. On Windows the wrapper's embedded job starts at `+0xd0`. Measure `SendSnapshotJob_m_pFrame` from the job pointer itself.

| Evidence | Windows | Linux |
| --- | --- | --- |
| First wrapper | `0xb8f6e  call 0xbc1d0` | `0x5418c9  call 0x5412d0` |
| Second wrapper | `0xbe9a4  call 0xbc1d0` | `0x54190c  call 0x5412d0` |
| Save the job pointer | `0xbc1db  mov rdi, rdx` | `0x5412dc  mov r12, rsi` |
| Load the destination frame | `0xbc265  mov r8, qword ptr [rdi + 8]` | `0x54133f  mov rdx, qword ptr [r12 + 8]` |
| Call WriteDeltaEntities | `0xbc28c  call 0xcfc20` | `0x541359  call 0x54a900` |

### ProcessBaselineAck_Internal and the baseline fields

Follow both transfers to the same function head. The baseline pointer feeds an indexed load. The frame tick and the pending update tick have different base objects. Use the reset to distinguish the latter. The Linux bitset example comes from `WriteDeltaEntities`, where the clear length is `0x800` bytes.

| Evidence | Windows | Linux |
| --- | --- | --- |
| Wrapper or callback call | `0xc674e  call 0xc67b0` | `0x52ca2b  call 0x52c670` |
| Tail jump to the same entry | `0xca75a  jmp 0xc67b0` | `0x52c9aa  jmp 0x52c670` |
| Address of m_BaselinesSent | `0xc68b6  lea r9, [rdi + 0x1d4]` | `0x54bfe0  lea rcx, [rax + 0x1d4]` |
| Load m_pBaseline | `0xc6921  mov rax, qword ptr [rdi + 0x1c8]` | `0x52c710  mov rdi, qword ptr [r13 + 0x1c8]` |
| Select a baseline | `0xc6928  mov rcx, qword ptr [rax + r15]` | `0x52c717  mov rsi, qword ptr [rdi + rsi*8]` |
| Write CFrameSnapshot.m_nTickCount | `0xc69c8  mov dword ptr [rcx + 4], eax` | `0x52c823  mov dword ptr [rax + 4], edx` |
| Reset m_nBaselineUpdateTick | `0xc69d4  mov dword ptr [rdi + 0x1d0], 0xffffffff` | `0x52c830  mov dword ptr [r13 + 0x1d0], 0xffffffff` |

### DeleteFrameSnapshot and the release loop

On Windows follow xrefs to `Delete Frame Snapshot` to the scheduling function. It saves the mode argument at `0xd53ec` (`movzx r12d, r8b`) and can call the release worker at `0xd568c` (`call 0xd56b0`). Record the scheduling entry. The Windows instructions below belong to the worker. On Linux the release loop is inside the deletion function itself.

| Evidence | Windows | Linux |
| --- | --- | --- |
| Read m_nNumEntities | `0xd56c0  mov eax, dword ptr [rdx + 0x90]` | `0x550e51  mov eax, dword ptr [rsi + 0x90]` |
| Update PackedEntity.m_nRefCount | `0xd5784  lock xadd dword ptr [rbx + 0x1c], eax` | `0x550ee5  lock xadd dword ptr [r12 + 0x1c], edi` |
| Check the previous count | `0xd5789  sub eax, 1` | `0x550eec  cmp edi, 1` |
| Skip release if references remain | `0xd578c  jg 0xd57a3` | `0x550eef  jg 0x550f05` |

### GetPackedEntity and inline block indexing

The Linux enter-PVS path calls the standalone lookup at `0x548629` (`call 0x551580`). Compare its callee with the inline sequence inside Windows `WriteDeltaEntities`. Trace the block index, 32-byte entry stride and final pointer read. A read of the serial or class alone does not establish a packed pointer lookup.

| Evidence | Windows | Linux |
| --- | --- | --- |
| Divide index by 1024 | `0xd026a  sar edx, 0xa` | `0x55159d  sar eax, 0xa` |
| Select within the block with sign handling | `0xd0270  and eax, 0x800003ff` | `0x5515a0  and edx, 0x3ff` |
| Scale the entry index | `0xd0288  shl rdx, 5` | `0x5515ad  shl rdx, 5` |
| Access CFrameSnapshot.m_pEntityBlocks | `0xd0283  mov rax, qword ptr [r8 + r9*8 + 0x10]` | `0x5515b1  add rdx, qword ptr [rcx + rax*8 + 0x10]` |
| Read the packed pointer | `0xd028c  mov rax, qword ptr [rdx + rax]` | `0x5515b6  mov rax, qword ptr [rdx]` |

The Windows release worker independently takes the table address at `0xd5713` (`lea r14, [r13 + 0x10]`). This is the member signature site. The inline sequence above corroborates the displacement.

### FindDeltaBits and inline cache traversal

Linux calls the lookup at `0x544efc` (`call 0x5cf4c0`). On Windows the selector performs the same traversal internally. Confirm the miss sentinel, linked-list walk and **both** hit results. The Windows selector also chooses the delta operation, so its entry cannot stand in for the optional lookup.

| Evidence | Windows | Linux |
| --- | --- | --- |
| Initialize the output count | `0xcd77d  mov dword ptr [r8 + 0x8e8], 0xffffffff` | `0x5cf4c0  mov dword ptr [rcx], 0xffffffff` |
| Load the bucket head | `0xcd795  mov rcx, qword ptr [r9 + rcx*8 + 0x2c1bf0]` | `0x5cf4d2  mov rax, qword ptr [rdi + rsi*8 + 0x10]` |
| Compare the node key | `0xcd7a2  cmp dword ptr [rcx + 8], edx` | `0x5cf4e8  cmp dword ptr [rax + 8], edx` |
| Follow the next pointer on mismatch | `0xcd7a7  mov rcx, qword ptr [rcx]` | `0x5cf4e0  mov rax, qword ptr [rax]` |
| Read the count on hit | `0xcd7dc  mov eax, dword ptr [rcx + 0xc]` | `0x5cf4ed  mov edx, dword ptr [rax + 0xc]` |
| Publish the count | `0xcd7df  mov dword ptr [r8 + 0x8e8], eax` | `0x5cf4f4  mov dword ptr [rcx], edx` |
| Compute the data pointer | `0xcd7e6  lea rax, [rcx + 0x10]` | `0x5cf4f0  add rax, 0x10` |

### PackedEntity and ServerClass

The first two rows come from memory accounting on Windows and cleanup on Linux. Linux saves the packed object with `mov rbx, rdi` at `0x59fe5b`. The last three rows show a separate serializer access. Follow the loaded pointer into both halves of the descriptor. This distinguishes two uses of `+0x20` on different objects and provides evidence for the zero offset, which has no displacement bytes to sign.

| Evidence | Windows | Linux |
| --- | --- | --- |
| PackedEntity.m_pSerializedEntity | `0xd9d1d  mov r8, qword ptr [rsi + 0x20]` | `0x59fe57  mov rsi, qword ptr [rdi + 0x20]` |
| PackedEntity.m_pChangeFrameList | `0xd9d3c  mov rax, qword ptr [rsi + 0x10]` | `0x59fe7b  mov r12, qword ptr [rbx + 0x10]` |
| PackedEntity.m_pServerClass | `0xce527  mov rcx, qword ptr [r9]` | `0x549070  mov rdx, qword ptr [rax]` |
| ServerClass.m_flattenedSerializer first half | `0xce52a  mov rax, qword ptr [rcx + 0x18]` | `0x549073  mov rcx, qword ptr [rdx + 0x18]` |
| Descriptor second half | `0xce533  mov rax, qword ptr [rcx + 0x20]` | `0x549077  mov rdx, qword ptr [rdx + 0x20]` |

If the class load moves away from the descriptor read, trace the defining register across intervening instructions and verify its base. If the current code uses a displacement, recover that value and generate its signature. If the data flow remains ambiguous, report the unresolved record.
