---
name: find-CBaseGameStats_Driver_UpdatePerfStats
description: Find the standalone client performance sampling function, or confirm it is inlined in OnClientPreRender.
---

# Find CBaseGameStats_Driver_UpdatePerfStats

## Realworld Function References

- `ida_preprocessor_scripts/references/client/CBaseGameStats_Driver_UpdatePerfStats.windows.yaml`
- `ida_preprocessor_scripts/references/client/CBaseGameStats_Driver_OnClientPreRender.linux.yaml`

The addresses, vtable offsets, and member offsets in these examples are from 14201b. Verify each against the current binary.

## Locate the performance sampler

1. Use the active client IDB and artifact root. If `CBaseGameStats_Driver_UpdatePerfStats.<platform>.yaml` exists in the client artifact directory, preserve it.
2. Read `CBaseGameStats_Driver_OnClientPreRender.<platform>.yaml` in the same directory and decompile its `func_va`.
3. Follow a direct tail jump to its destination. For a wrapper with a normal call, inspect direct callees and confirm which body owns the sampling logic. The sampler reads the current time, updates frame timing samples, and stores the latency returned by an indirect call on a non-null net channel.
4. If the verified sampling body is inside `OnClientPreRender`, finish without writing the optional helper YAML. The downstream latency finder can analyze the callback directly.
5. If the sampling body is a separate function, apply `generate-signature-for-function` to its verified entry point. Use `write-func-as-yaml` to write only `CBaseGameStats_Driver_UpdatePerfStats.<platform>.yaml` with `func_name`, `func_va`, `func_rva`, `func_size`, and `func_sig`. Keep the parent callback artifact intact.

In 14201b the Windows callback tail-jumps to the sampler, and the Linux callback contains the sampling body.
