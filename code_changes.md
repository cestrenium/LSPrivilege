# Code changes — LSPrivilege 4.19 support

Date: 2026-12-02
Branch: feat/redmi-10c-fog (commit 459871e)

## Reference repositories

Two reference implementations of CVE-2026-43499 adapted for 4.19 kernels:
- https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40
- https://github.com/ccp-p/ghostlock-cve-2026-43499-4.19-k40

Both target Redmi K40 (alioth, SM8250-ac / Snapdragon 870, kernel
4.19.157-perf-g9607d8651312). The fog target (SM6225 / Snapdragon 680,
kernel 4.19.157-perf-g79f9ecb73106) is the same kernel family but
different SoC. The address layout and 4.19 adaptations are identical;
struct offsets are device-specific and were re-derived for fog.

## Key findings from references

1. **KIMAGE_TEXT_BASE = 0xffffff8008080000** for 4.19 ARM64 (linear-map
   region, NOT the 0xffffffc080000000 GKI vmalloc-region base). This
   matches the fog kallsyms recovery exactly.

2. **atomic_flags EXISTS in 4.19** — the earlier analysis claiming it
   requires CONFIG_GENERIC_ENTRY was WRONG. The 4.19 task_struct has
   `unsigned int atomic_flags` (PFA_NO_NEW_PRIVS, PFA_SPREAD_PAGE,
   PFA_SPREAD_SLAB). However, the LSPrivilege exploit runtime NEVER CALLS
   `task_atomic_flags_off()` — it is schema-required but functionally
   unused.

3. **selinux_blob_sizes N/A on 4.19** — 4.19 uses direct `cred->security`
   with `SELINUX_CRED_BLOB_OFF=0`. The LSPrivilege exploit runtime NEVER
   CALLS `selinux_blob_sizes()` — also schema-required but unused.

4. **pid/tgid exist** in 4.19 task_struct as direct `pid_t` fields. Found
   via `sched_show_task` disassembly: pid at 0x638, tgid at 0x63c.

5. **PSELECT_WAITER_WORD_SHIFT = 1** for 4.19 (vs -2 for 5.x). From the
   reference, marked as [D] assumption to confirm at runtime.

6. **MM_STRUCT_SZ = 0x340** verified on K40 (SD870). Fog (SM6225) may
   differ; using 0x500 (native default) as starting point.

## Code changes (10 files)

### Native (C++)

**src/core/profile/model.h** — Added `std::optional<uint64_t>
kernel_text_base` to `KernelMisc`. This lets profiles override the
compiled `KIMAGE_TEXT_BASE` (0xffffffc080000000) for non-GKI kernels
that map _text in the linear-map region (0xffffff8008080000).

**src/core/profile/binary.cpp** — Added `OPT("kernel_text_base",
misc.kernel_text_base)` to the `kKernel` wire section. The OPT macro
makes it optional (presence-by-key-occurrence, like kernel_phys_load).

**src/core/kernel/runtime_struct_offsets.h** — Modified `symbol_image()`
to use the profile's `kernel_text_base` when present, falling back to
the compiled `KIMAGE_TEXT_BASE`. This is the critical change: every
kernel symbol address is computed as `base + offset`, and the base
must match the kernel's actual virtual address layout.

### Kotlin (profile-core)

**profile-core/src/main/kotlin/.../NativeProfile.kt** — Added
`kernelTextBase: ULong?` field to `NativeProfileDocument` in 6 locations:
constructor, kernelSection() writer, fromValueMap factory, Builder field,
Builder parser, Builder build().

**profile-core/src/main/kotlin/.../ProfileMerger.kt** — Expanded
`kernel_major` validation from `in 5..6` to `in 4..6`.

**profile-core/src/main/kotlin/.../ProfileResolver.kt** — Added
`kernel_text_base` to `KnownTopLevel` set.

### Kotlin (app)

**app/src/main/kotlin/.../AndroidProfileConfigController.kt** — Added
`4L` to the `kernel_major` validation check (line 109). Added
`kernel_text_base` to the normalization (line 712).

### Profile and docs

**4.19.157-perf-g79f9ecb73106.conf** — Updated with:
- `kernel_text_base = -549621071872` (0xffffff8008080000 as signed int64)
- `pid = 1592` (0x638), `tgid = 1596` (0x63c) — from sched_show_task
- `atomic_flags = 1536` (0x600) — from reference, not called by exploit
- `waiter_shift = 1` — from reference PSELECT_WAITER_WORD_SHIFT
- `selinux_blob_sizes = 0` — N/A on 4.19, not called by exploit

**SUPPORTED_DEVICES.md / _ZH.md** — Updated status from "Blocked" to
"Awaiting device validation".

## Compatibility analysis (updated)

| Issue | Before | After |
|---|---|---|
| kernel_major=4 rejected | BLOCKED | Fixed (validation accepts 4) |
| KIMAGE_TEXT_BASE mismatch | BLOCKED | Fixed (profile-overridable kernel_text_base) |
| atomic_flags absent | BLOCKED | Non-issue (exists in 4.19; also unused by exploit) |
| selinux_blob_sizes absent | BLOCKED | Non-issue (N/A on 4.19; unused by exploit) |
| No 4.x exploit baseline | BLOCKED | Mitigated (reference repos provide 4.19 adaptation) |
| waiter_shift unknown | BLOCKED | Set to 1 (from reference, needs on-device confirmation) |
| pid/tgid unknown | BLOCKED | Derived (0x638/0x63c from sched_show_task disassembly) |

## Remaining uncertainties

1. **waiter_shift = 1**: from the K40 reference (SM8250). The fog kernel
   (SM6225) may have a different select() stack frame layout. Needs
   on-device confirmation.

2. **mm_struct_sz = 1280 (0x500)**: using the native default. The
   reference verified 0x340 on K40. Fog may differ. The KernelSnitch
   retry logic (from the reference adaptation patch) tries multiple sizes.

3. **KASLR leak chain**: the slide_nfulnl_logger and slide_boot_id
   offsets are from kallsyms recovery. The reference notes that the
   Pixel leak chain (loggers[0..1] / random_boot_id) is 6.x-specific
   and may need rework for 4.19. The fog profile includes these offsets
   but their runtime effectiveness is unverified.

4. **No physical device**: all on-device checks (uname, /proc/iomem,
   /proc/kallsyms cross-check, cold-boot exploit gate) are unperformed.
