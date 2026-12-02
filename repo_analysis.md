# Repository analysis — LSPrivilege architecture for non-GKI 4.19

Date: 2026-12-02
Repository: https://github.com/cestrenium/LSPrivilege
Base commit: 9951401 (main)

## Three-layer architecture

| Layer | Location | Role |
|---|---|---|
| Android | `app/` | Kotlin/Compose UI, HOCON profile parse/merge/override, Shizuku UserService |
| Native | `src/core/` | C++23 exploit runtime, ELF `build/native/lsprivilege` launched via `ProcessBuilder` |
| Extractor | `tools/extract_rs/` | Rust; boot.img / OTA / URL → `--format conf` / `--format json` |

The exploit is **CVE-2026-43499**, a PI-futex use-after-free. Stages:
W1 (SELinux enforcing ← 0), W2 (cred/uid 0), W3 (seccomp), handoff to
root child for KernelSU module loading.

## Profile matching

Kernels are matched by **exact `uname -r`**. No match → app refuses to run.
Profiles are HOCON under `app/src/main/assets/kernel_profiles/`:
- `index.conf` — the registry
- `<uname-r>.conf` — one per release
- `execution-*.conf`, `credential-6x.conf`, `kernelsnitch-6x.conf` — shared presets
- `*-template.conf` — reference templates, never matched

## Existing kernel coverage

| Kernel major | Profiles | Notes |
|---|---|---|
| 5.10 | 1 | Sony Xperia 5 IV (SM8450), GKI android12-5.10 |
| 5.15 | 9 | Various, GKI android13-5.15 |
| 6.1 | ~20 | GKI android14-6.1 |
| 6.6 | ~20 | GKI android15-6.6 |
| 6.12 | ~13 | GKI android16-6.12 |
| **4.x** | **0** | **None. No non-GKI profile exists.** |

The target kernel `4.19.157-perf-g79f9ecb73106` would be the first 4.x /
non-GKI profile in the project.

## Profile schema (v2 wire)

Transport is a typed binary struct (magic `0x0D000721`, version 2). HOCON is
the source/edit/export format. Required geometry per route:

| Field group | tcp | select | multicast |
|---|:-:|:-:|:-:|
| offset.init_task / init_cred / root_task_group / selinux_enforcing | R | R | R |
| task_struct.{prio,pi_lock,pi_waiters,pi_blocked_on,cred,seccomp} | R | R | R |
| kernel_major ∈ {5,6}, cred.copy_size, cred.caps_count, bounds | R | R | R |
| route.tcp.compact_waiter / route.mcast.compact_waiter | R | | R |
| route.select.waiter_shift | | R | |
| route.mcast.{waiter_off>0,buffer_size,task_offset,lock_offset}, offset.empty_zero_page, kernelsnitch.mm_struct_sz, cred.ref_count>0 | | | R |

## Compiled-in address layout (target_constants.hpp)

```
kImageTextBase      = 0xffffffc080000000   // ARM64 kernel _text (KASLR'd)
kPageOffset         = 0xffffff8000000000   // linear map
kPhysicalOffset     = 0x80000000           // DRAM base default
kDirectMapBase      = 0xffffff8000000000
kDirectMapEnd       = 0xffffff9000000000
kVmemmapStart       = 0xfffffffe00000000
```

`symbol_image()` always computes `KIMAGE_TEXT_BASE + profile_offset` for every
kernel symbol. KASLR slide is detected at runtime by leaking `nfulnl_logger` /
`boot_id` / `loggers[0..1]` and differencing against these image addresses.

## Critical compatibility findings (preliminary)

### 1. kernel_major validation gate (HARD BLOCK)

`AndroidProfileConfigController.kt:108-109`:
```kotlin
val major = value("kernel_major")
if (major != 5L && major != 6L) invalid += "kernel_major"
```

A 4.19 kernel has `kernel_major = 4`. This is **rejected** by
`validateProfileFields`; the Run button stays disabled and `runExploit`
blocks before starting native. Setting `kernel_major = 5` to bypass this
would misrepresent the kernel to the address-resolution and sanity-check
code, violating the "do not bypass validation" / "do not misrepresent"
constraints. This is a first-class incompatibility that must be reported,
not worked around.

### 2. KIMAGE_TEXT_BASE assumption

`kImageTextBase = 0xffffffc080000000` is the GKI android12+ ARM64 layout
(VA_BITS=39, KASLR range `0xffffffc000000000`–`0xffffffcffffffff`, with the
`0x8000000` slide baked in as the image base for offset math).

Linux 4.19 ARM64 (Qualcomm SM6225) uses the same VA_BITS=39 region
`0xffffffc000000000`–`0xffffffcffffffff` in principle, but:
- KASLR on 4.19 ARM64 was added in 4.6 and is less commonly enabled by
  Qualcomm for 4.19-perf kernels. If KASLR is off, `_text` is at a fixed
  address that may not equal `0xffffffc080000000`.
- The runtime KASLR-slide leak relies on `nfulnl_logger`, `boot_id`,
  `loggers[]` — symbols that must exist in the 4.19 image and be reachable
  through the same info-leak primitives the exploit uses. Their presence
  and the leak primitive's applicability on 4.19 are unverified.

### 3. struct layouts

task_struct / cred / rt_mutex_waiter layouts differ between 4.19 and 5.10+.
The shipped 5.10 profile's task_struct offsets (e.g. `pi_lock = 2156`,
`cred = 1920`, `seccomp = 2120`) are 5.10-specific. 4.19 task_struct is
materially smaller and field positions differ. These must be re-derived
from the 4.19 image / source; they cannot be copied.

### 4. cred template

5.x shipped profiles use `copy_size = 176`, `usage_value = 256`,
`caps_offset = 48`, `caps_count = 3`. 4.19 `struct cred` is smaller
(~160 bytes typical) and the cap field positions differ. The credential
reference-repair slots (`refN_offset`/`refN_image`) point at `root_user`,
`init_user_ns`, `init_groups` — these symbols must be recovered from the
4.19 image.

### 5. SELinux layout

`offset.selinux_enforcing` is `selinux_state.enforcing`. On 4.19 SELinux
uses the older `selinux_state` struct (or in some Qualcomm 4.19 builds,
the legacy `selinux_state` is a single global with `enforcing` at a
specific offset). The `selinux_blob_sizes` / `security_hook_heads` offsets
differ because the LSM list-head consolidation landed in 5.x. 4.19 uses
per-hook list heads (`security_hook_heads` is a different struct / absent).
This affects W1 target selection.

### 6. Exploit backend (CVE-2026-43499)

`src/core/main.cpp:2` labels it "CVE-2026-43499 futex PI UAF exploit".
The PI-futex code path exists in 4.19, but the specific UAF and the
`remove_waiter()` sequence the exploit relies on (see
`src/core/race/threads.cpp:57` and `src/core/race/pi_race.cpp`) depend on
the exact 4.19 rt_mutex/futex implementation, which Qualcomm may have
patched or which may differ structurally from 5.10+. The
`cmp_disasm.py` gate compares 6 attack functions against a baseline binary;
there is no 4.19 baseline. Without a real-device gate, exploit
compatibility is **unverifiable** from firmware alone.

## Next steps

1. Download and verify firmware (firmware_acquisition.md).
2. Extract boot.img, identify kernel image format.
3. Attempt kallsyms recovery from the kernel image.
4. Derive struct offsets from image + source evidence.
5. Generate the profile honestly (kernel_major = 4).
6. Document every field that can and cannot be derived.
7. Report final status: blocked / awaiting device validation / validated.
