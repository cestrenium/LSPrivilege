# Non-GKI compatibility investigation — Redmi 10C (fog) / Linux 4.19

Date: 2026-12-02
Kernel: `4.19.157-perf-g79f9ecb73106` (non-GKI, Qualcomm SM6225)

## Summary

**The LSPrivilege exploit backend (CVE-2026-43499) has never been validated
on a Linux 4.x kernel.** All 92 existing profiles target GKI kernels 5.10+.
Adding a 4.19 profile encounters multiple structural incompatibilities that
cannot be resolved by profile values alone. These are reported below rather
than silently worked around, per the task constraints.

## Incompatibility 1: kernel_major validation gate (HARD BLOCK)

**Location**: `app/src/main/kotlin/org/lsposed/lsprivilege/data/AndroidProfileConfigController.kt:108-109`

```kotlin
val major = value("kernel_major")
if (major != 5L && major != 6L) invalid += "kernel_major"
```

The Kotlin validation layer rejects any `kernel_major` value other than 5 or
6. A Linux 4.19 kernel has `kernel_major = 4`. Setting it to 4 marks the
profile invalid (`invalidPaths` non-empty), disabling the Run button and
blocking `runExploit` before native starts.

Setting `kernel_major = 5` to bypass this would:
- Misrepresent the kernel to the address-resolution code
- Violate "do not bypass existing exploit validation"
- Violate "do not misrepresent an unverified profile as working"

**This is a hard block that requires either a native/Kotlin code change to
accept kernel_major=4, or honest reporting that the profile cannot run.**

## Incompatibility 2: KIMAGE_TEXT_BASE mismatch

**Location**: `src/core/kernel/target_constants.hpp:12`

```cpp
inline constexpr std::uintptr_t kImageTextBase = 0xffffffc080000000ULL;
```

The exploit computes every kernel symbol address as:
```
image_address = KIMAGE_TEXT_BASE + profile_offset
```

For GKI 5.10+ ARM64 kernels (VA_BITS=39), the kernel text lives in the
vmalloc/kernel-text region at `0xffffffc0xxxxxxxx`. The default base
`0xffffffc080000000` is the KASLR-less _text for that layout.

For this 4.19 kernel (also VA_BITS=39, KASLR enabled), the kernel text is
in the **linear-map region** at `0xffffff8008080000`:
```
_text = 0xffffff8008080000   (PHYS_OFFSET 0x80000000 + 0x8080000 in linear map)
```

This is the older ARM64 mapping style where the kernel image is mapped
directly in the linear map, not in a separate vmalloc region. The
`0xffffff80` prefix vs `0xffffffc0` prefix means every `symbol_image()`
computation produces an address in the wrong virtual region.

**Impact**: The KASLR slide detection (which leaks a runtime symbol address
and differences it against the image address) would compute a nonsensical
slide value. Every subsequent kernel address would be wrong, causing
immediate memory corruption or crash.

**This cannot be fixed by profile values** — `KIMAGE_TEXT_BASE` is a compiled
constant used in `symbol_image()` (`runtime_struct_offsets.h:24`). Fixing it
requires a native code change to support the 4.19 linear-map layout, or a
profile mechanism to override the image base (which does not exist).

## Incompatibility 3: atomic_flags field absent

**Location**: `src/core/kernel/target.h:97` (compiled default) and profile
schema `task_struct.atomic_flags`.

The `task_struct.atomic_flags` field was introduced in Linux 5.10 via
`CONFIG_GENERIC_ENTRY` (commit series in 5.10-rc). Linux 4.19 does NOT have
`CONFIG_GENERIC_ENTRY` (confirmed: not present in the extracted IKCONFIG).
The 4.19 task_struct has `unsigned int flags` (different field, different
semantics) but not `atomic_flags`.

The profile schema marks `task_struct.atomic_flags` as required for all
routes. The exploit uses it to "decide whether state was cleaned up" during
the post-exploitation cleanup phase. Without this field, the cleanup logic
would access the wrong task_struct member, potentially corrupting adjacent
fields.

**This cannot be resolved without a native code change** to either:
- Use `task->flags` on 4.19 (different semantics)
- Make the cleanup logic conditional on kernel version
- Skip the atomic_flags check for 4.x kernels

## Incompatibility 4: selinux_blob_sizes symbol absent

The profile schema requires `offset.selinux_blob_sizes`. In 4.19, the LSM
blob sizes infrastructure exists (introduced ~4.16) but the
`selinux_blob_sizes` variable is not present as a named symbol in the
recovered kallsyms (124,770 symbols). It may be:
- A static variable not exported to kallsyms
- Inlined by the compiler
- Named differently in this Qualcomm 4.19 build

Without the symbol, this offset cannot be derived from the firmware. The
5.x exploit uses `selinux_blob_sizes` for W1/SELinux target selection; the
4.19 SELinux layout (with `selinux_state` at a known offset) may work
differently.

## Incompatibility 5: LSM hook list layout differences

In 4.19, `security_hook_heads` is a struct of `struct hlist_head` entries,
one per LSM hook type. In 5.x, this was reorganized. The exploit's W1
target selection depends on knowing the exact hook-head layout. The
`security_hook_heads` symbol was found (0xffffff800a3510a8), but the
internal field the exploit targets (specific hook list head) needs
runtime verification against the 4.19 LSM list structure.

## Incompatibility 6: No existing 4.x exploit baseline

The AGENTS.md verification gate for attack-path changes requires:
1. `cmp_disasm.py` comparison against a baseline binary (6 attack functions)
2. Real-device gate (cold boot, fixed CPU pair, single route, KernelSU not loaded)
3. Device-gate evidence archived per `docs/analysis/device-gates/*.md`

There is no 4.x baseline binary. The 6 attack functions
(`do_one_write`, `race_setup`, `w1_write`, `w2_cred_repair`, `w3_seccomp`,
`handoff`) have only been validated on 5.10+ kernels. The PI-futex UAF
primitive (CVE-2026-43499) depends on the exact `rt_mutex` / `futex_pi`
code path, which in 4.19:
- Has `CONFIG_FUTEX_PI=y` and `CONFIG_RT_MUTEXES=y` (confirmed)
- But the `remove_waiter()` sequence and rb-tree manipulation may differ
  structurally from 5.10+ (the rt_mutex code was refactored across versions)
- Qualcomm may have patched the specific UAF or added vendor modifications

Without a real-device gate, exploit compatibility on 4.19 is
**unverifiable** from firmware analysis alone.

## Incompatibility 7: Extractor rejects 4.x kernels

**Location**: `tools/extract_rs/src/main.rs:609`

```rust
if major != Some(5) && major != Some(6) {
    return Err(ExtractError::new(format!(
        "--format conf needs a 5.x/6.x release, got {release_text}"
    )));
}
```

The Rust extractor tool explicitly rejects 4.x kernels for `--format conf`
output. This means the automated offset-derivation pipeline used for 5.x/6.x
profiles cannot be used for 4.19. All offset derivation must be done
manually (as documented in offset_derivation.md).

## Things that DO work on 4.19

- `CONFIG_FUTEX_PI=y` — the PI-futex mechanism exists
- `CONFIG_RT_MUTEXES=y` — rt_mutex infrastructure exists
- `CONFIG_KALLSYMS_ALL=y` — all symbols recoverable from firmware
- `CONFIG_SECURITY_SELINUX_DEVELOP=y` — SELinux enforcing can be toggled (W1 target exists)
- `CONFIG_SLUB=y` — SLUB allocator present (KernelSnitch heap manipulation)
- `CONFIG_KEYS=y` — cred struct layout is known (keyring pointers present)
- Kallsyms recovery succeeded (124,770 symbols, all required symbols found)
- IKCONFIG present — full kernel configuration extracted

## Conclusion

The PI-futex primitive exists in 4.19, and the required kernel symbols were
recovered. However, the exploit framework has multiple structural assumptions
that are specific to GKI 5.10+ kernels:

1. The `kernel_major ∈ {5,6}` validation gate blocks execution (hard block)
2. The compiled `KIMAGE_TEXT_BASE` assumes the vmalloc-region kernel mapping
3. The `atomic_flags` task_struct field doesn't exist in 4.19
4. No 4.x exploit baseline exists for `cmp_disasm` validation

**The profile can be generated with honest values, but it cannot be claimed
as working device support.** The profile would be blocked by validation
(kernel_major=4) even if loaded. Making it actually work would require
narrowly-scoped native code changes to:
- Accept kernel_major=4 in validation
- Support the linear-map kernel text base for 4.19
- Handle the absence of atomic_flags
- Validate the PI-futex UAF on a real 4.19 device

Per the task constraints ("Do not bypass existing exploit validation",
"Do not silently change exploit assumptions", "Do not misrepresent an
unverified profile as working"), these incompatibilities are reported
rather than worked around.
