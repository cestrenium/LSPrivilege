# Profile generation — Redmi 10C (fog)

Date: 2026-12-02

## Profile file

`app/src/main/assets/kernel_profiles/4.19.157-perf-g79f9ecb73106.conf`

Registered in `index.conf` as the first entry (before the 5.x profiles,
matching the ascending-version sort order).

## Format

HOCON (Typesafe Config), schema_version = 1, binary wire v2. Follows the
existing profile conventions:
- One route branch (`select_stack`), no unused branches
- `fallback { to = "none" }`
- All task_struct, cred, and offset fields in their respective namespaces
- Explicit `null` for unavailable values (never `0` as placeholder)
- Comments documenting provenance for each derived value

## Route selection

`select_stack` was chosen as the route because:
- It is the most commonly shipped route for 5.x profiles
- It requires the fewest additional fields (no multicast geometry, no
  empty_zero_page dependency beyond the offset)
- The `waiter_shift` value is the only route-specific field needed

The `waiter_shift` could not be derived (requires core_sys_select stack
analysis; the extractor rejects 4.x kernels). It is set to `null`.

## Values not borrowed

Every offset in this profile was derived from the 4.19 firmware binary or
its disassembly. No value was copied from:
- The 5.10 profile (different task_struct layout, different cred size)
- The 5.15 template (different SELinux layout, different KIMAGE_TEXT_BASE)
- Any 6.x profile (different kernel major, different struct layouts)
- The compiled defaults in target.h (those are for 6.x GKI kernels)

The compiled-in defaults in `target.h` and `target_constants.hpp` are for
a 6.x GKI kernel with `_text` at `0xffffffc080000000`. The 4.19 kernel has
`_text` at `0xffffff8008080000` — a different virtual address region.
The profile offsets are relative to the 4.19 `_text`, not the compiled
default.

## What would be needed to make this profile functional

1. **Kotlin validation**: accept `kernel_major = 4` in
   `AndroidProfileConfigController.kt` (or add a 4.x-specific validation path)
2. **Native address base**: support the linear-map kernel text base
   (`0xffffff8008080000`) in `symbol_image()` — either as a profile-overridable
   value or a kernel_major-conditional base
3. **atomic_flags handling**: use `task->flags` (4.19 equivalent) or make
   the cleanup logic conditional on kernel version
4. **Waiter shift derivation**: disassemble `core_sys_select` or extend the
   extractor to support 4.x kernels
5. **Real-device validation**: cold-boot gate on an actual Redmi 10C with
   fixed CPU pair, single route, KernelSU not loaded
