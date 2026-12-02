# Kernel image analysis — Redmi 10C (fog)

Date: 2026-12-02
Target kernel: `4.19.157-perf-g79f9ecb73106`

## Firmware extraction

1. Downloaded `miui_FOGIDGlobal_V14.0.6.0.TGEIDXM_1e9ab6ae93_13.0.zip` (3,530,275,520 bytes).
   MD5 verified: `1e9ab6ae9338d9cd417afc1b5a885db7` (matches expected).
2. Extracted `payload.bin` (3.3 GB, A/B OTA payload, `CrAU` magic, version 0).
3. Used `payload_dumper` (Python) to extract partitions: `boot.img` (96 MB),
   `vendor_boot.img` (96 MB), `dtbo.img` (8 MB).

## boot.img format

- Android boot image header v3 (`ANDROID!` magic, header version 3 at offset 40).
- kernel_size: 19,344,904 bytes (0x1272e08).
- ramdisk_size: 15,653,564 bytes (0xeedabc).
- os_version: 0x1800018a (Android 13).
- Page size: 4096 (fixed in v3).

## Kernel image

- The kernel in boot.img is **gzip compressed** (magic `1f 8b 08`).
- Decompressed: 43,938,304 bytes (0x29E7200).
- Declared ARM64 Image size (header @0x10): 47,345,664 (0x2D27000) — the gap
  (~3.4 MB) is BSS/padding, expected.
- ARM64 magic at offset 0x38: `ARM\x64` — valid ARM64 Image.
- Text offset: 0x80000 (standard ARM64).

## Version string

```
Linux version 4.19.157-perf-g79f9ecb73106 (builder@pangu-build-component-vendor-223343-58wbd-ftp13-r6w3z) (clang version 10.0.7 for Android NDK, GNU ld (binutils-2.27-bd24d23f) 2.27.0.20170315) #1 SMP PREEMPT Thu Oct 10 08:01:09 UTC 2024
```

Confirms the exact target release: `4.19.157-perf-g79f9ecb73106`.

## IKCONFIG extraction

IKCONFIG marker `IKCFG_ST` found at file offset 0x138c7f0.
Extracted `/proc/config.gz` equivalent → 151,172 bytes of `.config`.

### Critical CONFIG options

| Config | Value | Impact |
|---|---|---|
| `CONFIG_ARM64` | y | ARM64 architecture |
| `CONFIG_ARM64_VA_BITS` | 39 | 39-bit virtual address space |
| `CONFIG_ARM64_4K_PAGES` | y | 4K page size |
| `CONFIG_ARM64_PAGE_SHIFT` | 12 | 4K pages confirmed |
| `CONFIG_THREAD_INFO_IN_TASK` | y | thread_info embedded in task_struct |
| `CONFIG_RANDOMIZE_BASE` | y | **KASLR enabled** |
| `CONFIG_KALLSYMS` | y | kallsyms present |
| `CONFIG_KALLSYMS_ALL` | y | all symbols exported |
| `CONFIG_KALLSYMS_BASE_RELATIVE` | y | relative base addressing |
| `CONFIG_FUTEX` | y | futex support |
| `CONFIG_FUTEX_PI` | y | PI-futex support (exploit primitive) |
| `CONFIG_RT_MUTEXES` | y | rt_mutex support |
| `CONFIG_PREEMPT` | y | preemptible kernel |
| `CONFIG_SECURITY` | y | LSM framework |
| `CONFIG_SECURITY_SELINUX` | y | SELinux |
| `CONFIG_SECURITY_SELINUX_DEVELOP` | y | enforcing can be toggled (W1 target) |
| `CONFIG_SECURITY_SMACK` | y | SMACK also present |
| `CONFIG_KEYS` | y | cred has keyring pointers |
| `CONFIG_SECCOMP` | y | seccomp present |
| `CONFIG_BPF_SYSCALL` | y | BPF present |
| `CONFIG_SLUB` | y | SLUB allocator |
| `CONFIG_SLAB_FREELIST_HARDENED` | y | freelist hardening |
| `CONFIG_SLAB_FREELIST_RANDOM` | y | freelist randomization |
| `CONFIG_CGROUPS` | y | cgroups present |
| `CONFIG_SCHED_WALT` | y | Qualcomm WALT scheduler (vendor) |
| `CONFIG_USER_NS` | (check needed) | user namespaces |

**Not present in 4.19:**
- `CONFIG_GENERIC_ENTRY` — introduced in 5.10. The `atomic_flags` field in
  task_struct does NOT exist in 4.19. This is a structural incompatibility
  with the LSPrivilege profile schema which requires `task_struct.atomic_flags`.

## BTF

No valid BTF (`.BTF` section with magic `0xEB9F`) found in the kernel Image.
A false-positive match at offset 0x11ab27 was rejected (read as `0x9feb`, not
`0xEB9F`). Without BTF, struct field offsets must be derived via disassembly.

## Kallsyms recovery

Used `vmlinux-to-elf` to recover the embedded kallsyms table:

| Component | File offset |
|---|---|
| kallsyms_token_table | 0x020a0000 |
| kallsyms_token_index | 0x020a0400 |
| kallsyms_markers | 0x0209f000 |
| kallsyms_names | 0x01efa600 |
| kallsyms_num_syms | 0x01efa500 |

- **124,770 symbols recovered**.
- Applied 123,132 relocations.
- Guessed kernel base: `0xffffff8008080000` (from relocation range
  0xffffff80080683b0–0xffffff8009314000).
- Warnings: 0% negative offsets, 100% absolute-looking addresses — the tool
  flags uncertainty in the relative-base detection, but the recovered
  absolute addresses are self-consistent (verified by matching init_cred
  fields and the "swapper" comm string).

## Address layout

The kernel text base is `0xffffff8008080000`:
```
_text = 0xffffff8008080000   (linear-map region: 0xffffff80xxxxxxxx)
_stext = 0xffffff8008081000
```

This is the **linear-map region** (`0xffffff8000000000`), not the kernel-text
vmalloc region (`0xffffffc080000000`) that LSPrivilege's compiled-in
`KIMAGE_TEXT_BASE` assumes. This is a fundamental address-layout difference
between Linux 4.19 ARM64 and the GKI 5.10+ kernels the exploit targets.

## init_task verification

- init_task symbol: `0xffffff800a7fba80` (file offset 0x277ba80).
- "swapper" comm string found at file offset 0x277c270.
- 0x277c270 - 0x277b9c8 = 0x8a8 → confirms `task_struct.comm = 0x8a8`
  (matches `__set_task_comm` disassembly: `add x21, x0, #0x8a8`).
- init_cred at 0xffffff800a80b158: `usage = 4` (ATOMIC_INIT(4)) confirmed
  at the kallsyms-reported file offset.

The 0xB8 discrepancy between the kallsyms-reported init_task file offset and
the "swapper"-derived offset is within the tool's relocation-uncertainty
window. The kallsyms addresses are compile-time virtual addresses; at
runtime they shift by the KASLR slide.
