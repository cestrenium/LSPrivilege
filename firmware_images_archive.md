# Firmware images archive — Redmi 10C (fog)

Date: 2026-12-02
Firmware: MIUI V14.0.6.0.TGEIDXM
Firmware MD5: `1e9ab6ae9338d9cd417afc1b5a885db7`
Firmware URL: `https://bn.d.miui.com/V14.0.6.0.TGEIDXM/miui_FOGIDGlobal_V14.0.6.0.TGEIDXM_1e9ab6ae93_13.0.zip`

## Archive

**File**: `fog_kernel_images.tar.xz` (34 MB)
**SHA256**: `91237e8b24bd2aeba8df092fd21f8225ae10151f65014ce81be45f23563fe825`
**Created with**: `payload-dumper-go` v2.1.0 (AVX2 variant) + `tar -J` (xz with multi-threading)

## Contents

| File | Size | SHA256 | Description |
|---|---|---|---|
| `boot.img` | 96 MB | `c4c24af3e009ac5f6d8ad401e05f0af7a91116bc942846807e59d272ccc14250` | Android boot image v3 (kernel gzip-compressed, ramdisk) |
| `vendor_boot.img` | 96 MB | `5750589f989e95401ebcd0d698722f481eb447f25c94646e42e9928839fdcebd` | Vendor boot image (vendor ramdisk, modules) |
| `dtbo.img` | 8 MB | `b9c78f9ca7efdcf321b6cedfa1f9214ed1ae66ab90b940d189d0593b1ee78fb8` | Device tree blob overlay |

## How to regenerate

```sh
# Download firmware
wget -O firmware.zip \
  "https://bn.d.miui.com/V14.0.6.0.TGEIDXM/miui_FOGIDGlobal_V14.0.6.0.TGEIDXM_1e9ab6ae93_13.0.zip"

# Verify MD5
md5sum firmware.zip  # should be 1e9ab6ae9338d9cd417afc1b5a885db7

# Extract payload.bin
unzip firmware.zip payload.bin

# Extract kernel-related images using payload-dumper-go
payload-dumper-go -o output -partitions boot,vendor_boot,dtbo payload.bin

# Archive
tar cfJ fog_kernel_images.tar.xz -C output boot.img vendor_boot.img dtbo.img
```

## Boot.img details

- Header version: 3 (`ANDROID!` magic)
- kernel_size: 19,344,904 bytes (gzip compressed)
- ramdisk_size: 15,653,564 bytes
- os_version: 0x1800018a (Android 13)
- Decompressed kernel: 43,938,304 bytes (ARM64 Image)
- Kernel version: `4.19.157-perf-g79f9ecb73106`
- Build: clang 10.0.7, SMP PREEMPT, built 2024-10-10

## Why these images are archived

These are the kernel-related partitions needed to:
1. Extract and decompress the kernel Image
2. Recover kallsyms (via vmlinux-to-elf)
3. Derive kernel symbol offsets and struct field offsets
4. Analyze the pselect/futex call chains for waiter_shift derivation
5. Cross-check any future on-device runtime addresses

The full firmware (3.3 GB) is not archived — only the 200 MB of kernel-related
images (compressed to 34 MB). The full firmware can always be re-downloaded from
the official Xiaomi URL above.
