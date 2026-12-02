# Tooling — Redmi 10C (fog) research

Date: 2026-12-02

## Sandbox environment

- Linux sandbox, no root access
- Python 3 (venv), pip available
- Standard tools: git, curl, wget, unzip, file, readelf, objdump, nm, strings, xz
- No: axel, lz4, cpio, 7z, gh (installed as static binary)
- No: Android NDK, JDK, Gradle, Rust/Cargo

## Tools installed (userspace)

| Tool | Version | Purpose |
|---|---|---|
| `payload_dumper` (pip) | 0.3.0 | Extract partitions from payload.bin |
| `vmlinux-to-elf` (pip) | 1.4.0 | Recover kallsyms from ARM64 Image, produce ELF |
| `capstone` (pip) | 5.0.9 | ARM64 disassembly for struct offset derivation |
| `gh` (static binary) | 2.63.2 | GitHub CLI (installed to ~/.venv/bin/) |

## Firmware download

- URL: `https://bn.d.miui.com/V14.0.6.0.TGEIDXM/miui_FOGIDGlobal_V14.0.6.0.TGEIDXM_1e9ab6ae93_13.0.zip`
- Host: `bn.d.miui.com` (CDN via Alibaba Kunlun)
- Note: the sandbox DNS initially failed for `bn.dmiui.com` (wrong hostname —
  the correct host is `bn.d.miui.com` with a dot between `d` and `miui`)
- Downloaded with `wget -c` (single connection, ~30 MB/s, ~2 min for 3.3 GB)
- `axel` not available; wget with resume was sufficient

## Extraction pipeline

1. `unzip payload.bin` from firmware ZIP (7 entries total)
2. `payload_dumper` Python library to extract boot.img, vendor_boot.img, dtbo.img
3. Python script to parse boot.img v3 header and extract gzip-compressed kernel
4. Python gzip decompression → raw ARM64 Image (43.9 MB)
5. `vmlinux-to-elf Image Image.elf` → ELF with 124,770 recovered symbols
6. `nm Image.elf` → symbol table for offset lookup
7. Python + capstone → disassembly of key functions for struct offset derivation
8. Python to search for `IKCFG_ST`/`IKCFG_ED` markers → gzip-decompress kernel config

## Key scripts (in sandbox /home/z/my-project/scripts/)

- `extract_payload.py` — extract boot.img from payload.bin
- `unpack_bootimg.py` — parse boot.img v3 header, extract kernel/ramdisk
- `disasm_offsets.py` — capstone-based disassembly for struct offset derivation

## Limitations

- **No NDK**: native build not possible in sandbox; relies on GitHub Actions
- **No Gradle/JDK**: Android app build not possible in sandbox
- **No Rust/Cargo**: extractor build not possible in sandbox
- **Token scope**: fine-grained PAT lacks `pull_requests:write` and
  `actions:write` — cannot create PR or trigger workflows programmatically
- **No physical device**: on-device validation not possible

## Unresolved issues

1. `task_struct.pid` and `task_struct.tgid` direct field offsets not
   isolated from disassembly (4.19 accesses via pids[] array)
2. `offset.selinux_blob_sizes` symbol not in recovered kallsyms
3. `route.select_stack.waiter_shift` not derived (requires core_sys_select
   stack frame analysis; extractor rejects 4.x at main.rs:609)
4. Native build and GitHub Actions not triggered (token limitations)
