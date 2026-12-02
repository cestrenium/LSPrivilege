# Research: Xiaomi Redmi 10C (fog) — LSPrivilege kernel profile

Independent orphan branch for persistent research documentation and recovery
checkpoints for adding non-GKI Linux 4.19 kernel support to LSPrivilege.

## Target

| Field | Value |
|---|---|
| Device | Xiaomi Redmi 10C |
| Codename | `fog` |
| Model | `220333QAG` |
| SoC | Qualcomm Snapdragon 680 (SM6225) |
| Architecture | ARM64 |
| Android | 13 |
| Kernel release | `4.19.157-perf-g79f9ecb73106` |
| Firmware | MIUI V14.0.6.0.TGEIDXM |
| Firmware URL | https://bn.dmiui.com/V14.0.6.0.TGEIDXM/miui_FOGIDGlobal_V14.0.6.0.TGEIDXM_1e9ab6ae93_13.0.zip |
| Expected MD5 | `1e9ab6ae9338d9cd417afc1b5a885db7` |

## Branch layout

| Branch | Purpose |
|---|---|
| `main` | Original application source |
| `feat/redmi-10c-fog` | LSPrivilege application implementation |
| `research/redmi-10c-fog` | This branch — independent research documentation |

This branch is an orphan: it shares no history with `main` or
`feat/redmi-10c-fog`. It holds only text-based research artifacts.

## Documents

- [Firmware acquisition](firmware_acquisition.md)
- [Repository analysis](repo_analysis.md)
- [Kernel image analysis](kernel_image_analysis.md)
- [Kallsyms recovery](kallsyms_recovery.md)
- [Offset derivation](offset_derivation.md)
- [Non-GKI compatibility investigation](non_gki_compatibility.md)
- [Profile generation](profile_generation.md)
- [Validation results](validation_results.md)
- [Tooling](tooling.md)

## Status

See [validation_results.md](validation_results.md) for the current
implementation status. The summary is updated as work progresses.

## Provenance rules

Every derived value records:
- Symbol or field name
- Derived address or offset
- Source binary or partition
- Extraction method
- Validation evidence
- Remaining uncertainty

Values that cannot be reliably recovered are documented as such; no value
is guessed or copied from another device.
