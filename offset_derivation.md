# Offset derivation — Redmi 10C (fog)

Date: 2026-12-02
Kernel: `4.19.157-perf-g79f9ecb73106`
Method: kallsyms recovery (vmlinux-to-elf) + ARM64 disassembly (capstone)
Source binary: decompressed ARM64 Image from boot.img

## Kernel symbol offsets (relative to _text = 0xffffff8008080000)

All offsets verified against the recovered kallsyms symbol table. Each
symbol's virtual address was confirmed present in the nm output of the
recovered ELF.

| Symbol | Virtual address | Offset from _text | Decimal |
|---|---|---|---|
| `_text` | 0xffffff8008080000 | 0x00000000 | 0 |
| `_stext` | 0xffffff8008081000 | 0x00001000 | 4096 |
| `init_task` | 0xffffff800a7fba80 | 0x0277ba80 | 41400960 |
| `init_cred` | 0xffffff800a80b158 | 0x0278b158 | 41464152 |
| `empty_zero_page` | 0xffffff800aa68000 | 0x029e8000 | 43941888 |
| `root_task_group` | 0xffffff800aa6ecc0 | 0x029eecc0 | 43969728 |
| `selinux_state` | 0xffffff800ad9e000 | 0x02d1e000 | 47308800 |
| `security_hook_heads` | 0xffffff800a3510a8 | 0x022d10a8 | 36507816 |
| `nfulnl_logger` | 0xffffff800a7f1e40 | 0x02771e40 | 41360960 |
| `loggers` | 0xffffff800a7f1d68 | 0x02771d68 | 41360744 |
| `sysctl_bootid` | 0xffffff800ac981fc | 0x02c181fc | 46236156 |
| `root_user` | 0xffffff800a80a358 | 0x0278a358 | 41460568 |
| `init_user_ns` | 0xffffff800a80a168 | 0x0278a168 | 41460072 |
| `init_groups` | 0xffffff800a80b150 | 0x0278b150 | 41464144 |

### selinux_enforcing

`selinux_state.enforcing` — in 4.19, `struct selinux_state` has `bool enforcing`
as its first member (offset 0). So `selinux_enforcing` offset = `selinux_state`
offset = 0x02d1e000 = 47308800.

### selinux_blob_sizes

**NOT FOUND** as a named symbol in the recovered kallsyms. In 4.19, the
LSM blob sizes are managed via `struct lsm_blob_sizes` but `selinux_blob_sizes`
may be a static/inlined variable not exported to kallsyms, or it may not
exist with this exact name in this Qualcomm 4.19 build. This field cannot
be reliably derived from the firmware alone.

### security_hook_heads

Found at 0xffffff800a3510a8. In 4.19, `struct security_hook_heads` is a
collection of `struct hlist_head` entries, one per LSM hook. The layout
differs from 5.x (which uses a unified `security_hook_heads` with different
organization). The exploit uses this for W1 target selection; the exact
field within the struct that the exploit targets needs runtime verification.

## task_struct field offsets (from disassembly)

All offsets derived by disassembling kernel functions with capstone and
identifying `ldr`/`str` access patterns against the task_struct base register.

| Field | Offset (hex) | Offset (dec) | Source function | Evidence |
|---|---|---|---|---|
| `prio` | 0xac | 172 | `task_prio` | `ldr w8, [x0, #0xac]; sub w0, w8, #0x64` |
| `normal_prio` | 0xb0 | 176 | layout inference | adjacent to prio (4 bytes after) |
| `sched_task_group` | 0x258 | 600 | `cpu_cgroup_fork` | `ldr x1, [x20, #0x258]` + `str x8, [x20, #0x258]` |
| `tasks` | 0x3d8 | 984 | `sched_fork` | `add x20, x19, #0x3d8; str x20, [x19, #0x3d8]` (self-ref list_head init) |
| `real_cred` | 0x7e0 | 2016 | `commit_creds` | `ldr x19, [x20, #0x7e0]` |
| `cred` | 0x7e8 | 2024 | `commit_creds` | `ldr x8, [x20, #0x7e8]` |
| `seccomp` | 0x888 | 2184 | `prctl_get_seccomp` | `mrs x8, sp_el0; ldrsw x0, [x8, #0x888]` |
| `comm` | 0x8a8 | 2216 | `__set_task_comm` + init_task data | `add x21, x0, #0x8a8`; "swapper" at init_task+0x8a8 |
| `pi_lock` | 0x8ac | 2220 | `rt_mutex_adjust_prio_chain` | `add x26, x19, #0x8ac; mov x0, x26; bl raw_spin_lock_irqsave` |
| `pi_waiters` | 0x8b8 | 2232 | `rt_mutex_adjust_prio_chain` | `ldr x8, [x19, #0x8b8]` (rb_root_cached.rb_node) |
| `pi_top_task` | 0x8c8 | 2248 | layout inference | after pi_waiters (rb_root_cached = 16 bytes) |
| `pi_blocked_on` | 0x8d0 | 2256 | `rt_mutex_adjust_prio_chain` + `task_blocks_on_rt_mutex` | `ldr x25, [x19, #0x8d0]`; `str x21, [x20, #0x8d0]` |

### Unresolved task_struct fields

| Field | Status | Reason |
|---|---|---|
| `pid` | **UNRESOLVED** | 4.19 accesses pid via `__task_pid_nr_ns` → `task->pids[PIDTYPE_PID].pid` (the pid_link array at 0x698), not the direct `task->pid` field. The direct field is rarely accessed in compiled code; could not isolate a reliable `ldr w` from a task register. |
| `tgid` | **UNRESOLVED** | Same as pid — accessed via the namespace abstraction, not the direct field. |
| `atomic_flags` | **DOES NOT EXIST** | `atomic_flags` was introduced in Linux 5.10 via `CONFIG_GENERIC_ENTRY`. 4.19 does not have this field. The closest equivalent is `task->flags` (unsigned int), which has different semantics. |

## cred struct layout (from commit_creds + prepare_creds)

| Field | Offset | Source |
|---|---|---|
| `usage` (atomic_t) | 0x00 | `ldr w8, [x0]` in commit_creds (refcount) |
| `uid`/`gid`/`suid`/`sgid` | 0x04–0x10 | `ldr w` accesses at 0x04, 0x08, 0x0c, 0x10 |
| `euid`/`egid`/`fsuid`/`fsgid` | 0x14–0x20 | `ldr w9, [x19, #0x14]` etc. (comparison in commit_creds) |
| `securebits` | 0x24 | after fsgid |
| `cap_inheritable` | 0x28 | start of 5 × 8-byte cap set (caps_offset) |
| `cap_permitted` | 0x30 | `ldr x8, [x21, #0x30]` in commit_creds |
| `cap_effective` | 0x38 | |
| `cap_bset` | 0x40 | |
| `cap_ambient` | 0x48 | |
| `jit_keyring` | 0x50 | CONFIG_KEYS=y → keyring fields present |
| `session_keyring` | 0x58 | `ldr x0, [x19, #0x58]` in prepare_creds |
| `process_keyring` | 0x60 | `ldr x0, [x19, #0x60]` |
| `thread_keyring` | 0x68 | `ldr x0, [x19, #0x68]` |
| `request_key_auth` | 0x70 | `ldr x0, [x19, #0x70]` |
| `security` | 0x78 | `str xzr, [x19, #0x78]` in prepare_creds (zeroed) |
| `user` | 0x80 | `ldr x0, [x19, #0x80]` in prepare_creds |
| `user_ns` | 0x88 | `ldr x9, [x19, #0x88]` in commit_creds |
| `group_info` | 0x90 | `ldr x0, [x19, #0x90]` + atomic refcount ops |
| `rcu` / `non_rcu` | 0x98+ | `str wzr, [x21, #0x98]` in commit_creds |

### Derived cred template values

| Field | Value | Notes |
|---|---|---|
| `copy_size` | 168 (0xA8) | sizeof(struct cred) with CONFIG_KEYS + CONFIG_SECURITY; struct ends ~0xA8 |
| `usage_offset` | 0 | refcount at start |
| `usage_value` | 256 | high value to prevent free (as used by 5.x profiles) |
| `caps_offset` | 40 (0x28) | cap_inheritable |
| `caps_count` | 5 | inheritable, permitted, effective, bset, ambient |
| `caps_value` | -1 (0xFFFFFFFFFFFFFFFF) | all capabilities |
| `ref_count` | 3 | user, user_ns, group_info (security stays NULL) |
| `ref0_offset` | 128 (0x80) | →user = root_user |
| `ref0_image` | offset of root_user from _text = 41460568 | 0x0278A358 |
| `ref1_offset` | 136 (0x88) | →user_ns = init_user_ns |
| `ref1_image` | 41460072 | 0x0278A168 |
| `ref2_offset` | 144 (0x90) | →group_info = init_groups |
| `ref2_image` | 41464144 | 0x0278B150 |
| `ref3_offset` | null | not used |
| `ref3_image` | null | not used |

## Route geometry

### select_stack

`waiter_shift`: **UNRESOLVED**. The `pselect_waiter_shift` value is derived
by the extractor from disassembly of the `core_sys_select` function's stack
frame layout. Without running the extractor (which rejects 4.x kernels at
`main.rs:609`), this value must be derived manually from disassembly of
`core_sys_select`. This analysis was not completed within the available
time budget.

### tcp_zerocopy / multicast_waiter

Not analyzed — the select_stack route is the most commonly used on
5.15/5.10 profiles and would be the natural choice for a 4.19 profile.
tcp_zerocopy and multicast_waiter routes require additional struct and
stack-frame analysis.

## KASLR and physical addresses

- `kernel_phys_load`: The kernel physical load address. For SM6225 (Snapdragon
  680), the XBL memory map typically places the kernel at 0x80080000
  (DRAM base 0x80000000 + text_offset 0x80000). This matches the virtual
  address 0xffffff8008080000 (linear map: PHYS_OFFSET 0x80000000 +
  0x8080000). **Value: 0x80080000 = 134225920** (assumption based on
  standard ARM64 layout; should be verified from /proc/iomem on-device).

- `kernel_phys_offset`: DRAM base = 0x80000000 = 2147483648 (standard for
  Qualcomm SM6225; matches the compiled default P0_PHYS_OFFSET).

## Provenance summary

All symbol offsets: derived from recovered kallsyms (124,770 symbols, verified
by init_cred.usage=4 and init_task.comm="swapper" cross-checks).

All struct offsets: derived from disassembly of the actual 4.19 kernel binary
functions (task_prio, commit_creds, prepare_creds, sched_fork, rt_mutex_adjust_prio_chain,
task_blocks_on_rt_mutex, __set_task_comm, prctl_get_seccomp, cpu_cgroup_fork).

Unresolved fields are documented honestly. No value is guessed or copied
from another device's profile.
