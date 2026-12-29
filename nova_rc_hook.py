#!/usr/bin/env python3
"""Re-wire ksu_install_rc_hook() -> apply_kernelsu_rules() under CONFIG_KSU_SUSFS
for SukiSU-Nova builtin-new on cannon 4.14.141.

Why
---
On this 4.14 ultralegacy + SUSFS build the init.rc hook (which injects
KERNEL_SU_RC and calls apply_kernelsu_rules() / cache_sid() / setup_ksu_cred())
is only reachable through:
  * hook_file_permission() in hook/lsm_hooks_ultralegacy.c, or
  * syscall_table_hook_arm64.c (ksu_handle_sys_read_fd / ksu_handle_newfstat_ret).

Both are compiled out here:
  * hook_file_permission() is guarded by
    `#if !defined(CONFIG_KSU_TAMPER_SYSCALL_TABLE) &&
         !defined(CONFIG_KSU_HACK_ARM64_BRANCH_LINK) && !defined(CONFIG_KSU_SUSFS)`
    and CONFIG_KSU_SUSFS=y.
  * CONFIG_KSU_TAMPER_SYSCALL_TABLE depends on !CONFIG_KSU_SUSFS, so the syscall
    table hook is never built.

Consequence: apply_kernelsu_rules() never runs -> the "ksu" SELinux domain
(u:r:ksu:s0) is never created -> setup_selinux("u:r:ksu:s0") in escape_to_root()
fails -> the root ksud child stays in u:r:untrusted_app:s0 -> SELinux denies
getattr on /data/adb (adb_data_file) -> Rust Path::is_dir() swallows EACCES and
ksud Install fails with "Error: /data/adb/ is not a regular directory", so su
and main.jar are never installed.

Fix
---
Call ksu_install_rc_hook(file) from hook_file_permission_mount(), which is the
LSM file_permission hook that IS registered under CONFIG_KSU_SUSFS. The existing
`ksu_vfs_read_hook` static key guards it: it only fires during the init.rc read
window and self-retires (stop_vfs_read_hook()) right after, zero steady-state
overhead. Unity build makes the static function visible here.

Idempotent. Run on the extracted kernel tree root (containing drivers/kernelsu).
"""
import sys

KROOT = sys.argv[1].rstrip('/')
p = KROOT + '/drivers/kernelsu/hook/lsm_hooks_ultralegacy.c'
s = open(p, encoding='utf-8', errors='surrogateescape').read()

anchor = (
    'static int hook_file_permission_mount(struct file *file, int mask)\n'
    '{\n'
    '\tksu_mount_hide_file_permission(file, mask);\n'
)

fn_body = s.split('static int hook_file_permission_mount(', 1)[1].split('\n}', 1)[0]
if 'ksu_install_rc_hook(file)' in fn_body:
    print('[rc_hook] ksu_install_rc_hook already wired')
else:
    assert s.count(anchor) == 1, 'expected exactly one hook_file_permission_mount anchor'
    inject = (
        'static int hook_file_permission_mount(struct file *file, int mask)\n'
        '{\n'
        '\tif (unlikely(ksu_vfs_read_hook))\n'
        '\t\tksu_install_rc_hook(file);\n'
        '\tksu_mount_hide_file_permission(file, mask);\n'
    )
    s = s.replace(anchor, inject, 1)
    open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)
    print('[rc_hook] wired ksu_install_rc_hook into hook_file_permission_mount')

out = open(p, encoding='utf-8', errors='surrogateescape').read()
assert 'if (unlikely(ksu_vfs_read_hook))\n\t\tksu_install_rc_hook(file);' in out
