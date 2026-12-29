#!/usr/bin/env python3
"""Re-wire ksu_install_rc_hook() -> apply_kernelsu_rules() under CONFIG_KSU_SUSFS
for SukiSU-Nova builtin-new on cannon 4.14.141.

Why
---
On cannon 4.14 (>= 4.2) with CONFIG_KSU_LSM_SECURITY_HOOKS=y, the unity build in
ksu.c includes hook/lsm_hooks_list.c. In that file the init.rc hook
(ksu_install_rc_hook -> apply_kernelsu_rules() / cache_sid() / setup_ksu_cred()
+ KERNEL_SU_RC injection) is only reachable through ksu_file_permission(),
which is compiled out here:

    #if !defined(CONFIG_KSU_TAMPER_SYSCALL_TABLE) && \\
        !defined(CONFIG_KSU_HACK_ARM64_BRANCH_LINK) && !defined(CONFIG_KSU_SUSFS)
        LSM_HACK_INIT(file_permission, ksu_file_permission);
    #else
        LSM_HACK_INIT(file_permission, ksu_file_permission_mount);
    #endif

CONFIG_KSU_SUSFS=y forces the else branch, and CONFIG_KSU_TAMPER_SYSCALL_TABLE
depends on !CONFIG_KSU_SUSFS so the syscall-table read hook is never built.
Result: apply_kernelsu_rules() never runs -> the "ksu" SELinux domain
(u:r:ksu:s0) is never created -> setup_selinux("u:r:ksu:s0") in escape_to_root()
fails -> root ksud stays in u:r:untrusted_app:s0 -> SELinux denies getattr on
/data/adb (adb_data_file) -> Rust Path::is_dir() swallows EACCES and ksud
Install fails with "Error: /data/adb/ is not a regular directory", so su and
main.jar are never installed.

Fix
---
Call ksu_install_rc_hook(file) from the *permanently registered*
ksu_file_permission_mount() under the existing `ksu_vfs_read_hook` static-key
guard (true only during the init.rc read window, self-retiring via
stop_vfs_read_hook(), zero steady-state overhead). Apply to both
lsm_hooks_list.c (active on 4.14) and lsm_hooks_ultralegacy.c (defensive).
Idempotent. Run on the extracted kernel tree root (containing drivers/kernelsu).
"""
import sys

KROOT = sys.argv[1].rstrip('/')
ROOT = KROOT + '/drivers/kernelsu'

TARGETS = [
    ('hook/lsm_hooks_list.c', 'ksu_file_permission_mount'),
    ('hook/lsm_hooks_ultralegacy.c', 'hook_file_permission_mount'),
]

for rel, fn in TARGETS:
    p = ROOT + '/' + rel
    s = open(p, encoding='utf-8', errors='surrogateescape').read()
    anchor = (
        'static int %s(struct file *file, int mask)\n'
        '{\n'
    ) % fn
    if fn == 'ksu_file_permission_mount':
        anchor = (
            'static __nocfi int ksu_file_permission_mount(struct file *file, int mask)\n'
            '{\n'
        )
    assert anchor in s, '%s: anchor missing for %s' % (rel, fn)
    head, tail = s.split(anchor, 1)
    body, rest = tail.split('\n}', 1)
    if 'ksu_install_rc_hook(file)' in body:
        print('[rc_hook] %s: already wired' % rel)
        continue
    inject = '\tif (unlikely(ksu_vfs_read_hook))\n\t\tksu_install_rc_hook(file);\n'
    s = head + anchor + inject + body + '\n}' + rest
    open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)
    print('[rc_hook] %s: wired ksu_install_rc_hook into %s' % (rel, fn))
