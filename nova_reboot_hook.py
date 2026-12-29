#!/usr/bin/env python3
"""Inject ksu_handle_sys_reboot into kernel/reboot.c __do_sys_reboot for
SukiSU-Nova builtin-new on cannon 4.14.141.

Why
---
ksud requests the anon_inode ksu driver fd by calling
  syscall(__NR_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &fd)
Nova's ksu_handle_sys_reboot() (supercall/supercall.c) handles both that
magic (calls ksu_install_fd() + copy_to_user(fd)) and all SUSFS_MAGIC
commands. But it is only referenced from hook/syscall_table_hook_arm64.c,
which is compiled out because CONFIG_KSU_TAMPER_SYSCALL_TABLE depends on
!CONFIG_KSU_SUSFS (and SUSFS is enabled). Nor does our SUSFS patch inject a
kernel/reboot.c hook. Result: ksu_handle_sys_reboot was dead code -> ksud
prints "could not retrieve kernelsu driver fd" -> manager shows "not
installed" even though root works via other paths.

Fix
---
Call ksu_handle_sys_reboot(magic1, magic2, cmd, &arg) at the top of
SYSCALL_DEFINE4(reboot), before the stock magic validation (which would
reject KSU_INSTALL_MAGIC1/2). This is the same injection the proven
UAPI-5 kit uses. Idempotent. Run on the extracted kernel tree root.
"""
import sys

KROOT = sys.argv[1].rstrip('/')
p = KROOT + '/kernel/reboot.c'
s = open(p, encoding='utf-8', errors='surrogateescape').read()

if 'ksu_handle_sys_reboot(magic1, magic2, cmd, &arg)' in s:
    print('[reboot.c] ksu_handle_sys_reboot hook already present')
else:
    decl_anchor = 'SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n'
    assert decl_anchor in s, 'SYSCALL_DEFINE4(reboot) anchor missing'
    decl = ('#ifdef CONFIG_KSU\n'
            'extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n'
            '\t\t\t\t void __user **arg);\n'
            '#endif\n')
    s = s.replace(decl_anchor, decl + decl_anchor, 1)

    body_anchor = ('\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n'
                   '\tchar buffer[256];\n'
                   '\tint ret = 0;\n')
    assert s.count(body_anchor) == 1, 'expected one reboot body anchor'
    hook = ('\t#ifdef CONFIG_KSU\n'
            '\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n'
            '\t#endif\n')
    s = s.replace(body_anchor, body_anchor + hook, 1)

    open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)
    print('[reboot.c] ksu_handle_sys_reboot inline hook injected')

assert 'ksu_handle_sys_reboot(magic1, magic2, cmd, &arg)' in open(p, encoding='utf-8', errors='surrogateescape').read()
