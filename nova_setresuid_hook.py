#!/usr/bin/env python3
"""Inject the SUSFS-style setresuid inline hook into kernel/sys.c for
SukiSU-Nova builtin-new on cannon 4.14.141.

Why
---
Nova's `ksu_handle_setresuid(ruid, euid, suid)` (hook/setuid_hook.c) is the
entry point that:
  * identifies the manager on demand (track_throne_for_uid / nova_manager_lazy),
  * calls disable_seccomp() and ksu_install_fd() for the manager process.

It is meant to be called from an inline hook in __sys_setresuid() placed by the
susfs4ksu kernel patch. Our 4.14.141 SUSFS patch (susfs_patch_to_4.14.patch)
only hooks kernel/reboot.c and does NOT include that __sys_setresuid inline
hook. Meanwhile the LSM task_fix_setuid path in Nova is compiled out under
CONFIG_KSU_SUSFS (#ifndef CONFIG_KSU_SUSFS). Result: ksu_handle_setresuid()
was dead code -> zygote's seccomp filter stayed on the manager process ->
"KernelSU driver install syscall was blocked by seccomp" -> manager shows
"not installed".

Fix
---
Call ksu_handle_setresuid(ruid, euid, suid) right before security_task_fix_setuid()
inside __sys_setresuid(). ksu_handle_setresuid() itself guards on current_uid()==0
and the cached zygote SIDs, so it is a no-op for non-zygote callers.
Idempotent. Run on the extracted kernel tree root.
"""
import sys

KROOT = sys.argv[1].rstrip('/')
p = KROOT + '/kernel/sys.c'
s = open(p, encoding='utf-8', errors='surrogateescape').read()

if 'ksu_handle_setresuid(ruid, euid, suid)' in s:
    print('[sys.c] setresuid hook already present')
else:
    anchor = '\tretval = security_task_fix_setuid(new, old, LSM_SETID_RES);\n'
    assert s.count(anchor) == 1, 'expected exactly one security_task_fix_setuid in __sys_setresuid'
    inject = (
        '#ifdef CONFIG_KSU\n'
        '\t{\n'
        '\t\textern int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);\n'
        '\t\tksu_handle_setresuid(ruid, euid, suid);\n'
        '\t}\n'
        '#endif\n'
    )
    s = s.replace(anchor, inject + anchor, 1)
    open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)
    print('[sys.c] ksu_handle_setresuid inline hook injected into __sys_setresuid')

assert 'ksu_handle_setresuid(ruid, euid, suid)' in open(p, encoding='utf-8', errors='surrogateescape').read()
