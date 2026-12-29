#!/usr/bin/env python3
"""Inject the SUSFS-mode execve/sucompat inline hook into fs/exec.c for
SukiSU-Nova builtin-new on cannon 4.14.141.

Why
---
ksu_handle_execveat() (feature/sucompat.c:178) is the SUSFS-mode entry point
that runs ksu_handle_execveat_sucompat(): it checks that the current uid is in
the root allowlist, matches filename == "/system/bin/su", calls
escape_with_root_profile() and rewrites filename->name to "/data/adb/ksud" so
`su` becomes a real root shell.

On this build it is dead code: its only callers are
  * hook/branch_link_hook_arm64.c  (needs CONFIG_KSU_HACK_ARM64_BRANCH_LINK,
    depends on !CONFIG_KSU_SUSFS)
  * hook/syscall_table_hook_arm64.c (needs CONFIG_KSU_TAMPER_SYSCALL_TABLE,
    depends on !CONFIG_KSU_SUSFS)
Both are disabled by CONFIG_KSU_SUSFS=y, and susfs_patch_to_4.14.patch carries
only the kallsyms/CFI symbol whitelist, not a call site. Result: /system/bin/su
does not exist and `su` is never redirected -> `su -c id` fails with
"su: inaccessible or not found" even though root is granted.

Fix
---
Call ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags) right after the
IS_ERR(filename) guard in do_execveat_common(), before path lookup, so the
filename rewrite takes effect. For all non-su execs it is a single memcmp and
returns immediately (zero behavioural change).

Idempotent. Run on the extracted kernel tree root.
"""
import sys

KROOT = sys.argv[1].rstrip('/')
p = KROOT + '/fs/exec.c'
s = open(p, encoding='utf-8', errors='surrogateescape').read()

if 'ksu_handle_execveat(&fd, &filename' in s:
    print('[exec.c] sucompat execve hook already present')
else:
    anchor = (
        'static int do_execveat_common(int fd, struct filename *filename,\n'
    )
    assert anchor in s, 'do_execveat_common signature missing'
    guard = '\tif (IS_ERR(filename))\n\t\treturn PTR_ERR(filename);\n'
    assert s.count(guard) >= 1, 'IS_ERR(filename) guard missing'
    idx = s.find(anchor)
    gidx = s.find(guard, idx)
    assert gidx != -1 and gidx - idx < 800, 'guard not inside do_execveat_common'
    inject = (
        '#ifdef CONFIG_KSU\n'
        '\t{\n'
        '\t\textern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n'
        '\t\t\t\t\tvoid *argv, void *envp, int *flags);\n'
        '\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '\t}\n'
        '#endif\n'
    )
    pos = gidx + len(guard)
    s = s[:pos] + inject + s[pos:]
    open(p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)
    print('[exec.c] ksu_handle_execveat sucompat hook injected into do_execveat_common')

assert 'ksu_handle_execveat(&fd, &filename' in open(p, encoding='utf-8', errors='surrogateescape').read()
