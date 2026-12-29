#!/usr/bin/env python3
"""Allow statx(291) through Android 10 zygote seccomp on cannon 4.14.141.

MIUI 12 (Android 10) installs a zygote seccomp-bpf filter whose whitelist
predates statx, so any app calling statx(291) is killed with SIGSYS
("seccomp prevented call to disallowed arm64 system call 291"). ChunQiu
Native Check's native probe uses statx and crashes before finishing its scan.
Since we build our own kernel, allow statx for all tasks so detection tools
can complete normally. statx is a read-only metadata syscall already allowed
on Android 11+.
"""
import os
import sys

ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "."
p = os.path.join(ROOT, "kernel", "seccomp.c")
s = open(p, "r", encoding="utf-8", errors="replace").read()

if "KSU_CANNON_STATX" not in s:
    anchor = (
        "\tfilter_ret = seccomp_run_filters(sd, &match);\n"
        "\tdata = filter_ret & SECCOMP_RET_DATA;\n"
        "\taction = filter_ret & SECCOMP_RET_ACTION_FULL;\n"
    )
    assert s.count(anchor) == 1, "seccomp.c __seccomp_filter anchor missing"
    inject = anchor + """
#ifdef CONFIG_KSU
/* KSU_CANNON_STATX: Android 10 zygote seccomp kills statx(291) with SIGSYS,
 * aborting native detection apps (ChunQiu Native Check) mid-scan. Allow it. */
\tif (this_syscall == 291 && action != SECCOMP_RET_ALLOW) {
\t\tfilter_ret = SECCOMP_RET_ALLOW;
\t\tdata = 0;
\t\taction = SECCOMP_RET_ALLOW;
\t}
#endif
"""
    s = s.replace(anchor, inject, 1)
    open(p, "w", encoding="utf-8", errors="replace").write(s)
    print("[statx_seccomp] kernel/seccomp.c: allow statx(291)")
else:
    print("[statx_seccomp] already applied")
