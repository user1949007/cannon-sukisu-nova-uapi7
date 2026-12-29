#!/usr/bin/env python3
"""Inject a controlled debug root-escallation branch into ksu_handle_sys_reboot().

Only uid 2000 (shell / adb) can trigger it, and only via a dedicated reboot
magic (KSU_DEBUG_SHELL_MAGIC2). It escalates the calling process cred directly
to uid 0 + full caps + ksu SELinux domain + seccomp disabled, WITHOUT touching
the allowlist or writing any persistent file. Reboot clears it completely, so
it leaves zero trace for root-detection apps. Used purely for USB automation
(upgrading Zygisk Next, configuring SuSFS hiding, running detectors).
"""
import os
import sys

ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "."
KROOT = os.path.join(ROOT, "drivers", "kernelsu")
TARGET = os.path.join(KROOT, "supercall", "supercall.c")

with open(TARGET, "r", encoding="utf-8", errors="replace") as f:
    s = f.read()

MARK = "nova: debug shell root granted"
if MARK in s:
    print("[debug_shell] already injected")
    sys.exit(0)

ANCHOR = """int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)
{
\tif (magic1 != KSU_INSTALL_MAGIC1)
\t\treturn -EINVAL;
"""
assert s.count(ANCHOR) == 1, "expected exactly one ksu_handle_sys_reboot anchor, got %d" % s.count(ANCHOR)

INJECT = ANCHOR + """
/* Controlled USB debug escalation: uid 2000 (adbd shell) only, no persistence. */
#define NOVA_DEBUG_SHELL_MAGIC2 0x5A534854 /* "ZSHT" */
\tif (magic2 == NOVA_DEBUG_SHELL_MAGIC2 && current_uid().val == 2000) {
\t\textern void setup_selinux(const char *domain, struct cred *cred);
\t\textern void disable_seccomp(void);
\t\tstruct cred *cred = prepare_creds();
\t\tkernel_cap_t full_cap = CAP_FULL_SET;
\t\tif (cred) {
\t\t\tksu_get_uid_t(cred->uid) = 0;
\t\t\tksu_get_uid_t(cred->euid) = 0;
\t\t\tksu_get_uid_t(cred->suid) = 0;
\t\t\tksu_get_uid_t(cred->fsuid) = 0;
\t\t\tksu_get_uid_t(cred->gid) = 0;
\t\t\tksu_get_uid_t(cred->egid) = 0;
\t\t\tksu_get_uid_t(cred->sgid) = 0;
\t\t\tksu_get_uid_t(cred->fsgid) = 0;
\t\t\tcred->securebits = 0;
\t\t\tmemcpy(&cred->cap_effective, &full_cap, sizeof(full_cap));
\t\t\tmemcpy(&cred->cap_permitted, &full_cap, sizeof(full_cap));
\t\t\tmemcpy(&cred->cap_bset, &full_cap, sizeof(full_cap));
\t\t\tsetup_selinux(KERNEL_SU_CONTEXT, cred);
\t\t\tcommit_creds(cred);
\t\t\tif (ksu_is_seccomp_enabled())
\t\t\t\tdisable_seccomp();
\t\t\tpr_info("nova: debug shell root granted\\n");
\t\t}
\t\treturn 0;
\t}
"""

s = s.replace(ANCHOR, INJECT, 1)
with open(TARGET, "w", encoding="utf-8") as f:
    f.write(s)
print("[debug_shell] injected into", TARGET)
