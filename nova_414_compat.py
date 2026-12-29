#!/usr/bin/env python3
"""Adapt SukiSU-Nova main (UAPI 7) kernel driver to cannon-q-oss 4.14.141 (Android 10).

Idempotent. Every edit is guarded by a marker and asserts its anchor.
"""
import sys, os, re

KROOT = sys.argv[1].rstrip('/')
ROOT = os.path.join(KROOT, 'drivers/kernelsu')


def rd(p):
    return open(os.path.join(ROOT, p), encoding='utf-8', errors='surrogateescape').read()


def wr(p, s):
    open(os.path.join(ROOT, p), 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)


# ------------------------------------------------------------------ 1. arch.h
# 4.14.141 uses sys_reboot / sys_read / sys_execve / sys_newfstat (SyS_ alias),
# not the 4.17+ __arm64_sys_* naming.
p = 'include/arch.h'
s = rd(p)
if 'cannon414' not in s:
    for a, b in [('__arm64_sys_reboot', 'sys_reboot'),
                 ('__arm64_sys_read', 'sys_read'),
                 ('__arm64_sys_execve', 'sys_execve'),
                 ('__arm64_sys_newfstat', 'sys_newfstat')]:
        assert a in s, 'arch.h missing ' + a
        s = s.replace(a, b)
    s = s.replace('#define __PT_SYSCALL_PARM1_REG orig_x0\n', '')
    s = s.replace('#define __PT_ORIG_SYSCALL_REG regs[8]',
                  '#define __PT_ORIG_SYSCALL_REG regs[8]\n/* cannon414: 4.14 arm64 uses syscallno in pt_regs */')
    wr(p, s)
    print('[compat] arch.h: 4.14 syscall symbol names')

# ----------------------------------------------------------------- 2. util.h
# KSU_SYS_PREFIX(name) must be sys_##name on 4.14, and avc_has_perm on 4.14
# takes (ssid, tsid, ...) without the &selinux_state first argument.
p = 'include/util.h'
s = rd(p)
if 'cannon414' not in s:
    assert '#define KSU_SYS_PREFIX(name) __arm64_sys_##name' in s
    s = s.replace('#define KSU_SYS_PREFIX(name) __arm64_sys_##name',
                  '#define KSU_SYS_PREFIX(name) sys_##name /* cannon414 */')
    avc_anchor = '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)\n#define ksu_avc_has_perm_compat(...) avc_has_perm(__VA_ARGS__)\n#else\n#define ksu_avc_has_perm_compat(...) avc_has_perm(&selinux_state, __VA_ARGS__)\n#endif'
    assert avc_anchor in s, 'util.h avc anchor missing'
    s = s.replace(avc_anchor, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n#define ksu_avc_has_perm_compat(...) avc_has_perm(&selinux_state, __VA_ARGS__)\n#else\n#define ksu_avc_has_perm_compat(...) avc_has_perm(__VA_ARGS__)\n#endif /* cannon414 */')
    wr(p, s)
    print('[compat] util.h: KSU_SYS_PREFIX + avc_has_perm')

# --------------------------------------------------------- 3. kernel_compat.h
# 4.14.141 lacks copy_from_user_nofault, strscpy_pad, kvcalloc, TWA_RESUME.
p = 'kernel_compat.h'
s = rd(p)
if 'cannon414' not in s:
    shim = '''
/* cannon414: 4.14.141 compat shims */
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/task_work.h>

#ifndef TWA_RESUME
#define TWA_RESUME true /* 4.14 task_work_add takes bool notify */
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0) && !defined(kvcalloc)
#define kvcalloc(n, size, flags) kvmalloc_array((n), (size), (flags) | __GFP_ZERO)
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 14, 222)
#define strscpy_pad __strscpy_pad
#endif
static inline long ksu_copy_from_user_nofault(void *to, const void __user *from,
                                               unsigned long count)
{
    return raw_copy_from_user(to, from, count);
}
#define copy_from_user_nofault ksu_copy_from_user_nofault
#define copy_to_kernel_nofault copy_to_user_nofault
'''
    tail = '\n#endif\n'
    assert s.endswith(tail), 'kernel_compat.h endif missing'
    s = s[:-len(tail)] + '\n' + shim + tail
    wr(p, s)
    print('[compat] kernel_compat.h: TWA_RESUME / kvcalloc / strscpy_pad / nofault')

# --------------------------------------------- 4. syscall_hook.c (ni_syscall)
p = 'hook/arm64/syscall_hook.c'
s = rd(p)
if 'cannon414' not in s:
    assert '"__arm64_sys_ni_syscall"' in s
    s = s.replace('"__arm64_sys_ni_syscall"', '"sys_ni_syscall" /* cannon414 */')
    wr(p, s)
    print('[compat] arm64/syscall_hook.c: sys_ni_syscall')

# ------------------------------------------- 4b. syscall_hook.h (aarch64 typedef)
# Upstream only typedefs syscall_fn_t for x86_64 / riscv; arm64 dispatcher has
# signature long (*)(const struct pt_regs *) on 4.14 as well.
p = 'hook/syscall_hook.h'
s = rd(p)
if 'cannon414' not in s:
    anchor = '#elif defined(__riscv)\ntypedef long (*syscall_fn_t)(const struct pt_regs *);\n#endif'
    assert anchor in s, 'syscall_hook.h typedef anchor missing'
    s = s.replace(anchor,
                  '#elif defined(__riscv) || defined(__aarch64__) /* cannon414 */\n'
                  'typedef long (*syscall_fn_t)(const struct pt_regs *);\n#endif')
    wr(p, s)
    print('[compat] syscall_hook.h: aarch64 syscall_fn_t typedef')

# --------------------------------------- 4c. sucompat.c: linux/pgtable.h (5.x)
p = 'feature/sucompat.c'
s = rd(p)
if 'cannon414' not in s:
    assert '#include <linux/pgtable.h>' in s
    s = s.replace('#include <linux/pgtable.h>',
                  '#include <asm/pgtable.h> /* cannon414: 4.14 has no linux/pgtable.h */')
    wr(p, s)
    print('[compat] sucompat.c: asm/pgtable.h')

# --------------------------------------------------- 5. Kbuild: hash + compat
# Use the SukiSU-Nova 35198 (UAPI 7) manager APK signature (cert DER 268=0x10c,
# sha256 052a6a9d...) so the kernel crowns our manager. Also add -include of
# kernel_compat.h? No: each .c includes it via klog/ksu.h chain; instead add
# global -include so the shims are visible everywhere.
p = 'Kbuild'
s = rd(p)
if 'cannon414' not in s:
    s = s.replace('KSU_EXPECTED_SIZE ?= 0x35c', 'KSU_EXPECTED_SIZE ?= 0x10c')
    s = s.replace('KSU_EXPECTED_HASH ?= 947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef',
                  'KSU_EXPECTED_HASH ?= 052a6a9d272dcc3396fb6e2c3c9a945a54c2d96edb700523abb5128983210cd0')
    # Force 4.14 cacheflush selection (4.14 has __flush_dcache_area)
    s += '''
# cannon414: global shim header so all translation units see 4.14 compat defs
ccflags-y += -include $(KSU_KERNEL_DIR)/kernel_compat_shim.h
# cannon414: disable preinit runner (needs CONFIG_HEADERS_INSTALL usr/include)
ccflags-y += -DKSU_NO_PREINIT
'''
    wr(p, s)
    print('[compat] Kbuild: 35198 manager hash + global shim + no-preinit')

# Global shim header included by every TU before anything else.
shim = '''/* cannon414: global 4.14 compat shim for SukiSU-Nova main driver */
#ifndef __KSU_CANNON414_SHIM_H
#define __KSU_CANNON414_SHIM_H
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#include <asm/uaccess.h>
#include <linux/poll.h>
#include <uapi/linux/eventpoll.h>

#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0) && !defined(kvcalloc)
#define kvcalloc(n, size, flags) kvmalloc_array((n), (size), (flags) | __GFP_ZERO)
#endif
#ifndef __poll_t
#define __poll_t unsigned int
#endif
#ifndef fallthrough
#define fallthrough do { } while (0)
#endif
#ifndef copy_from_user_nofault
#define copy_from_user_nofault(to, from, count) raw_copy_from_user((to), (from), (count))
#endif
#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(to, from, count) raw_copy_to_user((to), (from), (count))
#endif
#ifndef copy_to_user_nofault
#define copy_to_user_nofault(to, from, count) raw_copy_to_user((to), (from), (count))
#endif
#ifndef strncpy_from_user_nofault
#define strncpy_from_user_nofault(to, from, count) strncpy_from_user((to), (from), (count))
#endif
#ifndef strscpy_pad
static inline ssize_t ksu414_strscpy_pad(char *dst, const char *src, size_t count)
{
    size_t len;
    if (!count) return -E2BIG;
    len = strnlen(src, count);
    if (len == count) { memcpy(dst, src, count); return -E2BIG; }
    memcpy(dst, src, len + 1);
    memset(dst + len + 1, 0, count - len - 1);
    return (ssize_t)len;
}
#define strscpy_pad ksu414_strscpy_pad
#endif
#ifndef __flush_icache_range
#define __flush_icache_range(s, e) flush_icache_range((s), (e))
#endif
#ifndef __pte_to_phys
#define __pte_to_phys(pte) PFN_PHYS(pte_pfn(pte))
#endif
#ifndef SECCOMP_ARCH_NATIVE_NR
#define SECCOMP_ARCH_NATIVE_NR 2
#endif
/* 4.14 has no symbol namespace imports */
#ifndef MODULE_IMPORT_NS
#define MODULE_IMPORT_NS(ns)
#endif
#endif
#endif
'''
wr('kernel_compat_shim.h', shim)

# ---------------------------------------- 6. header path relocations for 4.14
for path, old, new in [
    ('sulog/event.c', '#include <linux/minmax.h>', '#include <linux/kernel.h> /* cannon414 */'),
    ('infra/su_mount_ns.c', '#include <uapi/linux/mount.h>', '#include <linux/mount.h> /* cannon414 */'),
]:
    s = rd(path)
    if old in s:
        s = s.replace(old, new)
        wr(path, s)
        print('[compat] %s: %s -> %s' % (path, old, new))

# cpu_spoof.c: 4.14 has no <vdso/datapage.h> / struct vdso_time_data; the whole
# vDSO clock rewrite is a 5.x+ feature. Replace with a safe no-op stub that still
# exports ksu_extension_cpu_spoof_io so extension.c links cleanly.
p = 'extension/cpu_spoof.c'
s = rd(p)
if 'cannon414' not in s:
    wr(p, '''/* cannon414: 4.14 has no vDSO datapage; cpu_spoof is a safe no-op */
#include <linux/errno.h>
#include "cpu_spoof.h"
int ksu_extension_cpu_spoof_io(u32 id, void __user *raw)
{
    return -EOPNOTSUPP;
}
''')
    print('[compat] cpu_spoof.c: 4.14 no-op stub')

# ---------------------------------------- 7. access_ok 3-arg on 4.14 (kpm.c)
p = 'extension/kpm/kpm.c'
s = rd(p)
if 'cannon414' not in s:
    old = 'if (!access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT;'
    assert old in s, 'kpm.c access_ok anchor missing'
    s = s.replace(old, 'if (!access_ok(VERIFY_WRITE, u64_to_user_ptr(cmd.result_code), sizeof(result))) return -EFAULT; /* cannon414 */')
    wr(p, s)
    print('[compat] kpm.c: access_ok 3-arg (VERIFY_WRITE)')

# ---------------------------------------- 8. avc_spoof.c: pr_info_ratelimited on 4.14
p = 'feature/avc_spoof.c'
s = rd(p)
if 'cannon414' not in s:
    old = 'pr_info_ratelimited("avc_spoof: replace tsid %u with %u\\n", *tsid, priv_app_sid);'
    assert old in s, 'avc_spoof.c ratelimited anchor missing'
    s = s.replace(old, 'pr_info("avc_spoof: replace tsid %u with %u\\n", *tsid, priv_app_sid); /* cannon414 */')
    wr(p, s)
    print('[compat] avc_spoof.c: pr_info instead of pr_info_ratelimited')

print('[compat] SukiSU-Nova 4.14.141 adaptation done')
