#!/usr/bin/env python3
"""Apply SUSFS v2.4.0 glue to the SukiSU-Nova main (UAPI 7) driver tree.

SUSFS_MAGIC is dispatched through a small kernel/reboot.c hook calling
ksu_handle_sys_reboot(), implemented in supercall/supercall.c. This mirrors the
proven stock-ABI-safe path from the legacy kit while leaving Nova's own
reboot kprobe (fd install) intact.
Idempotent.
"""
import sys, os

ROOT = sys.argv[1].rstrip('/')  # kernel source root
DRV = os.path.join(ROOT, 'drivers/kernelsu')


def rd(base, p):
    return open(os.path.join(base, p), encoding='utf-8', errors='surrogateescape').read()


def wr(base, p, s):
    open(os.path.join(base, p), 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)


# ------------------------------------------------------------ 1. Kconfig
p = 'Kconfig'
s = rd(DRV, p)
if 'config KSU_SUSFS\n' not in s:
    block = '''
config KSU_SUSFS
	bool "KernelSU addon - SUSFS"
	depends on KSU
	default y
	help
	  Enable SUSFS (Suspicious File System) support for KernelSU.

config KSU_SUSFS_SUS_PATH
	bool "SUSFS: hide suspicious paths"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_SUS_MOUNT
	bool "SUSFS: hide suspicious mounts"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_SUS_KSTAT
	bool "SUSFS: spoof kstat"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_SPOOF_UNAME
	bool "SUSFS: spoof uname"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_ENABLE_LOG
	bool "SUSFS: enable log"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
	bool "SUSFS: hide KernelSU/SUSFS symbols"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	bool "SUSFS: spoof cmdline / bootconfig"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_OPEN_REDIRECT
	bool "SUSFS: open redirect"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_SUS_MAP
	bool "SUSFS: hide suspicious maps"
	depends on KSU_SUSFS
	default y
config KSU_SUSFS_PRIORITY_UID_FILTER
	bool "SUSFS: priority uid filter"
	depends on KSU_SUSFS
	default y

'''
    anchor = 'endmenu'
    i = s.rfind(anchor)
    assert i >= 0, 'Kconfig endmenu missing'
    s = s[:i] + block + anchor + s[i + len(anchor):]
    wr(DRV, p, s)
    print('[susfs] Kconfig options added')

# ------------------------------------------------ 2. kernel/reboot.c hook
p = 'kernel/reboot.c'
s = rd(ROOT, p)
if 'ksu_handle_sys_reboot' not in s:
    a = 'SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,'
    assert a in s, 'kernel/reboot.c reboot def missing'
    decl = '#ifdef CONFIG_KSU\nextern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n\t\t\tvoid __user **arg);\n#endif\n'
    s = s.replace(a, decl + a, 1)
    a2 = '\t/* We only trust the superuser with rebooting the system. */'
    assert a2 in s, 'kernel/reboot.c CAP_SYS_BOOT anchor missing'
    s = s.replace(a2, '\t#ifdef CONFIG_KSU\n\tif (!ksu_handle_sys_reboot(magic1, magic2, cmd, &arg))\n\t\treturn 0;\n\t#endif\n' + a2, 1)
    wr(ROOT, p, s)
    print('[susfs] kernel/reboot.c: ksu_handle_sys_reboot hook added')

# ------------------------------- 3. supercall/supercall.c: SUSFS dispatcher
p = 'supercall/supercall.c'
s = rd(DRV, p)
if 'ksu_handle_sys_reboot' not in s:
    inc = '#include "klog.h" // IWYU pragma: keep\n'
    assert inc in s
    s = s.replace(inc, inc + '\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n', 1)
    s = s.rstrip('\n') + '''

/* cannon414: SUSFS v2.4.0 reboot-magic dispatcher (returns 0 if handled). */
int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)
{
#ifdef CONFIG_KSU_SUSFS
    if (magic1 != KSU_INSTALL_MAGIC1)
        return 1;
    if (magic2 == SUSFS_MAGIC) {
        if (current_uid().val != 0)
            return 0;

        switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
        case CMD_SUSFS_ADD_SUS_PATH:
            susfs_add_sus_path(arg);
            return 0;
        case CMD_SUSFS_ADD_SUS_PATH_LOOP:
            susfs_add_sus_path_loop(arg);
            return 0;
        case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
            susfs_set_sus_path_uid_filter(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
        case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
            susfs_set_hide_sus_mnts_for_non_su_procs(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
        case CMD_SUSFS_ADD_SUS_KSTAT:
        case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
            susfs_add_sus_kstat(arg);
            return 0;
        case CMD_SUSFS_UPDATE_SUS_KSTAT:
            susfs_update_sus_kstat(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        case CMD_SUSFS_SET_UNAME:
            susfs_set_uname(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
        case CMD_SUSFS_ENABLE_LOG:
            susfs_enable_log(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
        case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
            susfs_set_cmdline_or_bootconfig(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
        case CMD_SUSFS_ADD_OPEN_REDIRECT:
            susfs_add_open_redirect(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
        case CMD_SUSFS_ADD_SUS_MAP:
            susfs_add_sus_map(arg);
            return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
        case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
            susfs_set_priority_uid_filter(arg);
            return 0;
#endif
        case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
            susfs_set_avc_log_spoofing(arg);
            return 0;
        case CMD_SUSFS_SHOW_VERSION:
            susfs_show_version(arg);
            return 0;
        case CMD_SUSFS_SHOW_ENABLED_FEATURES:
            susfs_get_enabled_features(arg);
            return 0;
        case CMD_SUSFS_SHOW_VARIANT:
            susfs_show_variant(arg);
            return 0;
        default:
            return 0;
        }
    }
#endif
    return 1;
}
'''
    wr(DRV, p, s)
    print('[susfs] supercall.c: ksu_handle_sys_reboot dispatch added')

# ------------------------------------------------ 4. core/init.c susfs_init()
p = 'core/init.c'
s = rd(DRV, p)
if 'susfs_init()' not in s:
    inc = '#include "feature/adb_root.h"\n'
    assert inc in s
    s = s.replace(inc, inc + '\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n', 1)
    a = '    ksu_supercalls_init();\n'
    assert s.count(a) == 1
    s = s.replace(a, a + '\n#ifdef CONFIG_KSU_SUSFS\n    susfs_init();\n#endif\n', 1)
    wr(DRV, p, s)
    print('[susfs] core/init.c: susfs_init() added')

# ------------------------------------------- 5. runtime/boot_event.c monitor
p = 'runtime/boot_event.c'
s = rd(DRV, p)
if 'susfs_start_sdcard_monitor_fn' not in s:
    inc = '#include "manager/throne_tracker.h"\n'
    assert inc in s
    s = s.replace(inc, inc + '\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs.h>\n#endif\n', 1)
    a = '    ksu_selinux_hide_handle_post_fs_data();\n'
    assert a in s
    s = s.replace(a, a + '\n#ifdef CONFIG_KSU_SUSFS\n    susfs_start_sdcard_monitor_fn();\n#endif\n', 1)
    wr(DRV, p, s)
    print('[susfs] boot_event.c: susfs_start_sdcard_monitor_fn() added')

# -------------------------------- 6. selinux/selinux.c: SIDs + domain check
p = 'selinux/selinux.c'
s = rd(DRV, p)
if 'susfs_is_current_ksu_domain' not in s:
    inc = '#include "ksu.h"\n'
    assert inc in s
    s = s.replace(inc, inc + '\n#ifdef CONFIG_KSU_SUSFS\nstatic void susfs_cache_sids(void);\n#endif\n', 1)
    s = s.rstrip('\n') + '''

#ifdef CONFIG_KSU_SUSFS
u32 susfs_ksu_sid = 0;
u32 susfs_priv_app_sid = 0;

static void susfs_cache_sids(void)
{
    u32 sid = 0;

    if (!security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &sid))
        susfs_ksu_sid = sid;
    if (!security_secctx_to_secid("u:r:priv_app:s0:c512,c768",
                                  strlen("u:r:priv_app:s0:c512,c768"), &sid))
        susfs_priv_app_sid = sid;

    pr_info("susfs: ksu_sid=%u priv_app_sid=%u\\n", susfs_ksu_sid, susfs_priv_app_sid);
}

bool susfs_is_current_ksu_domain(void)
{
    return is_ksu_domain();
}
#endif
'''
    a = '        pr_info("Cached ksu_file SID: %u\\n", ksu_file_sid);\n    }\n}\n'
    assert a in s, 'selinux.c cache_sid tail missing'
    s = s.replace(a, '        pr_info("Cached ksu_file SID: %u\\n", ksu_file_sid);\n    }\n\n#ifdef CONFIG_KSU_SUSFS\n    susfs_cache_sids();\n#endif\n}\n', 1)
    wr(DRV, p, s)
    print('[susfs] selinux.c: SIDs + susfs_is_current_ksu_domain() added')

print('[susfs] Nova SUSFS glue done')
