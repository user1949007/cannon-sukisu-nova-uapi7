#!/usr/bin/env python3
"""Upgrade SukiSU-Nova builtin-new (4.14 ultralegacy, unity build) from UAPI 6
to UAPI 7, crown the 35198 UAPI-7 manager APK, and make allowlist persistence
synchronous. Idempotent.
"""
import sys, os, re

KROOT = sys.argv[1].rstrip('/')
ROOT = os.path.join(KROOT, 'drivers/kernelsu')


def rd(p):
    return open(os.path.join(ROOT, p), encoding='utf-8', errors='surrogateescape').read()


def wr(p, s):
    open(os.path.join(ROOT, p), 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)


# ---------------------------------------------------------- 1. UAPI 7 header
p = 'include/uapi/supercall.h'
s = rd(p)
if 'KSU_UAPI7_CANNON' not in s:
    assert '#define KERNEL_SU_UAPI_VERSION 6' in s, 'supercall.h UAPI 6 anchor missing'
    s = s.replace('#define KERNEL_SU_UAPI_VERSION 6',
                  '#define KERNEL_SU_UAPI_VERSION 7 /* KSU_UAPI7_CANNON: UID policy snapshots */')
    add = '''
/* KSU_UAPI7_CANNON: UAPI 7 additions (matches SukiSU-Nova main uapi/supercall.h) */
struct ksu_check_fastbootd_cmd {
	__u8 requested;
};

struct ksu_uid_policy {
	__u32 uid;
	__u8 allow_su;
	__u8 umount_modules;
	__u16 reserved;
};

struct ksu_get_uid_policy_snapshot_cmd {
	__aligned_u64 entries;
	__aligned_u64 generation;
	__u32 capacity;
	__u32 count;
	__u32 manager_appid;
	__u8 default_umount_modules;
	__u8 reserved[3];
};

struct ksu_get_uid_policy_event_fd_cmd {
	__aligned_u64 generation;
	__u32 flags;
	__u32 reserved;
};

struct ksu_uid_policy_event {
	__aligned_u64 generation;
};

#define KSU_IOCTL_CHECK_FASTBOOTD		_IOC(_IOC_READ, 'K', 23, 0)
#define KSU_IOCTL_GET_UID_POLICY_SNAPSHOT	_IOWR('K', 24, struct ksu_get_uid_policy_snapshot_cmd)
#define KSU_IOCTL_GET_UID_POLICY_EVENT_FD	_IOW('K', 25, struct ksu_get_uid_policy_event_fd_cmd)
'''
    idx = s.rfind('#endif')
    assert idx > 0, 'supercall.h #endif missing'
    s = s[:idx] + add + '\n' + s[idx:]
    wr(p, s)
    print('[uapi7] supercall.h: version 7 + ioctl 23/24/25')

# ------------------------------------------------- 2. 35198 manager signature
p = 'Makefile'
s = rd(p)
CORRECT_HASH = '6c1b283d121d34c3a4b7e76eb395bc928720e36f5794054f4bb663059ec63d9d'
if CORRECT_HASH not in s:
    # accept either pristine builtin-new (0x35c/947ae944) or the earlier wrong
    # 0x10c/052a6a9d backfill, and normalize to the real 35198 APK signature.
    s = re.sub(r'KSU_EXPECTED_SIZE := (0x35c|0x10c)',
               'KSU_EXPECTED_SIZE := 0x374', s)
    s = re.sub(r'KSU_EXPECTED_HASH := [0-9a-f]{64}',
               'KSU_EXPECTED_HASH := ' + CORRECT_HASH, s)
    wr(p, s)
    print('[uapi7] Makefile: 35198 real cert 0x374/6c1b283d')

# strip any accidental inline comment on KSU_EXPECTED_SIZE (Makefile passes it
# verbatim to -DEXPECTED_SIZE=..., which clang would parse as extra filenames)
s = rd(p)
if '/* KSU_UAPI7_CANNON: 35198 */' in s:
    s = re.sub(r'(KSU_EXPECTED_SIZE := 0x374)\s*/\*[^*]*\*/', r'\1', s)
    wr(p, s)
    print('[uapi7] Makefile: stripped inline comment from KSU_EXPECTED_SIZE')

# ------------------------------------------------------ 3. dispatch.c handlers
p = 'supercall/dispatch.c'
s = rd(p)
if 'KSU_UAPI7_CANNON' not in s:
    handlers = '''
/* KSU_UAPI7_CANNON: UAPI 7 handlers */
static int do_check_fastbootd(void __user *arg)
{
	struct ksu_check_fastbootd_cmd cmd = { .requested = 0 };
	if (copy_to_user(arg, &cmd, sizeof(cmd)))
		return -EFAULT;
	return 0;
}

static int do_get_uid_policy_snapshot(void __user *arg)
{
	struct ksu_get_uid_policy_snapshot_cmd cmd;
	int *uids;
	u16 out_len = 0, total = 0;
	u32 i;

	if (copy_from_user(&cmd, arg, sizeof(cmd)))
		return -EFAULT;
	uids = kcalloc(1024, sizeof(*uids), GFP_KERNEL);
	if (!uids)
		return -ENOMEM;
	cmd.generation = 1;
	cmd.manager_appid = 0xffffffff;
	cmd.default_umount_modules = 0;
	ksu_get_allow_list(uids, 1024, &out_len, &total, true);
	cmd.count = total;
	for (i = 0; i < out_len && i < cmd.capacity; i++) {
		struct ksu_uid_policy up = {
			.uid = (u32)uids[i], .allow_su = 1, .umount_modules = 0
		};
		if (copy_to_user((void __user *)(unsigned long)cmd.entries + i * sizeof(up),
				 &up, sizeof(up))) {
			kfree(uids);
			return -EFAULT;
		}
	}
	kfree(uids);
	if (copy_to_user(arg, &cmd, sizeof(cmd)))
		return -EFAULT;
	return 0;
}

static int do_get_uid_policy_event_fd(void __user *arg)
{
	return -EOPNOTSUPP;
}

'''
    anchor = '// IOCTL handlers mapping table'
    assert anchor in s, 'dispatch.c table anchor missing'
    s = s.replace(anchor, handlers + anchor, 1)
    sent = '\t{ .cmd = 0, .name = NULL, .handler = NULL, .perm_check = NULL } // Sentinel'
    assert sent in s, 'dispatch.c sentinel missing'
    add = (
        '\t{ .cmd = KSU_IOCTL_CHECK_FASTBOOTD, .name = "CHECK_FASTBOOTD", .handler = do_check_fastbootd, .perm_check = always_allow },\n'
        '\t{ .cmd = KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, .name = "GET_UID_POLICY_SNAPSHOT", .handler = do_get_uid_policy_snapshot, .perm_check = manager_or_root },\n'
        '\t{ .cmd = KSU_IOCTL_GET_UID_POLICY_EVENT_FD, .name = "GET_UID_POLICY_EVENT_FD", .handler = do_get_uid_policy_event_fd, .perm_check = manager_or_root },\n'
    )
    s = s.replace(sent, add + sent, 1)
    wr(p, s)
    print('[uapi7] dispatch.c: 3 UAPI 7 handlers registered')

# ------------------------------------------ 4. synchronous allowlist persist
p = 'policy/allowlist.c'
s = rd(p)
if 'KSU_UAPI7_CANNON' not in s:
    old = ('void ksu_persistent_allow_list()\n'
           '{\n'
           '\tkthread_run(persistent_allow_list_pre, NULL, "allowlist");\n'
           '}')
    assert old in s, 'allowlist.c kthread anchor missing'
    new = ('/* KSU_UAPI7_CANNON: synchronous allowlist persistence -- the kthread\n'
           ' * can land 30s+ after the grant; a reboot in that window drops grants.\n'
           ' * All callers are process context and do not hold allowlist_mutex. */\n'
           'void ksu_persistent_allow_list()\n'
           '{\n'
           '\tmutex_lock(&allowlist_mutex);\n'
           '\tescape_to_root_forced();\n'
           '\tdo_persistent_allow_list();\n'
           '\tmutex_unlock(&allowlist_mutex);\n'
           '}')
    s = s.replace(old, new, 1)
    wr(p, s)
    print('[uapi7] allowlist.c: synchronous persistence')

print('[uapi7] SukiSU-Nova UAPI 7 upgrade done')
