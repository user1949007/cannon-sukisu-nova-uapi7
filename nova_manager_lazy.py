#!/usr/bin/env python3
"""Identify the SukiSU-Nova manager on demand on cannon 4.14.141.

Why
---
On this 4.14 ultralegacy build, `ksu_manager_appid` is only crowned when
track_throne() runs at a boot/runtime event (post-fs-data / boot-completed).
On cold boot /data/system/packages.list and /data/app may not be ready yet,
so track_throne() finds nothing and ksu_manager_appid stays -1. Afterwards
nothing re-triggers it before the user opens the manager.

Consequence: ksu_handle_setresuid() gates both `disable_seccomp()` and
`ksu_install_fd()` behind `ksu_is_manager_appid_valid() && is_uid_manager()`.
With appid == -1 the manager process is forked still carrying zygote's
seccomp filter (which blocks the reboot-magic fd install), so ksud prints
"KernelSU driver install syscall was blocked by seccomp" and the manager
shows "not installed / tap to install".

Fix
---
In ksu_handle_setresuid() (and the LSM cred variant), BEFORE the manager
check, if ksu_manager_appid is invalid, resolve the package owning `uid`
from /data/system/packages.list; when it is KSU_PACKAGE_NAME (com.sukisu.nova)
or an extra manager, call ksu_set_manager_appid(appid). The following
is_uid_manager() then succeeds and the fresh manager process gets seccomp
disabled + the ksu driver fd installed immediately.

Also add get_info / allowed_for_su lazy lookup as a fallback.
Idempotent; run on drivers/kernelsu after nova_uapi7_upgrade.py.
"""
import sys

KROOT = sys.argv[1].rstrip('/')
ROOT = KROOT + '/drivers/kernelsu'


def rd(p):
    return open(ROOT + '/' + p, encoding='utf-8', errors='surrogateescape').read()


def wr(p, s):
    open(ROOT + '/' + p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)


# ---------------------------------------------------------------------------
# 1. manager/throne_tracker.c : setresuid-time + caller-time lookup
# ---------------------------------------------------------------------------
p = 'manager/throne_tracker.c'
s = rd(p)
if 'track_throne_for_uid' not in s:
    uid_fn = r'''

/* cannon414: block-read /data/system/packages.list, return the package that
 * owns @appid (column 2). 0 on hit, negative otherwise. */
static int nova_lazy_find_pkg_by_uid(u32 appid, char *out, size_t outlen)
{
	const struct cred *old_cred;
	struct file *fp;
	char *buf;
	size_t carry = 0;
	const size_t chunk = 4096;
	loff_t pos = 0;
	ssize_t n;
	int ret = -ENOENT;

	if (!ksu_cred)
		return -ENOENT;
	old_cred = override_creds(ksu_cred);
	fp = filp_open(SYSTEM_PACKAGES_LIST_PATH, O_RDONLY, 0);
	if (IS_ERR(fp)) {
		ret = PTR_ERR(fp);
		goto out_revert;
	}
	buf = kmalloc(2 * chunk + KSU_MAX_PACKAGE_NAME, GFP_KERNEL);
	if (!buf) {
		filp_close(fp, 0);
		ret = -ENOMEM;
		goto out_revert;
	}
	for (;;) {
		char *line;

		n = kernel_read(fp, buf + carry, chunk, &pos);
		if (n <= 0)
			break;
		n += carry;
		buf[n] = '\0';
		line = buf;
		while (line < buf + n) {
			char *nl = strchr(line, '\n');
			char *p, *pkg, *uid_s;
			u32 v;

			if (!nl)
				break;
			*nl = '\0';
			p = line;
			pkg = strsep(&p, " ");
			uid_s = p ? strsep(&p, " ") : NULL;
			if (pkg && uid_s && !kstrtou32(uid_s, 10, &v) && v == appid) {
				strscpy(out, pkg, outlen);
				ret = 0;
				break;
			}
			line = nl + 1;
		}
		if (ret == 0)
			break;
		carry = (size_t)(buf + n - line);
		if (carry >= chunk)
			carry = 0;
		if (carry)
			memmove(buf, line, carry);
	}
	kfree(buf);
	filp_close(fp, 0);

out_revert:
	revert_creds(old_cred);
	return ret;
}

/* cannon414: identify the manager from the uid being assumed. Called from
 * ksu_handle_setresuid() BEFORE the manager check: when the package is the
 * manager's, ksu_set_manager_appid() makes is_uid_manager() succeed so the
 * new manager process gets seccomp disabled and the ksu fd installed before
 * it ever calls get_info(). */
void track_throne_for_uid(uid_t uid)
{
	u32 appid = (u32)uid % KSU_PER_USER_RANGE;
	char pkg[KSU_MAX_PACKAGE_NAME];

	if (ksu_is_manager_appid_valid())
		return;
	if (appid < 10000 || appid > 19999)
		return;

	pkg[0] = '\0';
	if (nova_lazy_find_pkg_by_uid(appid, pkg, sizeof(pkg)))
		return;
	if (strncmp(pkg, KSU_PACKAGE_NAME, sizeof(KSU_PACKAGE_NAME)) != 0 &&
	    !test_extra_pkgs(pkg))
		return;

	ksu_set_manager_appid(appid);
	pr_info("nova: manager identified by setuid: appid=%u pkg=%s\n", appid, pkg);
}

/* cannon414: caller-driven lazy lookup (process context, ioctl / perm check). */
void track_throne_for_current(void)
{
	u32 appid = (u32)current_uid().val % KSU_PER_USER_RANGE;
	char pkg[KSU_MAX_PACKAGE_NAME];

	if (ksu_is_manager_appid_valid())
		return;
	if (appid < 10000 || appid > 19999)
		return;

	pkg[0] = '\0';
	if (nova_lazy_find_pkg_by_uid(appid, pkg, sizeof(pkg)))
		return;
	if (strncmp(pkg, KSU_PACKAGE_NAME, sizeof(KSU_PACKAGE_NAME)) != 0 &&
	    !test_extra_pkgs(pkg))
		return;

	ksu_set_manager_appid(appid);
	pr_info("nova: manager identified on demand: appid=%u pkg=%s\n", appid, pkg);
}
'''
    s = s + uid_fn
    wr(p, s)
    print('[lazy] throne_tracker.c: track_throne_for_uid + track_throne_for_current added')
assert 'void track_throne_for_uid(uid_t uid)' in rd(p)

# ---------------------------------------------------------------------------
# 2. hook/setuid_hook.c : call lazy lookup in both setresuid paths
# ---------------------------------------------------------------------------
p = 'hook/setuid_hook.c'
s = rd(p)
if 'track_throne_for_uid' not in s:
    anchor = 'static __always_inline void ksu_handle_setresuid_cred(struct cred *new, const struct cred *old)\n'
    assert anchor in s, 'setuid_hook.c cred anchor missing'
    s = s.replace(anchor,
                  'extern void track_throne_for_uid(uid_t uid);\n\n' + anchor, 1)

    old1 = '\tif (unlikely(is_uid_manager(new_uid)))\n\t\tgoto install_ksu_fd;'
    assert old1 in s, 'setuid_hook.c cred manager check anchor missing'
    new1 = ('\t/* cannon414: cold boot leaves ksu_manager_appid unset. */\n'
            '\tif (!ksu_is_manager_appid_valid())\n'
            '\t\ttrack_throne_for_uid(new_uid);\n\n' + old1)
    s = s.replace(old1, new1, 1)

    old2 = '\tuid_t cur_uid = current_uid().val;\n\n\tif (cur_uid != 0)\n\t\treturn 0;\n'
    assert old2 in s, 'setuid_hook.c susfs entry anchor missing'
    new2 = ('\tuid_t cur_uid = current_uid().val;\n\n'
            '\tif (cur_uid != 0)\n\t\treturn 0;\n\n'
            '\t/* cannon414: cold boot leaves ksu_manager_appid unset, and the\n'
            '\t * zygote SID cache may not be ready either. Identify the manager\n'
            '\t * directly from the uid being assumed and, when it matches, disable\n'
            '\t * seccomp + install the ksu fd here WITHOUT depending on SID cache,\n'
            '\t * otherwise ksud hits "driver install syscall blocked by seccomp". */\n'
            '\tif (!ksu_is_manager_appid_valid())\n'
            '\t\ttrack_throne_for_uid(ruid);\n'
            '\tif (is_uid_manager(ruid)) {\n'
            '\t\tdisable_seccomp();\n'
            '\t\tpr_info("nova: install fd for manager (uid=%d)\\n", ruid);\n'
            '\t\tksu_install_fd();\n'
            '\t\treturn 0;\n'
            '\t}\n')
    s = s.replace(old2, new2, 1)
    wr(p, s)
    print('[lazy] setuid_hook.c: lazy lookup wired into LSM + SUSFS setresuid paths')
assert s.count('track_throne_for_uid(') >= 3, 'setuid_hook.c: expected >=3 calls'

# ---------------------------------------------------------------------------
# 3. supercall/dispatch.c : do_get_info fallback
# ---------------------------------------------------------------------------
p = 'supercall/dispatch.c'
s = rd(p)
if 'track_throne_for_current();' not in s:
    old = '\tif (is_manager()) {\n\t\tcmd.flags |= KSU_GET_INFO_FLAG_MANAGER;\n\t}\n'
    assert old in s, 'dispatch.c do_get_info manager anchor missing'
    new = ('\tif (!ksu_is_manager_appid_valid())\n'
           '\t\ttrack_throne_for_current();\n' + old)
    s = s.replace(old, new, 1)
    wr(p, s)
    print('[lazy] dispatch.c: do_get_info lazy lookup added')
assert 'track_throne_for_current();' in rd(p)

# ---------------------------------------------------------------------------
# 4. supercall/perm.c : allowed_for_su fallback
# ---------------------------------------------------------------------------
p = 'supercall/perm.c'
s = rd(p)
if 'track_throne_for_current();' not in s:
    old = '\treturn is_manager() || ksu_is_allow_uid_for_current(current_uid().val);\n'
    assert old in s, 'perm.c allowed_for_su anchor missing'
    new = ('\tif (!ksu_is_manager_appid_valid())\n'
           '\t\ttrack_throne_for_current();\n' + old)
    s = s.replace(old, new, 1)
    wr(p, s)
    print('[lazy] perm.c: allowed_for_su lazy lookup added')
assert 'track_throne_for_current();' in rd(p)

print('[lazy] Nova manager lazy lookup patch done')
