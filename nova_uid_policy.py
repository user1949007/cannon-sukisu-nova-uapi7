#!/usr/bin/env python3
"""Port SukiSU-Nova main's UAPI 7 UID policy event-fd/snapshot ioctls to the
4.14 builtin-new unity build.

Zygisk Next 1.5.4 calls KSU_IOCTL_GET_UID_POLICY_EVENT_FD (ioctl 'K',25) to
watch root policy changes; without a handler the ioctl returns -ENOTTY/95 and
ZN's zygote injector crashes in a loop. We wire:
  - ksu_uid_policy_mutex (shared with allowlist)
  - generation / wait queue / changed / notify
  - ksu_get_uid_policy_snapshot() in allowlist.c
  - do_check_fastbootd (stub, requested=0)
  - ioctl handlers 23/24/25 in dispatch.c
"""
import os
import sys

ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "."
KROOT = os.path.join(ROOT, "drivers", "kernelsu")


def rd(p):
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


# ---- 1. ksu.c: include uid_policy.h (decls) and uid_policy.c (unity body) ----
p = os.path.join(KROOT, "ksu.c")
s = rd(p)
if 'policy/uid_policy.c' not in s:
    a = '#include "policy/allowlist.h"\n'
    assert s.count(a) == 1, 'ksu.c policy/allowlist.h decl anchor'
    s = s.replace(a, a + '#include "policy/uid_policy.h"\n', 1)
    b = '#include "policy/allowlist.c"\n'
    assert s.count(b) == 1, 'ksu.c policy/allowlist.c body anchor'
    s = s.replace(b, b + '#include "policy/uid_policy.c"\n', 1)
    wr(p, s)
    print('[uid_policy] ksu.c: include uid_policy.h/.c')

# ---- 2. allowlist.c: shared mutex + helpers + snapshot + change notify ----
p = os.path.join(KROOT, "policy", "allowlist.c")
s = rd(p)
if 'KSU_UID_POLICY_CANNON' not in s:
    # share the allowlist mutex with uid_policy
    old = 'static DEFINE_MUTEX(allowlist_mutex);'
    assert s.count(old) == 1, 'allowlist_mutex decl anchor'
    s = s.replace(old, '/* KSU_UID_POLICY_CANNON */\nDEFINE_MUTEX(ksu_uid_policy_mutex);\n#define allowlist_mutex ksu_uid_policy_mutex', 1)

    # insert helper functions right before profile_valid
    anchor = 'static bool profile_valid(struct app_profile *profile)'
    assert s.count(anchor) == 1, 'profile_valid anchor'
    helpers = '''static bool uid_policy_allow_su(uid_t uid, const struct app_profile *profile)
{
	if (forbid_system_uid(uid))
		return false;
	if (unlikely(is_uid_manager(uid)))
		return true;
	if (unlikely(allow_shell) && uid == SHELL_UID)
		return true;
	return profile && profile->allow_su;
}

static bool uid_policy_should_umount(uid_t uid, const struct app_profile *profile)
{
	if (likely(ksu_is_manager_appid_valid()) && unlikely(ksu_get_manager_appid() == uid % PER_USER_RANGE))
		return false;
	if (!profile)
		return READ_ONCE(default_non_root_profile.umount_modules);
	if (profile->allow_su)
		return false;
	if (profile->nrp_config.use_default)
		return READ_ONCE(default_non_root_profile.umount_modules);
	return profile->nrp_config.profile.umount_modules;
}

static bool default_uid_policy_umount(void)
{
	return READ_ONCE(default_non_root_profile.umount_modules);
}

static bool uid_policy_equal(const struct app_profile *old, const struct app_profile *new)
{
	uid_t uid = new->curr_uid;
	return uid_policy_allow_su(uid, old) == uid_policy_allow_su(uid, new) &&
	       uid_policy_should_umount(uid, old) == uid_policy_should_umount(uid, new);
}

int ksu_get_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd *cmd, struct ksu_uid_policy *entries)
{
	struct perm_data *p;
	u32 count = 0;
	int bucket;

	mutex_lock(&ksu_uid_policy_mutex);
	hash_for_each (allow_list, bucket, p, list) {
		uid_t uid = p->profile.curr_uid;
		if (uid == KSU_APP_PROFILE_PRESERVE_UID)
			continue;
		if (count < cmd->capacity) {
			entries[count] = (struct ksu_uid_policy){
				.uid = uid,
				.allow_su = uid_policy_allow_su(uid, &p->profile),
				.umount_modules = uid_policy_should_umount(uid, &p->profile),
			};
		}
		count++;
	}
	cmd->generation = ksu_uid_policy_generation();
	cmd->count = count;
	cmd->manager_appid = ksu_get_manager_appid();
	cmd->default_umount_modules = default_uid_policy_umount();
	mutex_unlock(&ksu_uid_policy_mutex);

	return count > cmd->capacity ? -ENOSPC : 0;
}

'''
    s = s.replace(anchor, helpers + anchor, 1)

    # ksu_set_app_profile: track changed and notify
    old = '''int ksu_set_app_profile(struct app_profile *profile)
{
	struct perm_data *p, *np;
	int result = 0;
'''
    new = '''int ksu_set_app_profile(struct app_profile *profile)
{
	struct perm_data *p, *np;
	int result = 0;
	bool changed = false;
'''
    assert s.count(old) == 1, 'set_app_profile head anchor'
    s = s.replace(old, new, 1)

    old = '''			memcpy(&np->profile, profile, sizeof(*profile));
			hlist_replace_rcu(&p->list, &np->list);
			put_perm_data(p);
			goto out;'''
    new = '''			memcpy(&np->profile, profile, sizeof(*profile));
			changed = profile->curr_uid != KSU_APP_PROFILE_PRESERVE_UID && !uid_policy_equal(&p->profile, profile);
			hlist_replace_rcu(&p->list, &np->list);
			put_perm_data(p);
			goto out;'''
    assert s.count(old) == 1, 'set_app_profile replace anchor'
    s = s.replace(old, new, 1)

    old = '''	hash_add_rcu(allow_list, &np->list, np->profile.curr_uid);
	++allow_list_count;

out:
	result = 0;

	if (unlikely(profile->curr_uid == KSU_APP_PROFILE_PRESERVE_UID)) {
		// set default non root profile
		default_non_root_profile.umount_modules = profile->nrp_config.profile.umount_modules;
	}

out_unlock:
	mutex_unlock(&allowlist_mutex);
	return result;
}'''
    new = '''	hash_add_rcu(allow_list, &np->list, np->profile.curr_uid);
	++allow_list_count;
	changed = profile->curr_uid != KSU_APP_PROFILE_PRESERVE_UID;

out:
	result = 0;

	if (unlikely(profile->curr_uid == KSU_APP_PROFILE_PRESERVE_UID)) {
		// set default non root profile
		bool old_umount = default_uid_policy_umount();
		WRITE_ONCE(default_non_root_profile.umount_modules, profile->nrp_config.profile.umount_modules);
		changed = old_umount != default_uid_policy_umount();
	}

out_unlock:
	if (changed)
		ksu_uid_policy_changed();
	mutex_unlock(&allowlist_mutex);
	if (changed)
		ksu_uid_policy_notify();
	return result;
}'''
    assert s.count(old) == 1, 'set_app_profile tail anchor'
    s = s.replace(old, new, 1)

    # ksu_prune_allowlist: changed + notify
    old = '''	mutex_unlock(&allowlist_mutex);

	if (modified) {
		smp_mb();
		ksu_persistent_allow_list();
	}'''
    new = '''	if (modified)
		ksu_uid_policy_changed();
	mutex_unlock(&allowlist_mutex);

	if (modified) {
		ksu_uid_policy_notify();
		smp_mb();
		ksu_persistent_allow_list();
	}'''
    assert s.count(old) == 1, 'prune anchor'
    s = s.replace(old, new, 1)

    wr(p, s)
    print('[uid_policy] allowlist.c: shared mutex + helpers + snapshot + notify')

# ---- 3. allowlist.h: expose ksu_get_uid_policy_snapshot ----
p = os.path.join(KROOT, "policy", "allowlist.h")
s = rd(p)
if 'ksu_get_uid_policy_snapshot' not in s:
    a = 'void ksu_persistent_allow_list();\n'
    assert s.count(a) == 1, 'allowlist.h anchor'
    s = s.replace(a, a + '\nstruct ksu_get_uid_policy_snapshot_cmd;\nstruct ksu_uid_policy;\nint ksu_get_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd *cmd, struct ksu_uid_policy *entries);\n', 1)
    wr(p, s)
    print('[uid_policy] allowlist.h: snapshot decl')

# ---- 4. dispatch.c: do_check_fastbootd + 3 ioctl handlers ----
p = os.path.join(KROOT, "supercall", "dispatch.c")
s = rd(p)
if 'KSU_UAPI7_CANNON' in s:
    # nova_uapi7_upgrade.py ran first and registered stub handlers, one of
    # which returns -EOPNOTSUPP (errno 95) for GET_UID_POLICY_EVENT_FD.
    # Rewire those table entries to the real UID policy implementation.
    stub_fn = '''static int do_get_uid_policy_event_fd(void __user *arg)
{
\treturn -EOPNOTSUPP;
}

'''
    assert stub_fn in s, 'dispatch EOPNOTSUPP stub anchor'
    s = s.replace(stub_fn, '', 1)
    s = s.replace('.handler = do_get_uid_policy_snapshot',
                  '.handler = ksu_uid_policy_get_snapshot', 1)
    s = s.replace('.handler = do_get_uid_policy_event_fd',
                  '.handler = ksu_uid_policy_get_event_fd', 1)
    s = s.replace(
        '{ .cmd = KSU_IOCTL_CHECK_FASTBOOTD, .name = "CHECK_FASTBOOTD", .handler = do_check_fastbootd, .perm_check = always_allow }',
        '{ .cmd = KSU_IOCTL_CHECK_FASTBOOTD, .name = "CHECK_FASTBOOTD", .handler = do_check_fastbootd, .perm_check = only_root }', 1)
    wr(p, s)
    print('[uid_policy] dispatch.c: rewired upgrade.py stubs -> real uid_policy handlers')
elif 'KSU_IOCTL_GET_UID_POLICY_EVENT_FD' not in s:
    a = 'static int do_grant_root(void __user *arg)'
    assert s.count(a) == 1, 'dispatch head anchor'
    stub = '''static int do_check_fastbootd(void __user *arg)
{
	struct ksu_check_fastbootd_cmd cmd = { .requested = 0 };
	if (copy_to_user(arg, &cmd, sizeof(cmd)))
		return -EFAULT;
	return 0;
}

'''
    s = s.replace(a, stub + a, 1)
    b = '\t{ .cmd = 0, .name = NULL, .handler = NULL, .perm_check = NULL } // Sentinel'
    assert s.count(b) == 1, 'dispatch sentinel anchor'
    entries = '''	{ .cmd = KSU_IOCTL_CHECK_FASTBOOTD, .name = "CHECK_FASTBOOTD", .handler = do_check_fastbootd, .perm_check = only_root },
	{ .cmd = KSU_IOCTL_GET_UID_POLICY_SNAPSHOT, .name = "GET_UID_POLICY_SNAPSHOT", .handler = ksu_uid_policy_get_snapshot, .perm_check = manager_or_root },
	{ .cmd = KSU_IOCTL_GET_UID_POLICY_EVENT_FD, .name = "GET_UID_POLICY_EVENT_FD", .handler = ksu_uid_policy_get_event_fd, .perm_check = manager_or_root },
'''
    s = s.replace(b, entries + b, 1)
    wr(p, s)
    print('[uid_policy] dispatch.c: 3 UAPI7 ioctl handlers')

print('[uid_policy] DONE')
