#!/usr/bin/env python3
"""Fix up the 4 rejected hunks of susfs_patch_to_4.14.patch (SUSFS v2.4.0)
against Xiaomi cannon 4.14.141 sources.  Idempotent; exits non-zero if any
anchor is missing so the build fails instead of producing a half-patched tree.
"""
import sys

root = sys.argv[1].rstrip('/')


def rd(p):
    return open(root + '/' + p, encoding='utf-8', errors='surrogateescape').read()


def wr(p, s):
    open(root + '/' + p, 'w', encoding='utf-8', errors='surrogateescape', newline='').write(s)


# ---------------------------------------------------------------- fdinfo.c
# hunk 4 rejected: 4.14.141 inotify_fdinfo() has the old "u32 mask = mark->mask &
# IN_ALL_EVENTS" body (no inotify_mark_user_mask()), so splice the SUSFS
# SUS_KSTAT / SUS_MOUNT branches in right after the local mask is computed.
p = 'fs/notify/fdinfo.c'
s = rd(p)
if 'orig_flow:' not in s and 'susfs_is_inode_sus_kstat' in s:
    old = (
        '\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n'
        '\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
        '\t\t\t   mask, mark->ignored_mask);\n'
    )
    new = (
        '\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '\t\tif (susfs_is_current_app_uid()) {\n'
        '\t\t\tbool is_fuse = false;\n'
        '\t\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {\n'
        '\t\t\t\tunsigned long ino = inode->i_ino;\n'
        '\t\t\t\tdev_t dev = inode->i_sb->s_dev;\n'
        '\t\t\t\tsusfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);\n'
        '\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t\t\t\tinode_mark->wd, ino, dev,\n'
        '\t\t\t\t\t\tmask, mark->ignored_mask);\n'
        '\t\t\t\tshow_mark_fhandle(m, inode);\n'
        '\t\t\t\tseq_putc(m, \'\\n\');\n'
        '\t\t\t\tiput(inode);\n'
        '\t\t\t\treturn;\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\t\tif (likely(susfs_is_current_proc_umounted())) {\n'
        '\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n'
        '\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n'
        '\t\t\t\tstruct path path;\n'
        '\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n'
        '\t\t\t\tchar *dpath;\n'
        '\t\t\t\tif (!pathname) {\n'
        '\t\t\t\t\tgoto orig_flow;\n'
        '\t\t\t\t}\n'
        '\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n'
        '\t\t\t\tif (IS_ERR_OR_NULL(dpath)) {\n'
        '\t\t\t\t\tgoto out_kfree;\n'
        '\t\t\t\t}\n'
        '\t\t\t\tif (kern_path(dpath, 0, &path)) {\n'
        '\t\t\t\t\tgoto out_kfree;\n'
        '\t\t\t\t}\n'
        '\t\t\t\tif (!d_backing_inode(path.dentry)) {\n'
        '\t\t\t\t\tgoto out_path_put;\n'
        '\t\t\t\t}\n'
        '\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t\t\t\tinode_mark->wd, d_backing_inode(path.dentry)->i_ino,\n'
        '\t\t\t\t\t\td_backing_inode(path.dentry)->i_sb->s_dev,\n'
        '\t\t\t\t\t\tmask, mark->ignored_mask);\n'
        '\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));\n'
        '\t\t\t\tseq_putc(m, \'\\n\');\n'
        '\t\t\t\tpath_put(&path);\n'
        '\t\t\t\tkfree(pathname);\n'
        '\t\t\t\tiput(inode);\n'
        '\t\t\t\treturn;\n'
        'out_path_put:\n'
        '\t\t\t\tpath_put(&path);\n'
        'out_kfree:\n'
        '\t\t\t\tkfree(pathname);\n'
        '\t\t\t}\n'
        '\t\t}\n'
        'orig_flow:\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        '\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
        '\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
        '\t\t\t   mask, mark->ignored_mask);\n'
    )
    assert s.count(old) == 1, 'fdinfo.c inotify_fdinfo anchor not found'
    s = s.replace(old, new, 1)
    wr(p, s)
    print('   fixed fs/notify/fdinfo.c (inotify_fdinfo SUS_KSTAT/SUS_MOUNT)')

# ------------------------------------------------------------ task_mmu.c
# hunk 1 rejected: 4.14.141 lacks <linux/ctype.h> in task_mmu.c include list.
p = 'fs/proc/task_mmu.c'
s = rd(p)
if 'susfs_def.h' not in s:
    anchor = '#include <linux/mm_inline.h>\n'
    assert anchor in s, 'task_mmu.c mm_inline include missing'
    inc = ('#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || '
           'defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n'
           '#include <linux/susfs_def.h>\n'
           '#endif // susfs\n')
    s = s.replace(anchor, anchor + inc, 1)
    wr(p, s)
    print('   fixed fs/proc/task_mmu.c (susfs_def.h include)')

# -------------------------------------------------------------- readdir.c
# hunk 7 rejected: filldir() must declare "struct inode *inode" used by the
# SUS_PATH block that hunk 7 also inserts.
p = 'fs/readdir.c'
s = rd(p)
if 'susfs_is_inode_sus_path(inode)' in s:
    old = (
        '\tunsigned long d_ino;\n'
        '\tint reclen = ALIGN(offsetof(struct linux_dirent, d_name) + namlen + 2,\n'
        '\t\tsizeof(long));\n'
        '\n'
        '\tbuf->error = -EINVAL;\t/* only used if we fail.. */\n'
    )
    new = (
        '\tunsigned long d_ino;\n'
        '\tint reclen = ALIGN(offsetof(struct linux_dirent, d_name) + namlen + 2,\n'
        '\t\tsizeof(long));\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n'
        '\tstruct inode *inode;\n'
        '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH\n'
        '\n'
        '\tbuf->error = -EINVAL;\t/* only used if we fail.. */\n'
    )
    assert s.count(old) == 1, 'readdir.c filldir anchor not found'
    s = s.replace(old, new, 1)
    wr(p, s)
    print('   fixed fs/readdir.c (filldir struct inode *inode)')

# ---------------------------------------------------------------- avc.c
# hunk 2 rejected: 4.14.141 has the single-state security_sid_to_context(tsid, ...)
# signature instead of the newer (state, tsid, ...) one.
p = 'security/selinux/avc.c'
s = rd(p)
if 'susfs_is_avc_log_spoofing_enabled' in s and 'if (static_branch_likely(&susfs_is_avc_log_spoofing_enabled))' not in s:
    old = '\trc = security_sid_to_context(tsid, &scontext, &scontext_len);\n'
    new = (
        old +
        '\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '\tif (static_branch_likely(&susfs_is_avc_log_spoofing_enabled)) {\n'
        '\t\tif (unlikely(tsid == susfs_ksu_sid)) {\n'
        '\t\t\tif (rc)\n'
        '\t\t\t\taudit_log_format(ab, " tsid=%d", susfs_priv_app_sid);\n'
        '\t\t\telse {\n'
        '\t\t\t\taudit_log_format(ab, " tcontext=%s", "u:r:priv_app:s0:c512,c768");\n'
        '\t\t\t\tkfree(scontext);\n'
        '\t\t\t}\n'
        '\t\t\tgoto bypass_orig_flow;\n'
        '\t\t}\n'
        '\t}\n'
        '#endif\n'
        '\n'
    )
    assert s.count(old) == 1, 'avc.c security_sid_to_context(tsid) anchor not found'
    s = s.replace(old, new, 1)
    wr(p, s)
    print('   fixed security/selinux/avc.c (avc log spoofing block)')

print('   susfs fixups done')
