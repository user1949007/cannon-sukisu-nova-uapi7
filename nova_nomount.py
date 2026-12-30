#!/usr/bin/env python3
"""Integrate NoMount v2.4.1 (CONFIG_NOMOUNT=y) into cannon 4.14.141 kernel tree.

Source: https://github.com/maxsteeel/nomount tag v2.4.1 (kernel/src/*).
NoMount is a kernel-level VFS path redirection metamodule; it requires the
kernel-side engine built in (CONFIG_NOMOUNT=y) for 4.14 legacy kernels --
precompiled LKMs only target GKI 5.10+.

Run on the extracted kernel tree root (containing fs/):
    python3 nova_nomount.py .
Idempotent.
"""
import os
import shutil
import sys

CI = os.path.dirname(os.path.abspath(__file__))
KROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "."
SRC = os.path.join(CI, "nomount_src")
DST = os.path.join(KROOT, "fs", "nomount")

FILES = ("Kconfig", "Makefile", "nomount.c", "nomount.h")
for f in FILES:
    assert os.path.isfile(os.path.join(SRC, f)), "missing nomount_src/" + f

os.makedirs(DST, exist_ok=True)
for f in FILES:
    shutil.copyfile(os.path.join(SRC, f), os.path.join(DST, f))
print("[nomount] copied %s -> fs/nomount/" % ", ".join(FILES))

# fs/Kconfig: add source before last endmenu
p = os.path.join(KROOT, "fs", "Kconfig")
s = open(p, encoding="utf-8", errors="surrogateescape").read()
if 'source "fs/nomount/Kconfig"' not in s:
    lines = s.splitlines()
    last = max((i for i, l in enumerate(lines) if l.startswith("endmenu")), default=None)
    assert last is not None, "fs/Kconfig endmenu missing"
    lines.insert(last, 'source "fs/nomount/Kconfig"')
    open(p, "w", encoding="utf-8", errors="surrogateescape").write("\n".join(lines) + "\n")
    print("[nomount] fs/Kconfig: source added")

# fs/Makefile: add obj-$(CONFIG_NOMOUNT) += nomount/
p = os.path.join(KROOT, "fs", "Makefile")
s = open(p, encoding="utf-8", errors="surrogateescape").read()
if "obj-$(CONFIG_NOMOUNT)" not in s:
    s = s.rstrip("\n") + "\nobj-$(CONFIG_NOMOUNT) += nomount/\n"
    open(p, "w", encoding="utf-8", errors="surrogateescape").write(s)
    print("[nomount] fs/Makefile: obj-$(CONFIG_NOMOUNT) += nomount/ added")

# 4.14.141 compatibility fixups (applied on top of upstream v2.4.1 source)
nc = os.path.join(DST, "nomount.c")
c = open(nc, encoding="utf-8", errors="surrogateescape").read()

# Linux 4.14: dentry->d_inode accessor and inode->i_rwsem etc. are fine, but
# 4.14 lacks lockless page cache helpers used by some newer paths. Add fixups
# here as CI compilation reveals them.
open(nc, "w", encoding="utf-8", errors="surrogateescape").write(c)
print("[nomount] ready for 4.14.141 build with CONFIG_NOMOUNT=y")
