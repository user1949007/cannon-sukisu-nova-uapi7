#!/usr/bin/env bash
# Build SukiSU-Nova (main, UAPI 7) + SUSFS v2.4.0 into Xiaomi cannon 4.14.141.
# Keeps the exact stock MIUI .config (LTO+CFI+MODVERSIONS) so all vendor .ko
# (WiFi/BT/GPS/FM) load with 998/998 CRC match and identical struct module layout.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$ROOT/out}
SRC=${SRC:-$ROOT/src}
CLANG_DIR=${CLANG_DIR:-/opt/clang}
export PATH="$CLANG_DIR/bin:$PATH"
JOBS=${JOBS:-$(nproc)}
CROSS=${CROSS:-aarch64-linux-gnu-}
LOCALVER=${LOCALVER:--g602b429}
BUILD_TS=${BUILD_TS:-"Tue Dec 29 21:00:00 CST 2026"}

echo "== 0. toolchain check"
command -v make git bc flex bison python3 >/dev/null
[ -x "$CLANG_DIR/bin/clang" ] || { echo "clang not found in $CLANG_DIR"; exit 1; }
"$CLANG_DIR/bin/clang" --version | head -1

echo "== 1. kernel source (MiCode cannon-q-oss, 4.14.141)"
mkdir -p "$OUT"
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch cannon-q-oss \
    https://github.com/MiCode/Xiaomi_Kernel_OpenSource.git "$SRC"
fi
cd "$SRC"
V=$(awk '/^VERSION/{v=$3} /^PATCHLEVEL/{p=$3} /^SUBLEVEL/{s=$3} END{print v"."p"."s}' Makefile)
echo "   kernel version: $V"
[ "$V" = "4.14.141" ] || { echo "FATAL: expected 4.14.141, got $V"; exit 1; }

echo "== 2. SukiSU-Nova builtin-new (4.14 ultralegacy, UAPI 7 upgrade) -> drivers/kernelsu"
rm -rf drivers/kernelsu
cp -a "$ROOT/nova/kernel" drivers/kernelsu
rm -rf drivers/kernelsu/.vscode drivers/kernelsu/.git
grep -q 'kernelsu/' drivers/Makefile || \
  printf 'obj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || \
  sed -i '$i source "drivers/kernelsu/Kconfig"' drivers/Kconfig

echo "== 2a. UAPI 6 -> 7 upgrade + 35198 manager hash + allowlist sync"
python3 "$ROOT/nova_uapi7_upgrade.py" .

echo "== 2b. lazy manager identification (cold-boot seccomp/fd fix)"
python3 "$ROOT/nova_manager_lazy.py" .

echo "== 3. pre-inject can_umount/path_umount into fs/namespace.c"
python3 - "$ROOT" <<'PY'
import sys, os
ROOT = sys.argv[1]
p = 'fs/namespace.c'
s = open(p).read()
if 'int path_umount(struct path *path, int flags)' not in s:
    anchor = 'static bool is_mnt_ns_file(struct dentry *dentry)'
    assert anchor in s
    inject = (
        'static int can_umount(const struct path *path, int flags)\n'
        '{\n'
        '\tstruct mount *mnt = real_mount(path->mnt);\n'
        '\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))\n'
        '\t\treturn -EINVAL;\n'
        '\tif (!may_mount())\n'
        '\t\treturn -EPERM;\n'
        '\tif (path->dentry != path->mnt->mnt_root)\n'
        '\t\treturn -EINVAL;\n'
        '\tif (!check_mnt(mnt))\n'
        '\t\treturn -EINVAL;\n'
        '\tif (mnt->mnt.mnt_flags & MNT_LOCKED)\n'
        '\t\treturn -EINVAL;\n'
        '\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))\n'
        '\t\treturn -EPERM;\n'
        '\treturn 0;\n'
        '}\n\n'
        'int path_umount(struct path *path, int flags)\n'
        '{\n'
        '\tstruct mount *mnt = real_mount(path->mnt);\n'
        '\tint ret;\n'
        '\tret = can_umount(path, flags);\n'
        '\tif (!ret)\n'
        '\t\tret = do_umount(mnt, flags);\n'
        '\tdput(path->dentry);\n'
        '\tmntput_no_expire(mnt);\n'
        '\treturn ret;\n'
        '}\n\n'
    )
    s = s.replace(anchor, inject + anchor, 1)
    open(p, 'w').write(s)
    print('   fs/namespace.c: can_umount + path_umount injected')
h = 'fs/internal.h'
t = open(h).read()
if 'int path_umount(' not in t:
    a = 'extern void __init mnt_init(void);'
    assert a in t
    t = t.replace(a, a + '\nint path_umount(struct path *path, int flags);', 1)
    open(h, 'w').write(t)
    print('   fs/internal.h: path_umount declared')
PY

echo "== 3c. neutralize scripts/setlocalversion (stock vermagic has no + suffix)"
cat > scripts/setlocalversion <<'SETLOCAL'
#!/bin/sh
if [ -f include/config/auto.conf ]; then
	. include/config/auto.conf
fi
printf '%s' "$CONFIG_LOCALVERSION"
SETLOCAL
chmod +x scripts/setlocalversion

echo "== 3d. exec-only mapping readable (add VM_READ when PROT_EXEC)"
python3 - <<'PY'
p = 'include/linux/mman.h'
s = open(p).read()
if '_calc_vm_trans(prot, PROT_EXEC,  VM_READ )' not in s:
    old = '\t       _calc_vm_trans(prot, PROT_EXEC,  VM_EXEC) |\n'
    assert old in s, 'mman.h anchor missing'
    s = s.replace(old, old + '\t       _calc_vm_trans(prot, PROT_EXEC,  VM_READ ) |\n', 1)
    open(p, 'w').write(s)
    print('   include/linux/mman.h: PROT_EXEC now also sets VM_READ')
else:
    print('   include/linux/mman.h: already patched')
PY

echo "== 3e. SUSFS v2.4.0 kernel patch (+ 4.14.141 fixups)"
if ! grep -q 'susfs_is_inode_sus_path' fs/namei.c; then
  set +e
  patch -p1 --forward --no-backup-if-mismatch < "$ROOT/susfs_patch_to_4.14.patch" > "$OUT/susfs_patch.log" 2>&1
  set -e
  grep -E '^patching file|FAILED|rejects' "$OUT/susfs_patch.log" || true
  find . -name '*.rej' -delete
  find . -name '*.orig' -delete
  python3 "$ROOT/susfs_fixups.py" .
else
  echo "   susfs kernel patch already applied"
fi
python3 - <<'PY'
import os, sys
need = [
    ('fs/susfs.c', 'susfs_add_sus_path'),
    ('include/linux/susfs.h', 'SUSFS_VERSION'),
    ('include/linux/susfs_def.h', 'CMD_SUSFS_ADD_SUS_PATH'),
    ('fs/Makefile', 'susfs.o'),
    ('fs/readdir.c', 'susfs_is_inode_sus_path(inode)'),
    ('fs/notify/fdinfo.c', 'orig_flow:'),
    ('fs/proc/task_mmu.c', 'susfs_def.h'),
    ('security/selinux/avc.c', 'susfs_is_avc_log_spoofing_enabled'),
    ('fs/namei.c', 'susfs_is_inode_sus_path'),
    ('fs/stat.c', 'susfs_is_inode_sus_kstat'),
]
bad = []
for path, pat in need:
    if not os.path.exists(path): bad.append('missing ' + path); continue
    if pat not in open(path, encoding='utf-8', errors='surrogateescape').read():
        bad.append('%s missing in %s' % (pat, path))
if bad:
    print('FATAL: susfs patch verification failed:'); [print('  -',b) for b in bad]; sys.exit(1)
print('   susfs kernel patch verified (%d anchors)' % len(need))
PY

echo "== 3g. inject ksu_handle_setresuid inline hook into kernel/sys.c"
python3 "$ROOT/nova_setresuid_hook.py" .

echo "== 3h. inject ksu_handle_sys_reboot inline hook into kernel/reboot.c"
python3 "$ROOT/nova_reboot_hook.py" .

echo "== 3i. re-wire ksu_install_rc_hook -> apply_kernelsu_rules under SUSFS"
python3 "$ROOT/nova_rc_hook.py" .

echo "== 3j. inject ksu_handle_execveat sucompat hook into fs/exec.c"
python3 "$ROOT/nova_execve_hook.py" .

echo "== 3k. inject controlled shell debug root magic (uid 2000 only, no persistence)"
python3 "$ROOT/nova_debug_shell.py" .

echo "== 3l. port UAPI 7 UID policy event-fd/snapshot ioctls (Zygisk Next 1.5.4)"
python3 "$ROOT/nova_uid_policy.py" .

echo "== 3m. allow statx(291) through Android 10 zygote seccomp (ChunQiu stability)"
python3 "$ROOT/nova_statx_seccomp.py" .

echo "== 3n. integrate NoMount v2.4.1 VFS engine (CONFIG_NOMOUNT=y)"
python3 "$ROOT/nova_nomount.py" .

echo "== 4. config: exact stock MIUI .config (+ KSU/SUSFS), keep stock LTO+CFI"
cp "$ROOT/stock.config" "$OUT/.config"
python3 - "$OUT/.config" "$LOCALVER" <<'PY'
import sys
p, lv = sys.argv[1], sys.argv[2]
lines = open(p, encoding='utf-8', errors='surrogateescape').read().splitlines()
out = []
for l in lines:
    if l.startswith('CONFIG_LOCALVERSION_AUTO='):
        out.append('# CONFIG_LOCALVERSION_AUTO is not set')
    elif l.startswith('CONFIG_LOCALVERSION='):
        out.append('CONFIG_LOCALVERSION="%s"' % lv)
    elif l.startswith('CONFIG_DEBUG_INFO='):
        out.append('# CONFIG_DEBUG_INFO is not set')
    else:
        out.append(l)
have = set(x.split('=')[0].strip() for x in out)
block = [
    'CONFIG_KSU=y',
    'CONFIG_KPROBES=y',
    'CONFIG_KSU_SUSFS_INLINE_HOOK=y',
    'CONFIG_KSU_SUSFS=y',
    'CONFIG_KSU_SUSFS_SUS_PATH=y',
    'CONFIG_KSU_SUSFS_SUS_MOUNT=y',
    'CONFIG_KSU_SUSFS_SUS_KSTAT=y',
    'CONFIG_KSU_SUSFS_SPOOF_UNAME=y',
    'CONFIG_KSU_SUSFS_ENABLE_LOG=y',
    'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y',
    'CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y',
    'CONFIG_KSU_SUSFS_OPEN_REDIRECT=y',
    'CONFIG_KSU_SUSFS_SUS_MAP=y',
    'CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y',
    'CONFIG_NOMOUNT=y',
    'CONFIG_KEYS=y',
]
for b in block:
    key = b.split('=')[0].replace('# ', '').strip()
    if key not in have:
        out.append(b)
open(p, 'w', newline='').write('\n'.join(out) + '\n')
print('   .config seeded from stock.config (LOCALVERSION=%s)' % lv)
PY
make O="$OUT" ARCH=arm64 \
  CC=clang CLANG_TRIPLE=${CROSS} CROSS_COMPILE=${CROSS} \
  HOSTCC=gcc HOSTCXX=g++ LD=ld.lld \
  olddefconfig
for k in CONFIG_LTO_CLANG CONFIG_CFI_CLANG CONFIG_MODVERSIONS CONFIG_KSU CONFIG_KPROBES; do
  grep -q "^$k=y" "$OUT/.config" || { echo "FATAL: $k lost"; exit 1; }
done
diff -u "$ROOT/stock.config" "$OUT/.config" | grep -E '^[+-][^+-]' > "$OUT/config.diff" || true
echo "   config delta vs stock ($(wc -l < "$OUT/config.diff" | tr -d ' ') lines):"
sed 's/^/     /' "$OUT/config.diff"

echo "== 4a. generate SELinux flask.h / av_permissions.h (build-time headers needed by KSU selinux headers)"
mkdir -p "$OUT/security/selinux"
gcc -I"$SRC/security/selinux/include" "$SRC/scripts/selinux/genheaders/genheaders.c" -o "$OUT/genheaders"
"$OUT/genheaders" "$OUT/security/selinux/flask.h" "$OUT/security/selinux/av_permissions.h"
ls -l "$OUT/security/selinux/flask.h" "$OUT/security/selinux/av_permissions.h"

echo "== 4b. compile drivers/kernelsu with -k to collect ALL 4.14 errors in one pass"
export PATH="$CLANG_DIR/bin:$PATH"
set +e
make -k O="$OUT" ARCH=arm64 \
  CC=clang CLANG_TRIPLE=${CROSS} CROSS_COMPILE=${CROSS} \
  HOSTCC=gcc HOSTCXX=g++ LD=ld.lld \
  KBUILD_BUILD_USER=builder KBUILD_BUILD_HOST=c4-miui-ota-bd094.bj \
  KBUILD_BUILD_TIMESTAMP="$BUILD_TS" \
  -j"$JOBS" drivers/kernelsu/ 2>&1 | tee "$OUT/ksu_build.log"
KSU_RC=${PIPESTATUS[0]}
set -e
if [ "$KSU_RC" != "0" ]; then
  echo "--- ALL KSU COMPILE ERRORS ($(grep -c 'error:' "$OUT/ksu_build.log") total) ---"
  grep -n "error:" "$OUT/ksu_build.log" | head -150
  exit 1
fi
echo "   drivers/kernelsu/ all objects compiled cleanly"

echo "== 5. build Image.gz-dtb (stock config, clang 9.0.3 + ld.lld, LTO+CFI ON)"
make O="$OUT" ARCH=arm64 \
  CC=clang CLANG_TRIPLE=${CROSS} CROSS_COMPILE=${CROSS} \
  HOSTCC=gcc HOSTCXX=g++ LD=ld.lld \
  KBUILD_BUILD_USER=builder KBUILD_BUILD_HOST=c4-miui-ota-bd094.bj \
  KBUILD_BUILD_TIMESTAMP="$BUILD_TS" \
  -j"$JOBS" Image.gz-dtb

echo "== 5b. ABI self-check: built kernel vs stock vendor modules"
python3 "$ROOT/verify_compat.py" "$OUT/Module.symvers" "$ROOT/expected_kernel_crcs.json"

IMG=$OUT/arch/arm64/boot/Image.gz-dtb
ls -lh "$IMG"

echo "== 5c. struct module layout probe (must be 0x340 / init 0x158 / exit 0x310)"
M=/tmp/layout_probe
rm -rf "$M" && mkdir -p "$M"
cat > "$M/probe.c" <<'CEOF'
#include <linux/module.h>
#include <linux/init.h>
static int __init probe_init(void) { return 0; }
static void __exit probe_exit(void) { }
module_init(probe_init);
module_exit(probe_exit);
MODULE_LICENSE("GPL");
CEOF
echo 'obj-m := probe.o' > "$M/Makefile"
make -C "$SRC" O="$OUT" ARCH=arm64 CC=clang CLANG_TRIPLE=${CROSS} CROSS_COMPILE=${CROSS} \
  HOSTCC=gcc HOSTCXX=g++ LD=ld.lld M="$M" modules
python3 - "$M/probe.ko" <<'PY'
import struct, sys
d = open(sys.argv[1], 'rb').read()
e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
es, en, si = struct.unpack_from('<HHH', d, 0x3a)
secs = [struct.unpack_from('<IIQQQQIIQQ', d, e_shoff + i * es) for i in range(en)]
shstr = secs[si]; st = d[shstr[4]:shstr[4] + shstr[5]]
def nm(s): return st[s[0]:st.find(b'\0', s[0])].decode()
by = {nm(s): s for s in secs}
tm = by.get('.gnu.linkonce.this_module'); size = tm[5]
rela = by.get('.rela.gnu.linkonce.this_module'); offs = {}
if rela:
    symtab = secs[rela[6]]; strtab = secs[symtab[6]]
    sd = d[strtab[4]:strtab[4] + strtab[5]]
    for k in range(rela[5] // 24):
        off, info, addend = struct.unpack_from('<QQq', d, rela[4] + k * 24)
        so = symtab[4] + (info >> 32) * 24
        snm = struct.unpack_from('<I', d, so)[0]
        symname = sd[snm:sd.find(b'\0', snm)].decode()
        if symname in ('init_module', 'cleanup_module'): offs[symname] = off
print('   BUILT sizeof(struct module) = 0x%x (stock 0x340)' % size)
print('   BUILT init_module offset   = 0x%x (stock 0x158)' % offs.get('init_module', -1))
print('   BUILT cleanup_module offset= 0x%x (stock 0x310)' % offs.get('cleanup_module', -1))
ok = (size == 0x340 and offs.get('init_module') == 0x158 and offs.get('cleanup_module') == 0x310)
print('   STRUCT_MODULE_LAYOUT_%s' % ('MATCH' if ok else 'MISMATCH'))
if not ok: sys.exit(1)
PY

echo "== 6. sanity: version + UAPI7 / SUSFS / CFI markers"
python3 - "$IMG" <<'PY'
import sys, zlib
d = open(sys.argv[1], 'rb').read()
o = zlib.decompressobj(16 + zlib.MAX_WBITS)
u = o.decompress(d, 256 * 1024 * 1024)
i = u.find(b'Linux version 4.14')
print('   decompressed Image bytes:', len(u), 'linux_banner at', i)
if i >= 0: print('   ', u[i:i + 120].split(b'\0')[0].decode('latin1', 'replace'))
need = {
    b'4.14.141-g602b429 SMP preempt mod_unload modversions aarch64': 'vermagic',
    b'welcome to KernelSU version': 'Nova KSU driver',
    b'com.sukisu.nova': 'Nova manager package',
    b'__cfi_slowpath': 'CFI slowpath export (vendor modules)',
    b'v2.4.0': 'SUSFS version',
}
bad = 0
for pat, label in need.items():
    ok = pat in u
    print('   [%s] %s' % ('OK' if ok else 'MISSING', label))
    if not ok: bad += 1
if bad: sys.exit(1)
PY

echo "== 6c. build selinux_shield.ko (external module, CRC-matched to this kernel)"
mkdir -p "$ROOT/dist"
make -C "$SRC" O="$OUT" ARCH=arm64 \
  CC=clang CLANG_TRIPLE=${CROSS} CROSS_COMPILE=${CROSS} \
  HOSTCC=gcc HOSTCXX=g++ LD=ld.lld \
  KBUILD_BUILD_USER=builder KBUILD_BUILD_HOST=c4-miui-ota-bd094.bj \
  KBUILD_BUILD_TIMESTAMP="$BUILD_TS" \
  M="$ROOT/selinux_shield" modules 2>&1 | tee "$OUT/shield_build.log"
[ -f "$ROOT/selinux_shield/selinux_shield.ko" ] || { echo "FATAL: selinux_shield.ko not built"; tail -40 "$OUT/shield_build.log"; exit 1; }
cp -f "$ROOT/selinux_shield/selinux_shield.ko" "$ROOT/dist/selinux_shield.ko"
sha256sum "$ROOT/dist/selinux_shield.ko"
if [ "${SHIELD_ONLY:-0}" = "1" ]; then
  echo "DONE (SHIELD_ONLY) -> $ROOT/dist/selinux_shield.ko"
  exit 0
fi

echo "== 7. repack boot.img"
python3 "$ROOT/repack_boot.py" repack "$ROOT/bootbase" "$IMG" \
  "$ROOT/dist/boot_sukisu_nova_uapi7_cannon.img" \
  "$ROOT/dist/vbmeta_disabled.img"
( cd "$ROOT/dist" && sha256sum boot_sukisu_nova_uapi7_cannon.img vbmeta_disabled.img selinux_shield.ko | tee SHA256SUMS )
echo "DONE -> $ROOT/dist/"
