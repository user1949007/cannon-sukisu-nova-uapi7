#!/usr/bin/env python3
"""cannon (Redmi Note 9 5G / M2007J22C) boot.img v2 repack for KernelSU-Next.

Takes the stock boot.img apart (or a pre-extracted bootbase dir) and rebuilds a
new boot image around a freshly compiled kernel (Image.gz-dtb), refreshing the
AVB hash descriptor + footer so the result stays AVB-consistent.

Usage:
  repack_boot.py extract <stock boot.img> <bootbase dir>
  repack_boot.py repack  <bootbase dir> <Image.gz-dtb> <out boot.img> [vbmeta_disabled.img]

Layout of the stock image (header_version=2, page=2048):
  page 0        boot_img_hdr_v2 (1660 bytes, zero padded to 2048)
  +kernel_size  kernel   (gzip stream + appended dtb)
  +ramdisk_size ramdisk  (gzip cpio)
  second (0)
  dtb
  -- one padding page --
  vbmeta (AVB0, 1472 bytes)
  .. zero padding to 64 MiB ..
  last 64 bytes AVBf footer (big endian)
"""
import hashlib
import json
import os
import struct
import sys

PAGE = 2048
FOOTER = 64
VBMETA_PAD = 4096  # stock vbmeta.img / avbtool --padding_size


def align(n, ps=PAGE):
    return ((n + ps - 1) // ps) * ps


def parse_boot(path):
    d = open(path, 'rb').read()
    if d[:8] != b'ANDROID!':
        raise SystemExit('not a boot image')
    ps = struct.unpack_from('<I', d, 36)[0]
    ks, rs, ss = (struct.unpack_from('<I', d, o)[0] for o in (8, 16, 24))
    dtb_sz = struct.unpack_from('<I', d, 1648)[0]
    ko = ps
    ro = ko + align(ks, ps)
    so = ro + align(rs, ps)
    do = so + align(ss, ps)
    footer = d[-FOOTER:]
    if footer[:4] != b'AVBf':
        raise SystemExit('no AVB footer')
    orig_size, vb_off, vb_size = struct.unpack_from('>QQQ', footer, 12)
    return dict(data=d, ps=ps, ks=ks, rs=rs, ss=ss, dtb_sz=dtb_sz,
                ko=ko, ro=ro, so=so, do=do,
                footer=footer, orig_size=orig_size,
                vb_off=vb_off, vb_size=vb_size,
                vbmeta=d[vb_off:vb_off + vb_size])


def cmd_extract(boot, outdir):
    b = parse_boot(boot)
    os.makedirs(outdir, exist_ok=True)
    w = lambda n, x: open(os.path.join(outdir, n), 'wb').write(x)
    w('header.bin', b['data'][:b['ps']])
    w('ramdisk.cpio.gz', b['data'][b['ro']:b['ro'] + b['rs']])
    w('dtb', b['data'][b['do']:b['do'] + b['dtb_sz']])
    w('vbmeta.img', b['vbmeta'])
    w('footer.bin', b['footer'])
    json.dump({'page_size': b['ps'], 'total': len(b['data']),
               'orig_size': b['orig_size'], 'vbmeta_off': b['vb_off'],
               'vbmeta_size': b['vb_size'], 'dtb_size': b['dtb_sz']},
              open(os.path.join(outdir, 'meta.json'), 'w'), indent=2)
    print('extracted -> %s (kernel %d, ramdisk %d, dtb %d, vbmeta %d)' %
          (outdir, b['ks'], b['rs'], b['dtb_sz'], b['vb_size']))


def avb_find_hash_desc(vb):
    """Return (s, imgsz_off, salt, digest_off) of the boot hash descriptor."""
    p = vb.find(b'sha256')
    if p < 0:
        raise SystemExit('sha256 descriptor not found in vbmeta')
    s = p - 24
    return s, s + 16, vb[s + 136:s + 168], s + 168


def cmd_repack(base, kernel, out, vbmeta_out=None):
    meta = json.load(open(os.path.join(base, 'meta.json')))
    ps = meta['page_size']
    total = meta['total']
    hdr = bytearray(open(os.path.join(base, 'header.bin'), 'rb').read())
    rd = open(os.path.join(base, 'ramdisk.cpio.gz'), 'rb').read()
    dtb = open(os.path.join(base, 'dtb'), 'rb').read()
    vb = bytearray(open(os.path.join(base, 'vbmeta.img'), 'rb').read())
    k = open(kernel, 'rb').read()

    struct.pack_into('<I', hdr, 8, len(k))
    body = bytearray()
    body += hdr + b'\0' * (ps - len(hdr))
    body += k + b'\0' * (align(len(k), ps) - len(k))
    body += rd + b'\0' * (align(len(rd), ps) - len(rd))
    body += dtb + b'\0' * (align(len(dtb), ps) - len(dtb))
    new_orig = len(body)

    # refresh AVB hash descriptor (covers the ORIGINAL image size)
    s, imgsz_off, salt, dig_off = avb_find_hash_desc(vb)
    struct.pack_into('>Q', vb, imgsz_off, new_orig)
    digest = hashlib.sha256(salt + bytes(body[:new_orig])).digest()
    vb[dig_off:dig_off + len(digest)] = digest

    vb_off = new_orig + ps
    f = bytearray(open(os.path.join(base, 'footer.bin'), 'rb').read())
    struct.pack_into('>QQQ', f, 12, new_orig, vb_off, len(vb))

    img = bytes(body) + b'\0' * ps + bytes(vb)
    if len(img) + FOOTER > total:
        total = align(len(img) + FOOTER, ps)
    img += b'\0' * (total - FOOTER - len(img)) + bytes(f)
    open(out, 'wb').write(img)
    print('repacked -> %s (%d bytes, kernel %d, orig_size %d, vbmeta_off %d)' %
          (out, len(img), len(k), new_orig, vb_off))
    print('avb sha256 digest: %s' % digest.hex())
    print('kernel sha256:     %s' % hashlib.sha256(k).hexdigest())

    if vbmeta_out:
        # empty vbmeta with AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED (2),
        # zero-padded to the stock vbmeta.img image size (4096) so the file
        # matches what avbtool make_vbmeta_image --flags 2 --padding_size 4096 emits.
        v = bytearray(VBMETA_PAD)
        v[0:4] = b'AVB0'
        struct.pack_into('>II', v, 4, 1, 0)
        struct.pack_into('>Q', v, 12, 0)
        struct.pack_into('>Q', v, 20, 0)
        struct.pack_into('>I', v, 28, 0)
        struct.pack_into('>I', v, 120, 2)
        open(vbmeta_out, 'wb').write(v)
        print('wrote %s (%d bytes, flags=2 VERIFICATION_DISABLED)' % (vbmeta_out, len(v)))


if __name__ == '__main__':
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    if sys.argv[1] == 'extract':
        cmd_extract(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == 'repack':
        cmd_repack(sys.argv[2], sys.argv[3], sys.argv[4],
                   sys.argv[5] if len(sys.argv) > 5 else None)
    else:
        raise SystemExit(__doc__)
