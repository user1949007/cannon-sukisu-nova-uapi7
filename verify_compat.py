#!/usr/bin/env python3
"""Verify the freshly built kernel can load the stock MIUI vendor modules.

Every vendor .ko in /vendor/lib/modules carries a __versions table with the
CRC of each symbol it imports.  With CONFIG_MODVERSIONS=y the module loader
refuses to load a module if any CRC differs, and it also refuses if a symbol
is missing.

Expected CRCs come from the stock firmware modules (expected_module_crcs.json,
raw dump of all __versions entries).  Symbols that are exported by *another
vendor module* (e.g. bt_drv.ko importing mtk_wcn_wmt_func_on from wmt_drv.ko)
are NOT exported by the kernel and must not be checked against Module.symvers;
expected_kernel_crcs.json is the filtered set (only symbols the kernel must
provide).  Use that one.

Row format of Module.symvers (4.14):
   0x<crc>\t<symbol>\t<module>\t<EXPORT_SYMBOL|EXPORT_SYMBOL_GPL|...>

Exit code 0 only if every expected (module, symbol) pair matches.
A full report is written next to Module.symvers as abi_report.txt.
"""
import json
import os
import sys


def main():
    if len(sys.argv) < 3:
        print('usage: verify_compat.py Module.symvers expected_kernel_crcs.json')
        return 2
    symvers_path, expected_path = sys.argv[1], sys.argv[2]

    syms = {}
    with open(symvers_path, encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            try:
                crc = int(parts[0], 16) & 0xffffffff
            except ValueError:
                continue
            syms.setdefault(parts[1].strip(), set()).add(crc)

    with open(expected_path, encoding='utf-8') as f:
        expected = json.load(f)

    print('   Module.symvers symbols: %d' % len(syms))
    for special in ('__cfi_slowpath', 'module_layout', '__cfi_slowpath_diag'):
        print('   kernel exports %-22s: %s' % (special, special in syms))

    # group by symbol: symbol -> {expect: set(crc), got: set(crc)|None, modules: [mod]}
    per_sym = {}
    per_mod_total = {}
    per_mod_ok = {}
    total = 0
    ok_total = 0
    for mod in sorted(expected):
        table = expected[mod]
        per_mod_total[mod] = len(table)
        per_mod_ok[mod] = 0
        for name, crc in sorted(table.items()):
            total += 1
            crc &= 0xffffffff
            got = syms.get(name)
            if got and crc in got:
                ok_total += 1
                per_mod_ok[mod] += 1
                continue
            e = per_sym.setdefault(name, {'expect': set(), 'got': got,
                                          'modules': []})
            e['expect'].add(crc)
            e['modules'].append(mod)

    for mod in sorted(expected):
        print('   %-22s %4d/%4d symbols match' %
              (mod, per_mod_ok[mod], per_mod_total[mod]))
    print('   total expectations: %d, matched: %d, failed: %d (unique bad symbols: %d)'
          % (total, ok_total, total - ok_total, len(per_sym)))

    missing = sorted(s for s, e in per_sym.items() if not e['got'])
    crc_bad = sorted(s for s, e in per_sym.items() if e['got'])
    print('   bad symbols breakdown: CRC mismatch %d, missing from kernel %d'
          % (len(crc_bad), len(missing)))

    report_path = os.path.join(os.path.dirname(os.path.abspath(symvers_path)),
                               'abi_report.txt')
    with open(report_path, 'w', encoding='utf-8') as r:
        r.write('total expectations: %d matched: %d failed: %d\n'
                % (total, ok_total, total - ok_total))
        r.write('unique bad symbols: %d (crc mismatch %d, missing %d)\n\n'
                % (len(per_sym), len(crc_bad), len(missing)))
        r.write('=== per module ===\n')
        for mod in sorted(expected):
            r.write('%-22s %4d/%4d\n' %
                    (mod, per_mod_ok[mod], per_mod_total[mod]))
        r.write('\n=== bad symbols (symbol | expect | got | modules) ===\n')
        for name in sorted(per_sym):
            e = per_sym[name]
            exp = ','.join('%08x' % c for c in sorted(e['expect']))
            got = ('MISSING' if not e['got']
                   else ','.join('%08x' % c for c in sorted(e['got'])))
            r.write('%-40s %s %s  %s\n' %
                    (name, exp, got, ','.join(sorted(set(e['modules'])))))
    print('   full report -> %s' % report_path)

    if per_sym:
        print('   --- first 60 bad symbols (CRC mismatch / MISSING) ---')
        shown = 0
        for name in sorted(per_sym):
            e = per_sym[name]
            exp = ','.join('%08x' % c for c in sorted(e['expect']))
            got = ('MISSING' if not e['got']
                   else ','.join('%08x' % c for c in sorted(e['got'])))
            mods = ','.join(sorted(set(e['modules'])))
            print('   %-36s expect %s got %-16s needs: %s' % (name, exp, got, mods))
            shown += 1
            if shown >= 60:
                break
        if len(per_sym) > shown:
            print('   ... %d more (see abi_report.txt)' % (len(per_sym) - shown))
    if '__cfi_slowpath' not in syms:
        print('   FATAL: __cfi_slowpath not exported (CFI off? vendor modules need it)')
        return 1
    if missing:
        print('   ABI NOT COMPATIBLE: %d symbols required by vendor modules are missing' % len(missing))
        return 1
    if crc_bad:
        print('   ABI NOT COMPATIBLE: %d symbols have drifted genksyms CRCs (stock ABI drift)'
              % len(crc_bad))
        return 1
    print('   OK: stock vendor module ABI fully compatible (all CRCs + symbols match)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
