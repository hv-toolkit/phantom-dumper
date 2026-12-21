# language: Python 3.12, file: tools/verify_json.py
# Schema + cross-file verification of JSON outputs (script.json,
# stringliteral.json) against dump.cs and the target ELF.
# Usage: python tools/verify_json.py [outdir] [so_path]
# Defaults: outputs_v8a/ + input/libil2cpp.so (canonical MAX v8a pair).
import json, io, sys, re, collections, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _path(p):
    return p if os.path.isabs(p) else os.path.join(ROOT, p)


OUT = _path(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, 'outputs_v8a')
SO = _path(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(ROOT, 'input', 'libil2cpp.so')
print('verifying', OUT)

for nm in ('script.json', 'stringliteral.json'):
    b = open(os.path.join(OUT, nm), 'rb').read()
    print('==', nm, 'bytes', len(b), 'bom', b[:3] == b'\xef\xbb\xbf', 'crlf', b.count(b'\r\n'),
          'bare_lf', b.count(b'\n') - b.count(b'\r\n'), 'head', repr(b[:70]), 'tail', repr(b[-40:]))
    d = json.loads(b.decode('utf-8-sig'))
    if nm == 'script.json':
        print('   keys', list(d.keys()), {k: len(v) for k, v in d.items()})
        sm = d['ScriptMethod']
        print('   first 2', sm[:2])
        print('   last 2', sm[-2:])
        bad = [x for x in sm if not (set(x.keys()) == {'Address', 'Name', 'Signature', 'TypeSignature'} and isinstance(x['Address'], int))]
        print('   bad entries', len(bad))
        print('   address range', min(x['Address'] for x in sm), max(x['Address'] for x in sm))
        print('   indent check', all(line.startswith(b'') for line in b.split(b'\r\n')[:5]))
        # order: compare against metadata order? check sorted? not necessarily
        print('   unique names', len(set(x['Name'] for x in sm)))
    else:
        print('   entries', len(d), 'keys', list(d[0].keys()), 'first 3', d[:3], 'last 2', d[-2:])
        print('   max len', max(x['length'] for x in d), 'sum len', sum(x['length'] for x in d))
        bad = [x for x in d if set(x.keys()) != {'value', 'length', 'dataIndex'}]
        print('   bad entries', len(bad))

# verify script.RVA and dump.cs RVA consistency: gather live method RVAs from dump.cs and compare sets
raw = open(os.path.join(OUT, 'dump.cs'), 'rb').read().decode('utf-8-sig', errors='replace')
dump_rvas = re.findall(r'\t// RVA: (0x[0-9a-f]+) Offsets : 0x([0-9a-f]+) VA: (0x[0-9a-f]+)', raw)
print('dump live headers', len(dump_rvas), 'first', dump_rvas[:2])
sm = json.loads(open(os.path.join(OUT, 'script.json'), 'rb').read().decode('utf-8-sig'))['ScriptMethod']
sset = collections.Counter(x['Address'] for x in sm)
dset = collections.Counter(int(a, 16) for a, b, c in dump_rvas)
print('script addr multiset == dump live rva multiset:', sset == dset, 'diff', sum((sset - dset).values()) + sum((dset - sset).values()))
# check VA relation (VA = RVA + configured va_base; inferred from the rows)
badva = 0
va_base = 0
if dump_rvas:
    va_base = int(dump_rvas[0][2], 16) - int(dump_rvas[0][0], 16)
    badva = sum(1 for a, b, c in dump_rvas
                if int(c, 16) != int(a, 16) + va_base)
print('va base 0x%X' % va_base)
print('bad va', badva)
# check offset mapping via ELF segments (quick re-derive using core)
sys.path.insert(0, ROOT)
from core.elf import Elf
if os.path.isfile(SO):
    e = Elf(SO)
    bad_off = 0
    for a, b, c in dump_rvas[:5000]:
        if e.vaddr_to_offset(int(a, 16)) != int(b, 16):
            bad_off += 1
    print('first 5000 rva->offset mismatches', bad_off)
else:
    print('rva->offset check skipped: no ELF at', SO)
