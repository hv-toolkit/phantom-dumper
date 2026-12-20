# language: Python 3.11, file: tools/verify_offsets.py
# Structural + byte-level verification of outputs_v8a/Offsets.hpp against the
# canonical v7 template: CRLF only, 482 lines, 401 valid unique labels,
# Phantom Dumper header asserted (no template author credit), comments and
# whitespace preserved from line 3 on, only value tokens + 3 ident fixes differ.
import sys, re, hashlib, os
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from build_offsets import HEADER_LINES as EXPECT_HEADER

SRC = os.path.join(ROOT, 'tools', 'templates', 'Offsets.hpp')
OUT = os.path.join(ROOT, 'outputs_v8a', 'Offsets.hpp')

raw_s = open(SRC, 'rb').read()
raw_o = open(OUT, 'rb').read()
errs = []

if raw_o.startswith(b'\xef\xbb\xbf'):
    errs.append('output has UTF-8 BOM')
text_o = raw_o.decode('utf-8')  # raises if invalid

if raw_o.count(b'\n') != raw_o.count(b'\r\n'):
    errs.append('lone LF found')
if raw_o.count(b'\r') != raw_o.count(b'\r\n'):
    errs.append('lone CR found')

def text_lines(raw):
    ls = raw.decode('utf-8').split('\r\n')
    if ls and ls[-1] == '':
        ls.pop()
    return ls

s_lines = text_lines(raw_s)
o_lines = text_lines(raw_o)
if len(o_lines) != 482:
    errs.append('line count %d != 482' % len(o_lines))
if len(s_lines) != len(o_lines):
    errs.append('template line count differs: %d vs %d' % (len(s_lines), len(o_lines)))

for i in (0, 1):
    if o_lines[i] != EXPECT_HEADER[i]:
        errs.append('header line %d is not the Phantom Dumper header: %r' % (i + 1, o_lines[i]))
for bad in ('Steph', 'Il2CppDumpOut'):
    if bad in text_o:
        errs.append('template author credit still present: ' + bad)

# constexpr row: indent + constexpr + type + identifier + = + hex + ; + spaces + optional // comment
row_rx = re.compile(r'^(\s*constexpr\s+)(u(?:in|ni)?tptr_t)(\s+)(.+?)(\s*=\s*)(0x[0-9A-Fa-f]+)(\s*;)(\s*)(//.*)?$')
ident_rx = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

def rows(lines, out_side):
    res = []
    for i, l in enumerate(lines):
        m = row_rx.match(l)
        if m:
            if out_side and not ident_rx.match(m.group(4)):
                errs.append('invalid C++ identifier on line %d: %r' % (i + 1, m.group(4)))
            res.append((i, m))
    return res

s_rows = rows(s_lines, False)
o_rows = rows(o_lines, True)
if len(o_rows) != 401:
    errs.append('constexpr row count %d != 401' % len(o_rows))
if len(s_rows) != 401:
    errs.append('template constexpr row count %d != 401' % len(s_rows))
names = [m.group(4) for _, m in o_rows]
if len(set(names)) != len(names):
    errs.append('duplicate identifiers: %d unique of %d' % (len(set(names)), len(names)))

if len(s_rows) == len(o_rows):
    changed_values = 0
    type_fixes = []
    name_fixes = []
    for (si, ms), (oi, mo) in zip(s_rows, o_rows):
        line_s, line_o = s_lines[si], o_lines[oi]
        if si != oi:
            errs.append('row line index mismatch %d vs %d' % (si, oi))
            break
        if line_s.find('//') != line_o.find('//'):
            errs.append('comment column moved on line %d: %d -> %d' % (
                si + 1, line_s.find('//'), line_o.find('//')))
        if (ms.group(9) or '') != (mo.group(9) or ''):
            errs.append('comment text changed on line %d' % (si + 1))
        if ms.group(1) != mo.group(1) or ms.group(5) != mo.group(5) or ms.group(7) != mo.group(7):
            errs.append('declaration punctuation changed on line %d' % (si + 1))
        if ms.group(2) != mo.group(2):
            type_fixes.append((si + 1, ms.group(2), mo.group(2)))
        if ms.group(4) != mo.group(4):
            name_fixes.append((si + 1, ms.group(4), mo.group(4)))
        if ms.group(6) != mo.group(6):
            changed_values += 1
else:
    changed_values = -1
    type_fixes = name_fixes = []

# rows + non-row lines from line 3 on must match the template exactly
nonrow_s = [l for l in s_lines[2:] if not row_rx.match(l)]
nonrow_o = [l for l in o_lines[2:] if not row_rx.match(l)]
if nonrow_s != nonrow_o:
    for a, b in zip(nonrow_s, nonrow_o):
        if a != b:
            errs.append('non-row line differs: %r -> %r' % (a, b))
            break

if len(type_fixes) != 1 or type_fixes[0][1:] != ('unitptr_t', 'uintptr_t'):
    errs.append('expected one type fix unitptr_t->uintptr_t, got %r' % (type_fixes,))
if len(name_fixes) != 2:
    errs.append('expected two name fixes, got %r' % (name_fixes,))
else:
    want = {('Camera Up', 'Camera_Up'), ('Camera Right', 'Camera_Right')}
    got = {(a, b) for _, a, b in name_fixes}
    if got != want:
        errs.append('name fixes mismatch: %r' % (name_fixes,))
for bad in ('unitptr_t', 'Camera Up', 'Camera Right'):
    if bad in text_o.replace('uintptr_t', ''):
        errs.append('stale identifier still present: ' + bad)

if raw_o.endswith(b'\r\n') != raw_s.endswith(b'\r\n'):
    errs.append('trailing newline differs from template')

h = hashlib.sha256(raw_o).hexdigest()
print('bytes=%d  lines=%d  CRLF=%d  rows=%d  changed_values=%d  sha256=%s' % (
    len(raw_o), len(o_lines), raw_o.count(b'\r\n'), len(o_rows), changed_values, h))
print('type_fixes=%d  name_fixes=%d  errors=%d' % (len(type_fixes), len(name_fixes), len(errs)))
for e in errs:
    print('  ERR', e)
if errs:
    sys.exit(1)
