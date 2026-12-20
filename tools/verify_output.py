# language: Python 3.12, file: tools/verify_output.py
import io, sys, re, json, collections, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'outputs_v8a')

raw = open(os.path.join(OUT, 'dump.cs'), 'rb').read()
print('dump.cs size', len(raw), 'head', repr(raw[:60]), 'tail', repr(raw[-80:]))
print('bom ok', raw[:3] == b'\xef\xbb\xbf')

# newline role check (sample whole file ok, fast regex split)
parts = re.split(b'(?<=\n)', raw)
print('parts', len(parts))

def term(p):
    if p.endswith(b'\r\n'): return 'CRLF'
    if p.endswith(b'\n'): return 'LF'
    return 'NONE'

roles = collections.defaultdict(collections.Counter)
prev = None
sample_other = []
for p in parts:
    s = p.decode('utf-8', errors='replace').rstrip('\r\n')
    t = term(p)
    if s.startswith('// Image '): r = 'image'
    elif s == '': r = 'blank:' + str(prev)
    elif s.startswith('// Dll : '): r = 'dll'
    elif s.startswith('// Namespace: '): r = 'ns'
    elif s == '{': r = 'brace'
    elif s == '}': r = 'close'
    elif s == '\t// Fields': r = 'fields'
    elif s == '\t// Methods': r = 'methods'
    elif s.startswith('\t// RVA:'): r = 'rva'
    elif re.match(r'^(public|internal|private|protected|static)\b.* (class|struct|enum|interface) ', s) and not s.startswith('\t'):
        r = 'decl'
    elif s.startswith('\t') and '; // 0x' in s: r = 'field'
    elif s.startswith('\t') and s.endswith('{ }'): r = 'method'
    else:
        r = 'other'
        if len(sample_other) < 8: sample_other.append(s[:120])
    roles[r][t] += 1
    prev = r
for r, c in roles.items():
    print('%-24s %s' % (r, dict(c)))
print('other samples', sample_other)

txt = raw.decode('utf-8', errors='replace')
lines = [l[:-1] if l.endswith('\r') else l for l in txt.split('\n')]

def show(target, n=26, exact=True):
    for i, ln in enumerate(lines):
        if ln == target:
            print('=== @%d' % (i + 1))
            j = i
            while j < len(lines) and j < i + n:
                print('   ' + repr(lines[j]))
                if lines[j] == '}': break
                j += 1
            return
    print('NOT FOUND', target)

show('public struct Vector3 : IEquatable`1, IFormattable')
show('public struct Color32 : IFormattable', 18)
show('public struct Rect : IEquatable`1, IFormattable', 16)
show('public class UVmove : MonoBehaviour', 42)
show('public enum EAvatarModelIngameType : Enum', 18)
for i, ln in enumerate(lines):
    if ln.startswith('public interface ') and ': ' in ln:
        print('=== iface @%d' % (i + 1))
        print('\n'.join('   ' + repr(x) for x in lines[i:i + 16]))
        break

# stats on declarations
mods = collections.Counter(); kwargs = collections.Counter()
for l in lines:
    m = re.match(r'^((?:(?:public|internal|private|protected)\s+)?(?:(?:static|abstract|sealed)\s+)?)(class|struct|enum|interface) (.*)$', l)
    if m:
        mods[(m.group(1).strip(), m.group(2))] += 1
        if m.group(2) == 'enum':
            kwargs['enum_has_Enum'] += int(m.group(3).endswith(': Enum'))
        if m.group(2) == 'struct':
            kwargs['struct_has_base'] += int(' : ' in m.group(3))
print('decl mods', mods.most_common(14))
print('kwargs', kwargs)

# field type tokens
toks = collections.Counter(); fmods = collections.Counter(); badf = []
for ln in lines:
    m = re.match(r'^\t((?:(?:public|private|protected|internal|static|readonly|const)\s+)*)(\S+) (\S+); // 0x([0-9a-f]+)$', ln)
    if m and not ln.startswith('\t//'):
        fmods[m.group(1).strip()] += 1
        toks[m.group(2)] += 1
        if m.group(2) == '?' or m.group(3) == '?': badf.append(ln)
print('fields parsed', sum(toks.values()), 'badf', len(badf), badf[:3])
print('top field types', toks.most_common(18))
print('field modifiers', fmods.most_common(12))
print('weird type tokens', [(k, v) for k, v in toks.items() if k in ('?', '') or k.startswith('.')][:10])

# methods
mpref = collections.Counter(); mbads = []
mlines = 0
for ln in lines:
    if ln.startswith('\t') and ln.endswith(' { }') and not ln.startswith('\t//'):
        mlines += 1
        body = ln[1:-4]
        if '? ' in body[:8] or ' ?' in body or '()' in body:
            if len(mbads) < 10: mbads.append(ln)
        m = re.match(r'^((?:(?:public|private|protected|internal|static|abstract|sealed|override|virtual|extern|readonly|new|ref)\s+)*)', body)
        mpref[m.group(1).strip() if m else 'NONE'] += 1
print('method lines', mlines, 'with () zero params', sum(1 for ln in lines if ln.endswith('() { }')))
print('method modifier prefixes', mpref.most_common(20))
print('method odd samples', mbads[:6])
# param token styles
params = collections.Counter()
for ln in lines:
    if ln.startswith('\t') and ln.endswith(' { }') and '(' in ln:
        inner = ln[ln.rfind('(') + 1:-4]
        if inner:
            params['with_params'] += 1
            if any(x in inner for x in ('[In]', '[Out]', 'out ', 'in ', 'ref ')):
                params['attributed'] += 1
print('params', params)

# RVA headers
rva_ok = 0; rva_dead = 0; hdr_bad = []
hdr = re.compile(r'^\t// RVA: (0x[0-9a-f]+) Offsets : (0x[0-9a-f]+) VA: (0x[0-9a-f]+)$')
for ln in lines:
    if ln == '\t// RVA: -1 Offset: -1':
        rva_dead += 1
    elif ln.startswith('\t// RVA:'):
        m = hdr.match(ln)
        if m:
            rva_ok += 1
            r, o, v = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
            if v != r + 0xA80AC000 and len(hdr_bad) < 3:
                hdr_bad.append(('va', ln))
        elif len(hdr_bad) < 5:
            hdr_bad.append(('fmt', ln))
print('rva live', rva_ok, 'dead', rva_dead, 'hdr_bad', hdr_bad[:3])
print('slot lines', sum(1 for x in lines if 'Slot' in x), 'Props', sum(1 for x in lines if x.strip() == '// Properties'))
