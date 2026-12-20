# language: Python 3.12, file: tools/labels.py
# Parse the Discord v7a Offsets.hpp label list (section, name, value, comment).
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'tools', 'templates', 'Offsets.hpp')


def load(path=SRC):
    with open(path, encoding='utf-8-sig') as fh:
        lines = fh.read().splitlines()
    sec = ''
    out = []
    for i, l in enumerate(lines):
        ms = re.match(r'^\s*//\s{2,}(\S.*?)\s*$', l)
        if ms and not l.strip().startswith(('// Auto', '// Source', '// Bone', '// LeftHand', '// Chest', '// Hip', '// Ankle', '// Toe')):
            sec = ms.group(1).strip()
            continue
        m = re.match(r'^\s*constexpr\s+(\S+)\s+(.+?)\s*=\s*(0x[0-9A-Fa-f]+)\s*;\s*(?://\s*(.*))?$', l)
        if m:
            out.append({'line': i, 'type': m.group(1), 'name': m.group(2).strip(),
                        'value': int(m.group(3), 16), 'value_str': m.group(3),
                        'comment': (m.group(4) or '').strip(), 'section': sec})
    return out


if __name__ == '__main__':
    ls = load()
    print('labels', len(ls))
    import collections
    c = collections.Counter(x['section'] for x in ls)
    for k, v in c.items():
        print('%-50s %d' % (k, v))
