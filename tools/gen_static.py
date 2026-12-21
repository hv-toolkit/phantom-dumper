# language: Python 3.11, file: tools/gen_static.py
# Run the full static output pipeline for any IL2CPP pair.
# Usage:
#   python tools/gen_static.py [outdir]                                  (legacy: input/ pair)
#   python tools/gen_static.py <so> <global-metadata.dat> <outdir> [va_base] [label]
# Offsets.hpp is generated for every target (the MAX v8a pair included) as a
# full generic metadata-driven header: all resolved non-literal field offsets.
import sys, os, time, json
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from core import deps
from core.elf import Elf
from core.metadata import Metadata
from core.il2cpp import Il2Cpp
from core.dumpers import write_all_static, DEFAULT_VA_BASE
import build_offsets

INPUT_SO = os.path.join(ROOT, 'input', 'libil2cpp.so')
INPUT_MD = os.path.join(ROOT, 'input', 'global-metadata.dat')


def _int(text):
    try:
        return int(text, 0)
    except ValueError:
        return int(text, 16)


def parse_args(argv):
    """argv -> (so, metadata, outdir, va_base, label)."""
    if not argv:
        return INPUT_SO, INPUT_MD, os.path.join(ROOT, 'outputs_v8a'), DEFAULT_VA_BASE, None
    if argv[0].lower().endswith(('.so', '.dll', '.bin', '.elf')):
        so = argv[0]
        md_p = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(so), 'global-metadata.dat')
        outdir = argv[2] if len(argv) > 2 else os.path.join(ROOT, 'outputs')
        va_base = _int(argv[3]) if len(argv) > 3 else DEFAULT_VA_BASE
        label = argv[4] if len(argv) > 4 else None
        return so, md_p, outdir, va_base, label
    return INPUT_SO, INPUT_MD, argv[0], DEFAULT_VA_BASE, None


def main(argv=None):
    deps.bootstrap(log=lambda s: print(s, flush=True))
    so, md_p, outdir, va_base, label = parse_args(list(sys.argv[1:] if argv is None else argv))
    t0 = time.time()
    e = Elf(so)
    md = Metadata(md_p)
    ic = Il2Cpp(e, md)
    print('loaded %s in %.2fs: %d types, %d images, %d methods (metadata v%d, ELF%d)' % (
        os.path.basename(so), time.time() - t0, len(md.type_defs), len(md.images),
        len(md.methods), md.version, 32 if e.ptr_size == 4 else 64))
    res = write_all_static(ic, outdir, va_base, log=lambda s: print(s, flush=True))
    off_path, off_hash = build_offsets.build_for(
        ic, os.path.join(outdir, 'Offsets.hpp'), label=label, verbose=False)
    res['offsets'] = {'path': off_path, 'sha256': off_hash, 'mode': 'generic'}
    print('  Offsets.hpp done: %s (sha256 %s)' % (off_path, off_hash))
    print(json.dumps(res, indent=1))
    print('total %.1fs' % (time.time() - t0))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
