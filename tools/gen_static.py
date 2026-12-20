# language: Python 3.12, file: tools/gen_static.py
# Run the full static output pipeline on the input/ pair.
# Usage: python tools/gen_static.py [outdir]   (default: outputs_v8a)
import sys, os, time, json
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from core.elf import Elf64
from core.metadata import Metadata
from core.il2cpp import Il2Cpp
from core.dumpers import write_all_static, DEFAULT_VA_BASE
import build_offsets

SO = os.path.join(ROOT, 'input', 'libil2cpp.so')
MD = os.path.join(ROOT, 'input', 'global-metadata.dat')

t0 = time.time()
e = Elf64(SO)
md = Metadata(MD)
ic = Il2Cpp(e, md)
print('loaded in %.2fs: %d types, %d images, %d methods' % (
    time.time() - t0, len(md.type_defs), len(md.images), len(md.methods)))
outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, 'outputs_v8a')
res = write_all_static(ic, outdir, DEFAULT_VA_BASE, log=lambda s: print(s, flush=True))
off_path, off_hash = build_offsets.build(out_path=os.path.join(outdir, 'Offsets.hpp'), verbose=False)
res['offsets'] = {'path': off_path, 'sha256': off_hash}
print('  Offsets.hpp done: %s (sha256 %s)' % (off_path, off_hash))
print(json.dumps(res, indent=1))
print('total %.1fs' % (time.time() - t0))
