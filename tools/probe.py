# language: Python 3.12, file: tools/probe.py
# One-shot discovery probe: locate Il2CppCodeRegistration /
# Il2CppMetadataRegistration inside an IL2CPP image and prove the type table
# decodes (metadata v23..v31, ELF32/ELF64). Defaults to the input/ pair.
# Usage: python tools/probe.py [so] [global-metadata.dat]
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from core.elf import Elf
from core.metadata import Metadata
from core.il2cpp import Il2Cpp
from core import finders

SO = os.path.join(ROOT, "input", "libil2cpp.so")
MD = os.path.join(ROOT, "input", "global-metadata.dat")


def find_code_registration(e, md):
    return finders.find_code_registration(e, md)


def find_metadata_registration(e, md):
    return finders.find_metadata_registration(e, md)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    so = args[0] if len(args) > 0 else SO
    md_p = args[1] if len(args) > 1 else (
        os.path.join(os.path.dirname(so), "global-metadata.dat") if args else MD)
    md = Metadata(md_p)
    for line in md.validate():
        print("meta:", line)
    e = Elf(so)
    ps = e.ptr_size
    print("elf: ELF%d segments %d relocs %d image 0x%X" % (
        ps * 8, len(e.segments), len(e.relocs), e.image_size))

    regs = finders.find_registrations(e, md)
    crs, mrs = regs["cr"], regs["mr"]
    print("CodeRegistration candidates: %d" % len(crs))
    for c in crs[:5]:
        va = c["va"]
        if md.version <= 24:
            print("  CR @ 0x%X methodPointers=0x%X count=%d pairs_ok=%d" % (
                va, c["method_pointers"], c["count"], c["pairs_ok"]))
            continue
        count, arr = c["module_count"], c["modules_ptr"]
        print("  CR @ 0x%X matched %d/%d names valid_modules=%d/%d" % (
            va, c["name_matches"], count, c["valid_modules"], count))
        for i in range(min(6, count)):
            m = e.ptr(arr + i * ps)
            np = e.ptr(m) if m else 0
            name = e.cstr(np, 128) if np and e.contains_vaddr(np) else "?"
            mpc = e.u32(m + ps) if m else 0
            mpp = e.ptr(m + 2 * ps) if m else 0
            print("    mod[%d] %r methodPointerCount=%d ptr=0x%X" % (i, name, mpc, mpp))

    print("MetadataRegistration candidates: %d" % len(mrs))
    for c in mrs[:5]:
        print("  MR @ 0x%X types=0x%X count=%d valid_sample=%d/%d" % (
            c["va"], c["types_ptr"], c["types_count"], c["good"], c["sampled"]))
    if regs["cr_best"] is not None and regs["mr_best"] is not None:
        ic = Il2Cpp(e, md, regs["cr_best"], regs["mr_best"])
        for ti in range(min(4, len(md.type_defs))):
            td = md.type_defs[ti]
            data, bits = ic.L.tinfo(td["byvalTypeIndex"])
            print("    type[%d] %r byval=%d data=0x%X kind=0x%X name=%s" % (
                ti, md.type_name(ti), td["byvalTypeIndex"], data,
                (bits >> 16) & 0xFF, ic.name_of(data, bits)))


if __name__ == "__main__":
    main()
