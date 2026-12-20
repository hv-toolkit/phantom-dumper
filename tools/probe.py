# language: Python 3.12, file: tools/probe.py
# One-shot discovery probe: locate Il2CppCodeRegistration / Il2CppMetadataRegistration
# inside libil2cpp.so and prove the type table decodes.
# *Delegates to core.finders — the earlier inline scanners missed the real
#  registrations because this build's CR/MR layouts differ from the old slot
#  assumptions (CR count sits at +0x78, MR typesCount at +0x30).*
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.elf import Elf64
from core.metadata import Metadata
from core import finders

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SO = os.path.join(ROOT, "input", "libil2cpp.so")
MD = os.path.join(ROOT, "input", "global-metadata.dat")


def find_code_registration(e: Elf64, md: Metadata):
    return finders.find_code_registration(e, md)


def find_metadata_registration(e: Elf64, md: Metadata):
    return finders.find_metadata_registration(e, md)


def main():
    md = Metadata(MD)
    for line in md.validate():
        print("meta:", line)
    e = Elf64(SO)
    print("elf: segments", len(e.segments), "relocs", len(e.relocs), "image", hex(e.image_size))

    crs = find_code_registration(e, md)
    print(f"CodeRegistration candidates: {len(crs)}")
    for c in crs[:5]:
        va = c["va"]
        count = c["module_count"]
        arr = c["modules_ptr"]
        print(f"  CR @ 0x{va:X} matched {c['name_matches']}/{count} names "
              f"valid_modules={c['valid_modules']}/{count}")
        for i in range(min(6, count)):
            m = e.u64(arr + i * 8)
            namep = e.u64(m)
            name = e.cstr(namep, 128) if e.contains_vaddr(namep) else "?"
            mpc = e.u64(m + 0x08)
            mpp = e.u64(m + 0x10)
            print(f"    mod[{i}] {name!r} methodPointerCount={mpc} ptr=0x{mpp:X}")

    mrs = find_metadata_registration(e, md)
    print(f"MetadataRegistration candidates: {len(mrs)}")
    for c in mrs[:5]:
        va = c["va"]
        print(f"  MR @ 0x{va:X} types=0x{c['types_ptr']:X} count={c['types_count']} "
              f"valid_sample={c['good']}/{c['sampled']}")
        for ti in [0, 1, 2, 3]:
            if ti >= len(md.type_defs):
                break
            byval = md.type_defs[ti]["byvalTypeIndex"]
            if not (0 <= byval < c["types_count"]):
                continue
            tptr = e.u64(c["types_ptr"] + byval * 8)
            data = e.u64(tptr)
            bits = e.u32(tptr + 8)
            print(f"    type[{ti}] {md.type_name(ti)!r} byval={byval} data={data} "
                  f"kind=0x{(bits >> 16) & 0xFF:X} attrs=0x{bits >> 16:X}")


if __name__ == "__main__":
    main()
