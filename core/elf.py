# language: Python 3.12, file: core/elf.py
# ELF64 (AArch64) + ELF32 (ARM) reader tuned for IL2CPP libil2cpp.so analysis.
# *Pointers inside a PIE .so are usually stored as 0 on disk and fixed up at load
#  time by R_AARCH64_RELATIVE / R_ARM_RELATIVE relocations — reading a raw slot
#  without consulting the reloc tables returns 0 for every interesting table
#  pointer, which is the #1 reason a from-scratch il2cpp dumper "finds nothing".
#  This reader applies REL/RELA relative relocs for both classes.*
from __future__ import annotations

import mmap
import os
import struct

PT_LOAD = 1
PT_DYNAMIC = 2
SHT_RELA = 4
SHT_REL = 9
SHT_ANDROID_REL = 0x60000001   # packed APS2 REL (ELF32, .rel.dyn)
SHT_ANDROID_RELA = 0x60000002  # packed APS2 RELA (ELF64, .rela.dyn)
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_ANDROID_REL = 0x6000000F
DT_ANDROID_RELSZ = 0x60000010
DT_ANDROID_RELA = 0x60000011
DT_ANDROID_RELASZ = 0x60000012
R_AARCH64_RELATIVE = 1027
R_ARM_RELATIVE = 23
_APS2_MAGIC = b"APS2"


class Segment:
    __slots__ = ("offset", "vaddr", "filesz", "memsz", "flags", "align")

    def __init__(self, offset, vaddr, filesz, memsz, flags, align):
        self.offset = offset
        self.vaddr = vaddr
        self.filesz = filesz
        self.memsz = memsz
        self.flags = flags
        self.align = align

    @property
    def executable(self) -> bool:
        return bool(self.flags & 1)

    @property
    def writable(self) -> bool:
        return bool(self.flags & 2)

    def __repr__(self):
        return (f"<Seg off=0x{self.offset:x} va=0x{self.vaddr:x} "
                f"filesz=0x{self.filesz:x} memsz=0x{self.memsz:x} flags={self.flags}>")


class Section:
    __slots__ = ("name", "type", "flags", "addr", "offset", "size", "link", "entsize")

    def __init__(self, name, type_, flags, addr, offset, size, link, entsize):
        self.name = name
        self.type = type_
        self.flags = flags
        self.addr = addr
        self.offset = offset
        self.size = size
        self.link = link
        self.entsize = entsize

    def __repr__(self):
        return f"<Sec {self.name} va=0x{self.addr:x} size=0x{self.size:x} type={self.type}>"


class Elf:
    """Parsed ELF image (ELF64 or ELF32) with vaddr<->file mapping and relative
    relocation resolution.

    A flat memory image (file offset == vaddr, p_offset patched to p_vaddr)
    keeps runtime-relocated pointers (`load_bias + addend`). `load_bias` is
    auto-detected from RELATIVE slots and accepted on absolute reads so the
    same IL2CPP pipeline runs on live-dumped images. `ptr_size` is 8 for
    ELF64 (arm64-v8a) and 4 for ELF32 (armeabi-v7a)."""

    def __init__(self, path: str, load_bias: int | None = None):
        self.path = path
        self.file_size = os.path.getsize(path)
        self._f = open(path, "rb")
        self.data = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        self.segments: list[Segment] = []
        self.sections: list[Section] = []
        self.relocs: dict[int, int] = {}
        self.load_bias = 0
        self.ei_class = 0
        self.ei_data = 0
        self.ptr_size = 8
        self.is_elf = self.data[:4] == b"\x7fELF" and len(self.data) >= 52
        if not self.is_elf:
            return
        self._parse_header()
        if self.ei_class == 1:
            self.ptr_size = 4
        elif self.ei_class == 2:
            self.ptr_size = 8
        else:
            self.is_elf = False
            return
        if self.ei_data != 1:
            # only little-endian (ARM / AArch64 Android) is supported
            self.is_elf = False
            return
        self._parse_segments()
        self._parse_sections()
        self._parse_relocations()
        self.load_bias = int(load_bias) if load_bias is not None else self._detect_load_bias()

    # -- header ---------------------------------------------------------
    def _parse_header(self):
        d = self.data
        self.ei_class = d[4]
        self.ei_data = d[5]
        self.machine = struct.unpack_from("<H", d, 0x12)[0]
        if self.ei_class == 1:
            self.entry = struct.unpack_from("<I", d, 0x18)[0]
            self.phoff = struct.unpack_from("<I", d, 0x1C)[0]
            self.shoff = struct.unpack_from("<I", d, 0x20)[0]
            self.phentsize = struct.unpack_from("<H", d, 0x2A)[0]
            self.phnum = struct.unpack_from("<H", d, 0x2C)[0]
            self.shentsize = struct.unpack_from("<H", d, 0x2E)[0]
            self.shnum = struct.unpack_from("<H", d, 0x30)[0]
            self.shstrndx = struct.unpack_from("<H", d, 0x32)[0]
        else:
            self.entry = struct.unpack_from("<Q", d, 0x18)[0]
            self.phoff = struct.unpack_from("<Q", d, 0x20)[0]
            self.shoff = struct.unpack_from("<Q", d, 0x28)[0]
            self.phentsize = struct.unpack_from("<H", d, 0x36)[0]
            self.phnum = struct.unpack_from("<H", d, 0x38)[0]
            self.shentsize = struct.unpack_from("<H", d, 0x3A)[0]
            self.shnum = struct.unpack_from("<H", d, 0x3C)[0]
            self.shstrndx = struct.unpack_from("<H", d, 0x3E)[0]

    @property
    def is_elf32(self) -> bool:
        return self.ei_class == 1

    @property
    def is_elf64(self) -> bool:
        return self.ei_class == 2

    @property
    def abi_name(self) -> str:
        if self.ei_class == 1 and self.machine == 40:
            return "armeabi-v7a"
        if self.ei_class == 2 and self.machine in (183, 40):
            return "arm64-v8a"
        return "ELF%d/machine-0x%X" % (32 if self.ei_class == 1 else 64, self.machine)

    def _phdr(self, i: int):
        off = self.phoff + i * self.phentsize
        if self.ei_class == 1:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                struct.unpack_from("<IIIIIIII", self.data, off)
        else:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", self.data, off)
        return p_type, p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align

    def _parse_segments(self):
        for i in range(self.phnum):
            p_type, p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align = self._phdr(i)
            if p_type == PT_LOAD:
                self.segments.append(Segment(p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align))

    def _parse_sections(self):
        if not self.shoff or not self.shnum:
            return
        raw = []
        for i in range(self.shnum):
            off = self.shoff + i * self.shentsize
            if self.ei_class == 1:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, \
                    sh_addralign, sh_entsize = struct.unpack_from("<IIIIIIIIII", self.data, off)
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, \
                    sh_addralign, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", self.data, off)
            raw.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
        strtab = b""
        if self.shstrndx < len(raw):
            s = raw[self.shstrndx]
            strtab = self.data[s[4]:s[4] + s[5]]
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw:
            end = strtab.find(b"\x00", sh_name)
            name = strtab[sh_name:end].decode("latin-1") if end >= 0 else ""
            self.sections.append(Section(name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                                         sh_link, sh_entsize))

    # -- relocations ----------------------------------------------------
    def _rel_addend_in_place(self, r_offset: int):
        """REL relocations store their addend in the placeholder slot itself."""
        foff = self._direct_offset(r_offset)
        if foff is None or foff + self.ptr_size > len(self.data):
            return None
        if self.ptr_size == 4:
            return struct.unpack_from("<I", self.data, foff)[0]
        return struct.unpack_from("<Q", self.data, foff)[0]

    def _collect_rel_table(self, foff: int, size: int, ent: int, rela: bool):
        if foff is None or not size or ent < (8 if self.ei_class == 1 else 16):
            return
        n = size // ent
        for i in range(n):
            off = foff + i * ent
            if self.ei_class == 1:
                if rela:
                    r_offset, r_info, r_addend = struct.unpack_from("<IIi", self.data, off)
                else:
                    r_offset, r_info = struct.unpack_from("<II", self.data, off)
                    r_addend = None
                r_type = r_info & 0xFF
                rel_types = (R_ARM_RELATIVE,)
            else:
                if rela:
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, off)
                else:
                    r_offset, r_info = struct.unpack_from("<QQ", self.data, off)
                    r_addend = None
                r_type = r_info & 0xFFFFFFFF
                rel_types = (R_AARCH64_RELATIVE,)
            if r_type not in rel_types:
                continue
            if r_addend is None:
                r_addend = self._rel_addend_in_place(r_offset)
                if r_addend is None:
                    continue
            self.relocs[r_offset] = r_addend

    def _sleb128(self, pos: int, end: int):
        """Signed LEB128 (Android packed reloc stream); wraps at ELF word size."""
        bits = 32 if self.ei_class == 1 else 64
        mask = (1 << bits) - 1
        value = 0
        shift = 0
        while pos < end:
            b = self.data[pos]
            pos += 1
            value |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < bits and (b & 0x40):
                    value -= 1 << shift
                return value & mask, pos
        raise ValueError("truncated SLEB128")

    def _collect_packed_relocs(self, foff, size: int, rela: bool):
        """Decode Android `APS2` packed relocations (SHT_ANDROID_REL(A) /
        DT_ANDROID_REL(A)). Body starts right after the 4-byte magic; group
        flags: 1 grouped r_info, 2 grouped offset delta, 4 grouped addend,
        8 has addend. REL forms take the addend from the slot in place."""
        if foff is None or size < 8:
            return
        end = min(len(self.data), foff + size)
        if self.data[foff:foff + 4] != _APS2_MAGIC:
            return
        bits = 32 if self.ei_class == 1 else 64
        mask = (1 << bits) - 1
        rel_type = R_ARM_RELATIVE if self.ei_class == 1 else R_AARCH64_RELATIVE
        try:
            pos = foff + 4
            num_relocs, pos = self._sleb128(pos, end)
            reloc_offset, pos = self._sleb128(pos, end)
            addend = 0
            r_info = 0
            remaining = num_relocs
            while remaining > 0 and pos < end:
                group_size, pos = self._sleb128(pos, end)
                group_flags, pos = self._sleb128(pos, end)
                if group_size == 0 or group_size > remaining:
                    break
                grouped_off = bool(group_flags & 2)
                grouped_info = bool(group_flags & 1)
                grouped_addend = bool(group_flags & 4)
                has_addend = bool(group_flags & 8)
                off_delta = 0
                if grouped_off:
                    off_delta, pos = self._sleb128(pos, end)
                if grouped_info:
                    r_info, pos = self._sleb128(pos, end)
                group_addend_delta = 0
                if has_addend and grouped_addend:
                    group_addend_delta, pos = self._sleb128(pos, end)
                for _ in range(group_size):
                    if grouped_off:
                        reloc_offset = (reloc_offset + off_delta) & mask
                    else:
                        d, pos = self._sleb128(pos, end)
                        reloc_offset = (reloc_offset + d) & mask
                    if not grouped_info:
                        r_info, pos = self._sleb128(pos, end)
                    if has_addend:
                        if grouped_addend:
                            addend = (addend + group_addend_delta) & mask
                        else:
                            d, pos = self._sleb128(pos, end)
                            addend = (addend + d) & mask
                    else:
                        addend = 0
                    r_type = (r_info & 0xFF) if self.ei_class == 1 else (r_info & 0xFFFFFFFF)
                    if r_type != rel_type:
                        continue
                    if rela:
                        val = addend - (1 << bits) if addend & (1 << (bits - 1)) else addend
                    else:
                        val = self._rel_addend_in_place(reloc_offset)
                    if val is not None:
                        self.relocs[reloc_offset] = val
                remaining -= group_size
        except (ValueError, struct.error):
            return

    def _parse_relocations(self):
        """Collect RELATIVE relocations: offset -> addend (== link-time vaddr)."""
        for sec in self.sections:
            if sec.type == SHT_RELA:
                ent = sec.entsize or (12 if self.ei_class == 1 else 24)
                self._collect_rel_table(sec.offset, sec.size, ent, True)
            elif sec.type == SHT_REL:
                ent = sec.entsize or (8 if self.ei_class == 1 else 16)
                self._collect_rel_table(sec.offset, sec.size, ent, False)
            elif sec.type == SHT_ANDROID_RELA:
                self._collect_packed_relocs(sec.offset, sec.size, True)
            elif sec.type == SHT_ANDROID_REL:
                self._collect_packed_relocs(sec.offset, sec.size, False)
        if self.relocs:
            return
        # Fallback: dynamic segment (section headers stripped, e.g. a memory dump).
        dyn = self._pt_dynamic()
        if dyn is None:
            return
        ents = {}
        step = 8 if self.ei_class == 1 else 16
        fmt = "<II" if self.ei_class == 1 else "<QQ"
        for off in range(dyn.offset, dyn.offset + dyn.filesz - step + 1, step):
            tag, val = struct.unpack_from(fmt, self.data, off)
            if tag == 0:
                break
            ents.setdefault(tag, val)
        for tab_tag, sz_tag, ent_tag, rela, default_ent in (
                (DT_REL, DT_RELSZ, DT_RELENT, False, 8 if self.ei_class == 1 else 16),
                (DT_RELA, DT_RELASZ, DT_RELAENT, True, 12 if self.ei_class == 1 else 24)):
            tab, sz = ents.get(tab_tag), ents.get(sz_tag)
            ent = ents.get(ent_tag) or default_ent
            if not tab or not sz:
                continue
            self._collect_rel_table(self.vaddr_to_offset(tab), sz, ent, rela)
        if self.relocs:
            return
        for tab_tag, sz_tag, rela in ((DT_ANDROID_RELA, DT_ANDROID_RELASZ, True),
                                      (DT_ANDROID_REL, DT_ANDROID_RELSZ, False)):
            tab, sz = ents.get(tab_tag), ents.get(sz_tag)
            if not tab or not sz:
                continue
            self._collect_packed_relocs(self.vaddr_to_offset(tab), sz, rela)

    def _pt_dynamic(self):
        """PT_DYNAMIC segment from the program header table."""
        for i in range(self.phnum):
            p_type, p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align = self._phdr(i)
            if p_type == PT_DYNAMIC and p_filesz >= (8 if self.ei_class == 1 else 16):
                return Segment(p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align)
        return None

    # -- mapping --------------------------------------------------------
    def _direct_offset(self, vaddr: int):
        for s in self.segments:
            if s.vaddr <= vaddr < s.vaddr + s.filesz:
                return s.offset + (vaddr - s.vaddr)
        return None

    def _detect_load_bias(self) -> int:
        """Memory-dumped images keep relocated slots (load_bias + addend) while
        the reloc table still holds the link-time addend. The consistent delta
        across RELATIVE slots is the load bias; a normal file yields 0."""
        if not self.relocs or not self.segments:
            return 0
        hi = max(s.vaddr + s.memsz for s in self.segments)
        votes: dict[int, int] = {}
        used = 0
        ps = self.ptr_size
        for r_off, addend in self.relocs.items():
            if not (0 < addend < hi):
                continue
            off = self._direct_offset(r_off)
            if off is None or off + ps > len(self.data):
                continue
            if ps == 4:
                raw = struct.unpack_from("<I", self.data, off)[0]
            else:
                raw = struct.unpack_from("<Q", self.data, off)[0]
            if raw <= addend:
                continue
            delta = raw - addend
            if delta < 0x10000:
                continue
            votes[delta] = votes.get(delta, 0) + 1
            used += 1
            if used >= 256:
                break
        if not votes:
            return 0
        best, n = max(votes.items(), key=lambda kv: kv[1])
        if n >= max(4, int(used * 0.9)):
            return best
        return 0

    def _norm_vaddr(self, vaddr: int) -> int:
        if self._direct_offset(vaddr) is not None:
            return vaddr
        if self.load_bias and vaddr >= self.load_bias:
            return vaddr - self.load_bias
        return vaddr

    def vaddr_to_offset(self, vaddr: int):
        off = self._direct_offset(vaddr)
        if off is not None:
            return off
        if self.load_bias and vaddr >= self.load_bias:
            return self._direct_offset(vaddr - self.load_bias)
        return None

    def offset_to_vaddr(self, offset: int):
        for s in self.segments:
            if s.offset <= offset < s.offset + s.filesz:
                return s.vaddr + (offset - s.offset)
        return None

    def contains_vaddr(self, vaddr: int) -> bool:
        return self.vaddr_to_offset(vaddr) is not None

    def is_exec_vaddr(self, vaddr: int) -> bool:
        v = self._norm_vaddr(vaddr)
        for s in self.segments:
            if s.executable and s.vaddr <= v < s.vaddr + s.memsz:
                return True
        return False

    @property
    def image_size(self) -> int:
        if not self.segments:
            return 0
        lo = min(s.vaddr for s in self.segments)
        hi = max(s.vaddr + s.memsz for s in self.segments)
        return hi - lo

    @property
    def text_range(self):
        best = None
        for s in self.segments:
            if s.executable and (best is None or s.memsz > best[1] - best[0]):
                best = (s.vaddr, s.vaddr + s.memsz)
        return best

    # -- reads ----------------------------------------------------------
    def read(self, vaddr: int, size: int) -> bytes:
        off = self.vaddr_to_offset(vaddr)
        if off is None:
            return b""
        return self.data[off:off + size]

    def u32(self, vaddr: int) -> int:
        b = self.read(vaddr, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else 0

    def i32(self, vaddr: int) -> int:
        b = self.read(vaddr, 4)
        return struct.unpack("<i", b)[0] if len(b) == 4 else 0

    def u16(self, vaddr: int) -> int:
        b = self.read(vaddr, 2)
        return struct.unpack("<H", b)[0] if len(b) == 2 else 0

    def u64(self, vaddr: int) -> int:
        """Read a 64-bit slot, applying RELATIVE relocation when the on-disk value is 0."""
        b = self.read(vaddr, 8)
        if len(b) != 8:
            return 0
        val = struct.unpack("<Q", b)[0]
        if val == 0 and vaddr in self.relocs:
            return self.relocs[vaddr]
        return val

    def uptr(self, vaddr: int) -> int:
        """Read a pointer-sized slot (u32 on ELF32, u64 on ELF64)."""
        if self.ptr_size == 4:
            b = self.read(vaddr, 4)
            if len(b) != 4:
                return 0
            val = struct.unpack("<I", b)[0]
            if val == 0 and vaddr in self.relocs:
                return self.relocs[vaddr]
            return val
        return self.u64(vaddr)

    def ptr(self, vaddr: int) -> int:
        return self.uptr(vaddr)

    def cstr(self, vaddr: int, limit: int = 512) -> str:
        off = self.vaddr_to_offset(vaddr)
        if off is None:
            return ""
        end = self.data.find(b"\x00", off, off + limit)
        if end < 0:
            return ""
        return self.data[off:end].decode("utf-8", "replace")

    def close(self):
        try:
            self.data.close()
        except Exception:
            pass
        try:
            self._f.close()
        except Exception:
            pass


# Compatibility aliases: the pipeline historically imported Elf64.
Elf32 = Elf
Elf64 = Elf
