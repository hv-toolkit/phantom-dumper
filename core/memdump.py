# language: Python 3.12, file: core/memdump.py
# Windows live-process memory dumper for IL2CPP (Free Fire MAX 2.135.1 v8a):
# Toolhelp32 process/module walk, ctypes OpenProcess + ReadProcessMemory,
# VirtualQueryEx VMA scan for the ELF64 libil2cpp image and the metadata
# 0xFAB11BAF header, then flat image dump + metadata dump.
# *A memory-loaded libil2cpp has R_AARCH64_RELATIVE pointers already relocated
#  (load_bias + addend) while .rela.dyn keeps the link-time addend; the flat
#  dump keeps p_offset = p_vaddr and Elf64 auto-recovers the bias from those
#  slots. RPM on a guard/unmapped page returns a short read, never a full
#  buffer — every read here is length-checked and zero-filled before writing.*
from __future__ import annotations

import argparse
import bisect
import ctypes
import hashlib
import os
import struct
import sys
import tempfile
import time

from .elf import Elf64

DEFAULT_BASE = 0xA80AC000
EM_AARCH64 = 0xB7
ELF_MAGIC = b"\x7fELF"
MD_MAGIC = 0xFAB11BAF
MD_MAGIC_BYTES = struct.pack("<I", MD_MAGIC)
MD_HDR_FIELDS = 64
MD_HDR_LEN = 8 + 4 * MD_HDR_FIELDS
MD_MIN_SIZE = 1 << 20
MD_MAX_SIZE = 0x20000000

# Win32 constants
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
READABLE_PROTECT = (PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
                    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY)

# Process names a Free Fire MAX client runs under (emulators + native wrapper).
PROCESS_HINTS = ("HD-Player.exe", "LdVBoxHeadless.exe", "dnplayer.exe", "Nox.exe",
                 "NemuHeadless.exe", "MEmuHeadless.exe", "BlueStacks", "HD-Player",
                 "Free Fire", "FreeFire")


class MemDumpError(Exception):
    pass


# ====================================================================== ELF / metadata header parsing
EM_ARM = 40
EM_386 = 3
EM_X86_64 = 62
ELF_MACHINES = (EM_AARCH64, EM_ARM, EM_386, EM_X86_64)


def is_elf64(data: bytes) -> bool:
    return len(data) >= 64 and data[:4] == ELF_MAGIC and data[4] == 2 and data[5] == 1


def is_elf(data: bytes) -> bool:
    """ELF32-LE or ELF64-LE magic check (52-byte minimum header)."""
    return len(data) >= 52 and data[:4] == ELF_MAGIC and data[4] in (1, 2) and data[5] == 1


def read_elf_info(mem, base: int):
    """Parse an ELF64-LE or ELF32-LE header + program headers from `mem` at
    `base`. Returns {class, ptr_size, machine, entry, phoff, phentsize, phnum,
    span, loads, dyn} or None."""
    h = mem.read(base, 64)
    if len(h) < 52 or h[:4] != ELF_MAGIC or h[5] != 1:
        return None
    cls = h[4]
    if cls == 2:
        if len(h) < 64:
            return None
        machine = struct.unpack_from("<H", h, 0x12)[0]
        entry = struct.unpack_from("<Q", h, 0x18)[0]
        phoff = struct.unpack_from("<Q", h, 0x20)[0]
        phentsize = struct.unpack_from("<H", h, 0x36)[0]
        phnum = struct.unpack_from("<H", h, 0x38)[0]
        if phentsize != 56 or not (0 < phnum <= 128) or phoff > 0x10000:
            return None
        ph = mem.read(base + phoff, phnum * 56)
        if len(ph) < phnum * 56:
            return None
        loads = []
        dyn = None
        span = 0
        for i in range(phnum):
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", ph, i * 56)
            if p_type == 1 and p_memsz:  # PT_LOAD
                end = p_vaddr + p_memsz
                if end > span:
                    span = end
                loads.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
            elif p_type == 2 and p_filesz >= 16:  # PT_DYNAMIC
                dyn = (p_vaddr, min(p_filesz, 0x10000))
        ptr_size = 8
    elif cls == 1:
        machine = struct.unpack_from("<H", h, 0x12)[0]
        entry = struct.unpack_from("<I", h, 0x18)[0]
        phoff = struct.unpack_from("<I", h, 0x1C)[0]
        phentsize = struct.unpack_from("<H", h, 0x2A)[0]
        phnum = struct.unpack_from("<H", h, 0x2C)[0]
        if phentsize != 32 or not (0 < phnum <= 128) or phoff > 0x10000:
            return None
        ph = mem.read(base + phoff, phnum * 32)
        if len(ph) < phnum * 32:
            return None
        loads = []
        dyn = None
        span = 0
        for i in range(phnum):
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                struct.unpack_from("<IIIIIIII", ph, i * 32)
            if p_type == 1 and p_memsz:  # PT_LOAD
                end = p_vaddr + p_memsz
                if end > span:
                    span = end
                loads.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
            elif p_type == 2 and p_filesz >= 8:  # PT_DYNAMIC
                dyn = (p_vaddr, min(p_filesz, 0x10000))
        ptr_size = 4
    else:
        return None
    if not loads or span < 0x100000 or span > 0x80000000:
        return None
    return {"class": 64 if cls == 2 else 32, "ptr_size": ptr_size, "machine": machine,
            "entry": entry, "phoff": phoff, "phentsize": phentsize, "phnum": phnum,
            "span": span, "loads": loads, "dyn": dyn}


def read_elf64_info(mem, base: int):
    """ELF64-only view of read_elf_info (kept for callers that expect ELF64)."""
    info = read_elf_info(mem, base)
    return info if info and info["class"] == 64 else None


def elf_soname(mem, base: int, info: dict) -> str:
    """DT_SONAME from the in-memory dynamic table (empty string if absent).
    ELF64 dyn entries are 16 bytes (<QQ); ELF32 entries are 8 bytes (<II)."""
    if not info.get("dyn"):
        return ""
    dv, dsz = info["dyn"]
    raw = mem.read(base + dv, dsz)
    ptr = 4 if info.get("ptr_size", 8) == 4 else 8
    entsize = ptr * 2
    if len(raw) < entsize:
        return ""
    fmt = "<II" if ptr == 4 else "<QQ"
    strtab = 0
    soname_off = None
    for i in range(0, len(raw) - entsize + 1, entsize):
        tag, val = struct.unpack_from(fmt, raw, i)
        if tag == 0:
            break
        if tag == 5:      # DT_STRTAB
            strtab = val
        elif tag == 14:   # DT_SONAME
            soname_off = val
    if not strtab or soname_off is None:
        return ""
    for addr in (base + strtab + soname_off, strtab + soname_off):
        s = mem.read(addr, 128)
        z = s.find(b"\x00")
        if z > 0:
            txt = s[:z].decode("latin-1", "replace")
            if ".so" in txt:
                return txt
    return ""


def parse_metadata_header(hdr: bytes, allow_zero_magic: bool = False):
    """(version, total_size) if `hdr` starts with a valid Il2Cpp metadata header
    (32 offset/size u32 pairs, total = max(offset+size)), else None.
    `allow_zero_magic` tolerates a zeroed sanity dword: some protected builds
    zero 0xFAB11BAF in the live decrypted buffer while keeping the version and
    the pair table valid (the on-disk file stays encrypted)."""
    if len(hdr) < MD_HDR_LEN:
        return None
    sanity, version = struct.unpack_from("<Ii", hdr, 0)
    sanity &= 0xFFFFFFFF
    if sanity != MD_MAGIC and not (allow_zero_magic and sanity == 0):
        return None
    if version < 23 or version > 31:
        return None
    vals = struct.unpack_from("<64i", hdr, 8)
    end = 0
    for i in range(0, 64, 2):
        off, size = vals[i], vals[i + 1]
        if off < 0 or size < 0 or off > MD_MAX_SIZE or size > MD_MAX_SIZE:
            return None
        if off + size > MD_MAX_SIZE:
            return None
        if off + size > end:
            end = off + size
    if end < MD_MIN_SIZE or end > MD_MAX_SIZE:
        return None
    return version, end


# ====================================================================== Win32 bindings (lazy)
_k32 = None
_INVALID_HANDLE = None
PROCESSENTRY32W = MODULEENTRY32W = MEMORY_BASIC_INFORMATION64 = None


def _win():
    """Bind kernel32 once; raises MemDumpError off Windows."""
    global _k32, _INVALID_HANDLE, PROCESSENTRY32W, MODULEENTRY32W, MEMORY_BASIC_INFORMATION64
    if _k32 is not None:
        return _k32
    if os.name != "nt":
        raise MemDumpError("live process memory access is Windows-only")
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
            ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.c_void_p),
            ("modBaseSize", wintypes.DWORD), ("hModule", ctypes.c_void_p),
            ("szModule", wintypes.WCHAR * 256), ("szExePath", wintypes.WCHAR * 260),
        ]

    class _MBI64(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
            ("AllocationProtect", wintypes.DWORD), ("__alignment1", wintypes.DWORD),
            ("RegionSize", ctypes.c_ulonglong), ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD),
            ("__alignment2", wintypes.DWORD),
        ]

    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    k32.Module32FirstW.restype = wintypes.BOOL
    k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    k32.Module32NextW.restype = wintypes.BOOL
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                   ctypes.POINTER(_MBI64), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t

    _k32 = k32
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    PROCESSENTRY32W, MODULEENTRY32W, MEMORY_BASIC_INFORMATION64 = \
        _PROCESSENTRY32W, _MODULEENTRY32W, _MBI64
    return k32


def list_processes() -> list[dict]:
    k32 = _win()
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE:
        raise MemDumpError("CreateToolhelp32Snapshot(processes) failed: winerr %d" % ctypes.get_last_error())
    out = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            out.append({"pid": int(pe.th32ProcessID), "name": pe.szExeFile,
                        "ppid": int(pe.th32ParentProcessID), "threads": int(pe.cntThreads)})
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return out


def find_processes(hints=PROCESS_HINTS) -> list[dict]:
    """Processes whose exe name matches any hint (case-insensitive), best first."""
    procs = list_processes()
    low = [h.lower() for h in hints]
    scored = []
    for p in procs:
        nm = p["name"].lower()
        for rank, h in enumerate(low):
            if h in nm:
                scored.append((rank, p))
                break
    scored.sort(key=lambda x: (x[0], x[1]["pid"]))
    return [p for _, p in scored]


# ====================================================================== live process memory
class ProcessMemory:
    """Read-only view of another Windows process: modules, committed readable
    regions, reads + zero-filled reads."""

    def __init__(self, pid: int):
        k32 = _win()
        self.pid = int(pid)
        self.handle = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, self.pid)
        if not self.handle:
            err = ctypes.get_last_error()
            raise MemDumpError("OpenProcess(%d) failed: winerr %d (need same-bitness, "
                               "elevated shell for protected emulators)" % (self.pid, err))
        self._regions = None

    def close(self):
        if self.handle:
            try:
                _k32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def modules(self) -> list[dict]:
        k32 = _win()
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid)
        if not snap or snap == _INVALID_HANDLE:
            return []
        out = []
        try:
            me = MODULEENTRY32W()
            me.dwSize = ctypes.sizeof(MODULEENTRY32W)
            ok = k32.Module32FirstW(snap, ctypes.byref(me))
            while ok:
                out.append({"name": me.szModule, "path": me.szExePath,
                            "base": int(me.modBaseAddr or 0), "size": int(me.modBaseSize)})
                ok = k32.Module32NextW(snap, ctypes.byref(me))
        finally:
            k32.CloseHandle(snap)
        return out

    def regions(self, refresh: bool = False) -> list[dict]:
        """Committed, readable VMA regions."""
        if self._regions is not None and not refresh:
            return self._regions
        k32 = _win()
        regs = []
        mbi = MEMORY_BASIC_INFORMATION64()
        addr = 0
        limit = 0x7FFFFFFF0000
        while addr < limit:
            got = k32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                     ctypes.sizeof(mbi))
            if not got:
                break
            base, size = int(mbi.BaseAddress), int(mbi.RegionSize)
            protect = int(mbi.Protect)
            if mbi.State == MEM_COMMIT and (protect & 0xFF) in READABLE_PROTECT \
                    and not (protect & PAGE_GUARD):
                regs.append({"base": base, "size": size, "protect": protect,
                             "type": int(mbi.Type)})
            nxt = base + size
            if nxt <= addr:
                break
            addr = nxt
        self._regions = regs
        return regs

    def read(self, addr: int, size: int) -> bytes:
        """Read up to `size` bytes at `addr`; returns a short buffer on a page fault."""
        if not self.handle:
            raise MemDumpError("process handle is closed")
        if size <= 0:
            return b""
        out = bytearray()
        pos, remain = int(addr), int(size)
        step_max = 1 << 20
        k32 = _k32
        while remain > 0:
            step = min(remain, step_max)
            buf = ctypes.create_string_buffer(step)
            got = ctypes.c_size_t(0)
            ok = k32.ReadProcessMemory(self.handle, ctypes.c_void_p(pos), buf, step,
                                       ctypes.byref(got))
            n = int(got.value)
            if n:
                out += buf.raw[:n]
                pos += n
                remain -= n
            if not ok or n < step:
                break
        return bytes(out)

    def read_filled(self, addr: int, size: int):
        """(data zero-padded to size, unreadable_byte_count)."""
        raw = self.read(addr, size)
        if len(raw) >= size:
            return raw[:size], 0
        return raw + b"\x00" * (size - len(raw)), size - len(raw)


# ====================================================================== file-backed memory model
class FileMemory:
    """Offline stand-in for a loaded process, using the same read/regions surface:
    the ELF PT_LOADs mapped flat at `base` with AARCH64 RELATIVE relocations
    applied as the dynamic loader would, plus the metadata blob at `md_addr`."""

    def __init__(self, elf_path: str, base: int = DEFAULT_BASE, md_path: str | None = None,
                 md_addr: int = 0x70000000):
        e = Elf64(elf_path)
        try:
            if not e.is_elf or not e.segments:
                raise MemDumpError("not an ELF64 image: %s" % elf_path)
            self._segs = [(s.vaddr, s.filesz, s.memsz, s.offset) for s in e.segments]
            self.span = max(s.vaddr + s.memsz for s in e.segments)
            rel = sorted(e.relocs.items())
            self._roffs = [r for r, _ in rel]
            self._radd = [a for _, a in rel]
        finally:
            e.close()
        self._fh = open(elf_path, "rb")
        self.base = int(base) & 0xFFFFFFFFFFFFFFFF
        self.md_addr = int(md_addr)
        self._md = b""
        if md_path:
            with open(md_path, "rb") as f:
                self._md = f.read()
        self._chunks = [(self.base, self.span, "elf")]
        if self._md:
            self._chunks.append((self.md_addr, len(self._md), "md"))
        self._chunks.sort()

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def modules(self):
        return []

    def regions(self):
        return [{"base": b, "size": s, "protect": PAGE_READWRITE, "type": MEM_PRIVATE}
                for b, s, _ in self._chunks]

    def _chunk_at(self, addr):
        for c in self._chunks:
            if c[0] <= addr < c[0] + c[1]:
                return c
        return None

    def _read_elf(self, off: int, n: int) -> bytes:
        out = bytearray(n)
        end = off + n
        for vaddr, filesz, memsz, foff in self._segs:
            lo = max(off, vaddr)
            hi = min(end, vaddr + memsz)
            if lo >= hi:
                continue
            dst = lo - off
            if lo < vaddr + filesz:
                fhi = min(hi, vaddr + filesz)
                ln = fhi - lo
                self._fh.seek(foff + (lo - vaddr))
                out[dst:dst + ln] = self._fh.read(ln)
            # BSS tail (vaddr+filesz .. vaddr+memsz) stays zero
        i = bisect.bisect_left(self._roffs, off)
        while i < len(self._roffs):
            r = self._roffs[i]
            if r + 8 > end:
                break
            if r >= off:
                struct.pack_into("<Q", out, r - off, (self.base + self._radd[i]) & 0xFFFFFFFFFFFFFFFF)
            i += 1
        return bytes(out)

    def read(self, addr: int, size: int) -> bytes:
        if size <= 0:
            return b""
        res = bytearray()
        pos, end = int(addr), int(addr) + int(size)
        while pos < end:
            c = self._chunk_at(pos)
            if c is None:
                break
            cbase, csize, kind = c
            take = min(end, cbase + csize) - pos
            if take <= 0:
                break
            off = pos - cbase
            if kind == "md":
                res += self._md[off:off + take]
            else:
                res += self._read_elf(off, take)
            pos += take
        return bytes(res)

    def read_filled(self, addr: int, size: int):
        raw = self.read(addr, size)
        if len(raw) >= size:
            return raw[:size], 0
        return raw + b"\x00" * (size - len(raw)), size - len(raw)


# ====================================================================== finders
ELF_PREFER_TOKENS = ("libil2cpp", "libunity")
_WRITE_PROTECTS = (PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE,
                   PAGE_EXECUTE_WRITECOPY)


def _strip_deleted(path: str) -> str:
    p = (path or "").strip()
    if p.endswith(" (deleted)"):
        p = p[:-len(" (deleted)")]
    return p


def _elf_candidates(mem, prefer=ELF_PREFER_TOKENS):
    """(base, name, via) candidates from modules() plus raw maps() rows at file
    offset 0 whose path matches a prefer token (a whole-file r--p duplicate
    mmap shows up as its own offset-0 row and can shadow the real PT_LOAD
    load base). Falls back to regions() rows when maps() is unavailable."""
    out = []
    seen = set()
    try:
        mods = mem.modules()
    except Exception:
        mods = []
    for mo in mods:
        nm = (mo.get("name") or "").lower()
        if any(tok in nm for tok in prefer):
            base = int(mo["base"])
            if base not in seen:
                seen.add(base)
                out.append((base, mo.get("name") or "", "module"))
    try:
        rows = mem.maps()
    except Exception:
        rows = []
    if rows:
        for r in rows:
            if int(r.get("offset") or 0) != 0 or "r" not in (r.get("perms") or ""):
                continue
            path = _strip_deleted(r.get("path") or "")
            low = path.lower()
            if not any(tok in low for tok in prefer):
                continue
            base = int(r["start"])
            if base not in seen:
                seen.add(base)
                out.append((base, os.path.basename(path), "maps"))
        return out
    try:
        regs = mem.regions()
    except Exception:
        regs = []
    for r in regs:
        path = _strip_deleted(r.get("path") or "")
        low = path.lower()
        if not any(tok in low for tok in prefer):
            continue
        base = int(r["base"])
        if base not in seen:
            seen.add(base)
            out.append((base, os.path.basename(path), "region"))
    return out


def _writable_ranges(mem):
    """(start, end) writable mapping ranges: maps() perms first, then
    regions() perms/protect (FileMemory marks regions PAGE_READWRITE)."""
    out = []
    try:
        rows = mem.maps()
    except Exception:
        rows = []
    for r in rows:
        if "w" in (r.get("perms") or ""):
            out.append((int(r["start"]), int(r["end"])))
    if out:
        return out
    try:
        regs = mem.regions()
    except Exception:
        regs = []
    for r in regs:
        perms = r.get("perms")
        if perms is not None:
            ok = "w" in perms
        else:
            ok = bool(int(r.get("protect") or 0) & sum(_WRITE_PROTECTS))
        if ok:
            out.append((int(r["base"]), int(r["base"]) + int(r["size"])))
    return out


def _elf_writable_overlap(base: int, loads, w_ranges) -> bool:
    """True when a writable PT_LOAD (PF_W, memsz > 0) overlaps a writable mapping."""
    for _p_offset, p_vaddr, _p_filesz, p_memsz, p_flags in loads:
        if not (p_flags & 2) or p_memsz <= 0:
            continue
        lo = base + p_vaddr
        hi = lo + p_memsz
        for a, b in w_ranges:
            if lo < b and a < hi:
                return True
    return False


def find_elf_image(mem, log=None):
    """Locate the libil2cpp/libunity ELF image (ELF64 AArch64 or ELF32 ARM/x86):
    module list + raw offset-0 map rows first, then a VMA scan for the ELF
    magic as a last resort. A candidate is verified when one of its writable
    PT_LOADs overlaps a writable mapping (rejects a whole-file r--p duplicate
    mmap); otherwise the first valid candidate wins. Returns
    {base, span, soname, machine, class, via} or None."""
    say = log or (lambda *a: None)
    w_ranges = None
    verified = []
    fallback = []
    for base, name, via in _elf_candidates(mem):
        info = read_elf_info(mem, base)
        if not info or info["machine"] not in ELF_MACHINES:
            continue
        soname = elf_soname(mem, base, info) or name or "libil2cpp.so"
        rec = {"base": base, "span": info["span"], "soname": soname,
               "machine": info["machine"], "class": info["class"], "via": via}
        if w_ranges is None:
            w_ranges = _writable_ranges(mem)
        if _elf_writable_overlap(base, info["loads"], w_ranges):
            verified.append(rec)
        else:
            fallback.append(rec)
    chosen = verified[0] if verified else (fallback[0] if fallback else None)
    if chosen is not None:
        say("[+] %s ELF image: %s @ 0x%X (ELF%d span %.2f MB, via %s)" % (
            "verified" if verified else "candidate", chosen["soname"], chosen["base"],
            chosen["class"], chosen["span"] / 1048576, chosen["via"]))
        return chosen
    regs = mem.regions()
    total = sum(r["size"] for r in regs)
    say("[*] VMA scan: %d regions, %.1f MB committed" % (len(regs), total / 1048576))
    step = int(getattr(mem, "scan_step", 1 << 20) or (1 << 20))
    if step < 0x1000:
        step = 1 << 20
    for reg in regs:
        rb, rs = reg["base"], reg["size"]
        if rs < 0x100000:
            continue
        pos = rb
        while pos < rb + rs:
            n = min(step, rb + rs - pos)
            chunk = mem.read(pos, n)
            off = 0
            while True:
                k = chunk.find(ELF_MAGIC, off)
                if k < 0:
                    break
                off = k + 1
                cand = pos + k
                if cand & 0xFFF:
                    continue
                info = read_elf_info(mem, cand)
                if info and info["machine"] in ELF_MACHINES:
                    soname = elf_soname(mem, cand, info) or "libil2cpp.so"
                    say("[+] ELF%d image: %s @ 0x%X (span %.2f MB)" % (
                        info["class"], soname, cand, info["span"] / 1048576))
                    return {"base": cand, "span": info["span"], "soname": soname,
                            "machine": info["machine"], "class": info["class"],
                            "via": "vma_scan"}
            pos += n
    return None


def scan_metadata(mem, log=None, max_hits: int = 8):
    """Scan readable regions for the metadata header magic 0xFAB11BAF.
    Returns candidate dicts {addr, version, size} sorted largest first."""
    say = log or (lambda *a: None)
    seen = set()
    hits = []
    step = int(getattr(mem, "scan_step", 4 << 20) or (4 << 20))
    if step < MD_HDR_LEN:
        step = 4 << 20
    overlap = len(MD_MAGIC_BYTES) - 1
    for reg in mem.regions():
        rb, rs = reg["base"], reg["size"]
        if rs < MD_HDR_LEN:
            continue
        pos = rb
        end = rb + rs
        while pos < end:
            n = min(step, end - pos)
            chunk = mem.read(pos, n)
            off = 0
            while True:
                k = chunk.find(MD_MAGIC_BYTES, off)
                if k < 0:
                    break
                off = k + 1
                a = pos + k
                if a in seen:
                    continue
                got = parse_metadata_header(mem.read(a, MD_HDR_LEN))
                if got:
                    ver, size = got
                    seen.add(a)
                    hits.append({"addr": a, "version": ver, "size": size})
                    say("[+] Metadata found by VMA name: global-metadata.dat  v%d  %.2f MB @ 0x%X" % (
                        ver, size / 1048576, a))
            if n <= overlap:
                break
            pos += n - overlap
    hits.sort(key=lambda h: -h["size"])
    return hits[:max_hits]


def scan_metadata_starts(mem, log=None, regions=None, max_hits: int = 8, expected_size=None):
    """Lenient metadata header probe at region starts. Accepts a zeroed sanity
    dword (protected builds zero 0xFAB11BAF in the live decrypted buffer) and
    a page-rounded region whose size is within 0x10000 of the header total.
    `expected_size` accepts a header total equal to the on-disk file size from
    /proc/<pid>/fd. Returns [{addr, version, size, magic_zero}]."""
    say = log or (lambda *a: None)
    regs = list(regions) if regions is not None else list(mem.regions())
    hits = []
    for reg in regs:
        rb = int(reg["base"])
        rs = int(reg["size"])
        if rs < MD_MIN_SIZE or rs > MD_MAX_SIZE:
            continue
        hdr = mem.read(rb, MD_HDR_LEN)
        got = parse_metadata_header(hdr, allow_zero_magic=True)
        if not got:
            continue
        ver, size = got
        if size <= 0 or size > rs:
            continue
        if expected_size is not None:
            ok = (size == int(expected_size))
        else:
            ok = (rs - size) < 0x10000
        if not ok:
            continue
        magic_zero = hdr[:4] != MD_MAGIC_BYTES
        hits.append({"addr": rb, "version": ver, "size": size, "magic_zero": magic_zero})
        say("[+] Metadata at region start: global-metadata.dat  v%d  %.2f MB @ 0x%X%s" % (
            ver, size / 1048576, rb, " (zeroed magic)" if magic_zero else ""))
        if len(hits) >= max_hits:
            break
    hits.sort(key=lambda h: -h["size"])
    return hits[:max_hits]


# ====================================================================== dumps
def so_name(base: int, soname: str = "libil2cpp.so") -> str:
    stem = (soname or "libil2cpp.so").strip()
    if stem.lower().endswith(".so"):
        stem = stem[:-3]
    if not stem:
        stem = "libil2cpp"
    return "%s_(0x%X).so" % (stem, base)


def md_name(base: int, version: int = 31) -> str:
    return "global-metadata_v%d_(0x%X).dat" % (version, base)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 22)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _patch_flat_elf(path: str, info: dict):
    """Turn the flat memory image into a self-consistent link-time ELF:
    PT_LOAD p_offset = p_vaddr and p_filesz = p_memsz; other phdrs follow their
    vaddr; section headers are dropped (their data lives outside PT_LOADs).
    Handles both ELF64 (56-byte phdrs) and ELF32 (32-byte phdrs)."""
    with open(path, "r+b") as f:
        if info.get("class", 64) == 32:
            f.seek(0x20)
            f.write(struct.pack("<I", 0))      # e_shoff
            f.seek(0x30)
            f.write(struct.pack("<HH", 0, 0))  # e_shnum, e_shstrndx
            fmt, size = "<IIIIIIII", 32
        else:
            f.seek(0x28)
            f.write(struct.pack("<Q", 0))      # e_shoff
            f.seek(0x3C)
            f.write(struct.pack("<HH", 0, 0))  # e_shnum, e_shstrndx
            fmt, size = "<IIQQQQQQ", 56
        for i in range(info["phnum"]):
            off = info["phoff"] + i * info["phentsize"]
            f.seek(off)
            raw = f.read(size)
            if len(raw) < size:
                break
            if size == 32:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                    struct.unpack(fmt, raw)
            else:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                    struct.unpack(fmt, raw)
            if p_type == 1:  # PT_LOAD
                p_offset, p_filesz = p_vaddr, p_memsz
            elif p_vaddr:
                p_offset = p_vaddr
            f.seek(off)
            if size == 32:
                f.write(struct.pack(fmt, p_type, p_offset, p_vaddr, p_paddr,
                                    p_filesz, p_memsz, p_flags, p_align))
            else:
                f.write(struct.pack(fmt, p_type, p_flags, p_offset, p_vaddr,
                                    p_paddr, p_filesz, p_memsz, p_align))


def dump_elf_image(mem, base: int, span: int, out_path: str, log=None) -> dict:
    """Dump [base, base+span) flat, then normalize the ELF header in place."""
    say = log or (lambda *a: None)
    info = read_elf_info(mem, base)
    if not info:
        raise MemDumpError("no valid ELF header at 0x%X" % base)
    if info["span"] > span:
        span = info["span"]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    t0 = time.time()
    zero = 0
    chunk = int(getattr(mem, "dump_chunk", 4 << 20) or (4 << 20))
    with open(out_path, "wb") as f:
        pos = 0
        while pos < span:
            n = min(chunk, span - pos)
            data, z = mem.read_filled(base + pos, n)
            zero += z
            f.write(data)
            pos += n
    _patch_flat_elf(out_path, info)
    sha = _sha256_file(out_path)
    res = {"path": out_path, "base": base, "bytes": span, "zero_filled": zero,
           "sha256": sha, "seconds": round(time.time() - t0, 2)}
    say("[+] Wrote %s: %d bytes (%.2f MB), zero-filled %d unreadable bytes" % (
        os.path.basename(out_path), span, span / 1048576, zero))
    return res


def dump_metadata(mem, addr: int, size: int, version: int, out_path: str, log=None) -> dict:
    say = log or (lambda *a: None)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    t0 = time.time()
    zero = 0
    chunk = 4 << 20
    with open(out_path, "wb") as f:
        pos = 0
        while pos < size:
            n = min(chunk, size - pos)
            data, z = mem.read_filled(addr + pos, n)
            zero += z
            f.write(data)
            pos += n
    magic_patched = False
    with open(out_path, "r+b") as f:
        hdr = f.read(MD_HDR_LEN)
        got = parse_metadata_header(hdr)
        if not got:
            got = parse_metadata_header(hdr, allow_zero_magic=True)
            if got and hdr[:4] != MD_MAGIC_BYTES:
                f.seek(0)
                f.write(MD_MAGIC_BYTES)
                magic_patched = True
                hdr = MD_MAGIC_BYTES + hdr[4:]
                got = parse_metadata_header(hdr)
    if not got:
        raise MemDumpError("dumped metadata failed header validation: %s" % out_path)
    if got[0] != version or got[1] != size:
        say("[!] metadata header after dump: v%d %.2f MB (expected v%d %.2f MB)" % (
            got[0], got[1] / 1048576, version, size / 1048576))
    actual = os.path.getsize(out_path)
    sha = _sha256_file(out_path)
    res = {"path": out_path, "addr": addr, "bytes": actual, "version": got[0],
           "size": got[1], "zero_filled": zero, "sha256": sha,
           "magic_patched": magic_patched, "seconds": round(time.time() - t0, 2)}
    say("[+] Wrote %s: %d bytes (%.2f MB), metadata v%d%s" % (
        os.path.basename(out_path), actual, actual / 1048576, got[0],
        " (magic patched)" if magic_patched else ""))
    return res


def dump_from_process(pid: int, outdir: str, log=None) -> dict:
    """Full live flow: attach, locate image + metadata, dump both named files."""
    say = log or (lambda *a: None)
    os.makedirs(outdir, exist_ok=True)
    with ProcessMemory(pid) as mem:
        say("[*] Attached to PID %d" % pid)
        img = find_elf_image(mem, say)
        if not img:
            raise MemDumpError("libil2cpp ELF image not found in PID %d" % pid)
        mds = scan_metadata(mem, say)
        if not mds:
            raise MemDumpError("global-metadata header (0xFAB11BAF) not found in PID %d" % pid)
        md = mds[0]
        base = img["base"]
        so_path = os.path.join(outdir, so_name(base))
        md_path = os.path.join(outdir, md_name(base, md["version"]))
        so = dump_elf_image(mem, base, img["span"], so_path, say)
        dat = dump_metadata(mem, md["addr"], md["size"], md["version"], md_path, say)
    return {"pid": pid, "base": base, "so": so, "metadata": dat,
            "soname": img.get("soname", "libil2cpp.so")}


def dump_from_file(elf_path: str, md_path: str, outdir: str, base: int = DEFAULT_BASE,
                   log=None) -> dict:
    """Offline exercise of the same memory-dump path against an on-disk pair
    (used by the selftest: maps the ELF + applies relocations in FileMemory)."""
    say = log or (lambda *a: None)
    os.makedirs(outdir, exist_ok=True)
    with FileMemory(elf_path, base=base, md_path=md_path) as mem:
        img = find_elf_image(mem, say)
        if not img:
            raise MemDumpError("libil2cpp ELF image not found in file-backed memory")
        mds = scan_metadata(mem, say)
        if not mds:
            raise MemDumpError("metadata header not found in file-backed memory")
        md = mds[0]
        b = img["base"]
        so = dump_elf_image(mem, b, img["span"], os.path.join(outdir, so_name(b)), say)
        dat = dump_metadata(mem, md["addr"], md["size"], md["version"],
                            os.path.join(outdir, md_name(b, md["version"])), say)
    return {"base": b, "so": so, "metadata": dat, "soname": img.get("soname", "")}


# ====================================================================== CLI / selftest
def _selftest(elf_path: str, md_path: str, keep: bool = False) -> int:
    from .metadata import Metadata
    from .il2cpp import Il2Cpp
    from .dumpers import write_il2cpp_h

    log = lambda s: print(s, flush=True)
    outdir = tempfile.mkdtemp(prefix="ff_memdump_selftest_",
                              dir=os.path.join(os.environ.get("TEMP", tempfile.gettempdir()), "opencode")
                              if os.path.isdir(os.path.join(os.environ.get("TEMP", ""), "opencode")) else None)
    try:
        res = dump_from_file(elf_path, md_path, outdir, base=DEFAULT_BASE, log=log)
        so_p, md_p = res["so"]["path"], res["metadata"]["path"]
        print("[*] verifying dumped artifacts ...")
        in_md = Metadata(md_path)
        out_md = Metadata(md_p)
        assert in_md.version == out_md.version, (in_md.version, out_md.version)
        assert open(md_path, "rb").read() == open(md_p, "rb").read(), "metadata bytes differ"
        assert res["metadata"]["bytes"] == os.path.getsize(md_path)
        print("[ok] metadata v%d dump is byte-identical to input (sha256 %s)" % (
            out_md.version, res["metadata"]["sha256"][:16]))

        e_in = Elf64(elf_path)
        ic_in = Il2Cpp(e_in, in_md)
        e_out = Elf64(so_p)
        ic_out = Il2Cpp(e_out, out_md)
        print("[ok] dumped .so: %d bytes, auto load_bias 0x%X (expected 0x%X)" % (
            os.path.getsize(so_p), e_out.load_bias, DEFAULT_BASE))
        assert e_out.load_bias == DEFAULT_BASE, "load bias not recovered"
        assert e_out.image_size == e_in.image_size, "image span mismatch"

        # same method RVAs out of the memory-dumped image
        def live(ic, name_sub):
            hits = []
            md = ic.md
            for ti, td in enumerate(md.type_defs):
                for j in range(td["method_count"]):
                    m = md.methods[td["methodStart"] + j]
                    if md.string(m["nameIndex"]) == name_sub:
                        ptr = ic.method_pointer(ti, m)
                        if ptr:
                            hits.append((td, m, ptr - ic.base))
            return hits
        a = live(ic_in, "GetLocalPlayerUserID")
        b = live(ic_out, "GetLocalPlayerUserID")
        if a or b:
            assert a and b and a[0][2] == b[0][2], (a, b)
            print("[ok] GetLocalPlayerUserID RVA out of dump: 0x%X" % b[0][2])
        else:
            print("[ok] GetLocalPlayerUserID not in this metadata (probe skipped)")

        total_live_in = total_live_out = 0
        md = in_md
        for ti, td in enumerate(md.type_defs):
            for j in range(td["method_count"]):
                m = md.methods[td["methodStart"] + j]
                if m["flags"] & 0x400 or not ic_in.method_pointer(ti, m):
                    continue
                total_live_in += 1
                p2 = ic_out.method_pointer(ti, m)
                if p2 and (p2 - ic_out.base) == (ic_in.method_pointer(ti, m) - ic_in.base):
                    total_live_out += 1
        print("[ok] live method pointers through dump: %d / %d match" % (total_live_out, total_live_in))
        assert total_live_in == total_live_out, (total_live_in, total_live_out)

        # layout equality on a sample class (field offsets from the dumped image)
        sample = None
        for ti in range(len(md.type_defs)):
            if md.type_name(ti) == "COW.MatchGame":
                sample = ti
                break
        if sample is None:
            for ti, td in enumerate(md.type_defs):
                if td["field_count"] and ic_in.field_offsets_ex(ti)[1] in ("layout", "fieldOffsets"):
                    sample = ti
                    break
        assert sample is not None, "no layout-resolvable type in this metadata"
        fo = ic_out.field_offsets(sample)
        assert ic_in.field_offsets(sample) == fo, md.type_name(sample)
        print("[ok] %s field layout through dump matches (%d fields)" % (
            md.type_name(sample), len(fo)))

        # pipeline smoke: dump.cs generation works off the dumped image
        from .dumpers import write_dump_cs, write_script_json
        st = write_dump_cs(ic_out, os.path.join(outdir, "dump.cs"), DEFAULT_BASE)
        assert st["types"] == len(md.type_defs), st
        print("[ok] dump.cs off the dumped image: %d types, %d fields, %d methods (%d live)" % (
            st["types"], st["fields"], st["methods"], st["live"]))
        e_in.close(); e_out.close()
        print("[selftest] PASS — outdir %s" % outdir)
        return 0
    finally:
        if not keep and os.path.isdir(outdir):
            import shutil
            shutil.rmtree(outdir, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="core.memdump", description="IL2CPP live memory dumper")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("processes", help="list candidate game processes")
    d = sub.add_parser("dump", help="dump libil2cpp + metadata from a live PID")
    d.add_argument("pid", type=int)
    d.add_argument("outdir")
    st = sub.add_parser("selftest", help="exercise the memory-dump path on file-backed memory")
    st.add_argument("--elf", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "input", "libil2cpp.so"))
    st.add_argument("--md", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "input", "global-metadata.dat"))
    st.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)
    log = lambda s: print(s, flush=True)
    try:
        if args.cmd == "processes":
            for p in find_processes():
                print("pid=%-6d %s" % (p["pid"], p["name"]))
            return 0
        if args.cmd == "dump":
            res = dump_from_process(args.pid, args.outdir, log)
            print("base=0x%X  so=%s  metadata=%s" % (res["base"], res["so"]["path"], res["metadata"]["path"]))
            return 0
        if args.cmd == "selftest":
            return _selftest(args.elf, args.md, args.keep)
        ap.print_help()
        return 2
    except MemDumpError as exc:
        print("[memdump] error:", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
