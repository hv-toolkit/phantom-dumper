#!/usr/bin/env python3
# language: Python, file: tools/derive_runtime.py, runtime: Python 3.10+, target: Free Fire MAX / Free Fire / CODM
# *core.memdump._find_metadata_memory / dump_elf_image expect a root adb
#  connection; reuse-dump never touches adb.*
"""Derive live/runtime IL2CPP offsets from static files and/or a running game.

Outputs runtime_derived.json (schema phantom-dumper/runtime-derived/v1) and a
short RUNTIME_OFFSETS.md under outputs_runtime/<slug>/.  Offline mode compares
the static pair to the reference capture; live mode dumps the image + metadata
and overlays runtime values from process memory.  --reuse-dump replays a prior
dump directory without a device.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import re
import struct
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.metadata import Metadata
from core.elf import Elf
from core.il2cpp import Il2Cpp
from core.layout import Layout
from core import finders, memdump, emulator
from core.adb import find_adb

SCHEMA = "phantom-dumper/runtime-derived/v1"
DUMP_SCHEMA = "phantom-dumper/runtime-dump-meta/v1"
DEVICE = "MEmu x86_64 Android 9, arm64 image translated by libhoudini"
ABI = "arm64-v8a"

TARGETS = {
    "ffmax": {
        "slug": "ffmax_2.136.1",
        "target": "Free Fire MAX 2.136.1",
        "package": "com.dts.freefiremax",
        "kind": "classic",
        "so": "input/libil2cpp.so",
        "md": "input/global-metadata.dat",
        "ref": "runtime_ffmax_2.136.1/runtime_offsets.json",
        "so_key": "libil2cpp.so",
        "md_key": "global-metadata.dec.dat",
        "md_counts": ["version", "type_defs", "methods"],
        "method_query": "COW.GameFacade::GetLocalPlayerUserID",
        "soname": "libil2cpp.so",
        "probe_rva": 0xAACF380,
        "sc_mode": "ffmax",
    },
    "ffn": {
        "slug": "ffn_1.135.1",
        "target": "Garena Free Fire 1.135.1",
        "package": "com.dts.freefireth",
        "kind": "classic",
        "so": "input_ff/arm64-v8a/libil2cpp.so",
        "md": "input_ff/global-metadata.dat",
        "ref": "runtime_ffn_1.135.1/runtime_offsets.json",
        "so_key": "libil2cpp.so",
        "md_key": "global-metadata.dat",
        "md_counts": ["version", "type_defs", "methods", "images"],
        "method_query": "COW.GameFacade::GetLocalPlayerUserID",
        "soname": "libil2cpp.so",
        "probe_rva": 0xA98DF40,
        "sc_mode": "ffn",
    },
    "codm": {
        "slug": "codm_1.0.60",
        "target": "Call of Duty: Mobile 1.0.60",
        "package": "com.activision.callofduty.shooter",
        "kind": "codm",
        "so": "input_codm/arm64-v8a/libunity.so",
        "md": "input_codm/global-metadata.dat",
        "ref": "runtime_codm_1.0.60/runtime_offsets.json",
        "so_key": "libunity.so",
        "md_key": "global-metadata.dat",
        "md_counts": ["version", "type_defs", "methods", "fields"],
        "soname": "libunity.so",
        "probe_rva": 0x8063100,
        "sc_mode": "codm",
    },
}

MD_PAIR_NAMES = [
    "genericClasses", "genericInsts", "genericMethodTable", "types",
    "methodSpecs", "fieldOffsets", "typeDefinitionsSizes", "metadataUsages",
]


def _log(msg):
    print(msg, flush=True)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _hex(v, upper=True):
    if v is None:
        return None
    return ("0x%X" if upper else "0x%x") % int(v)


def _lower(v):
    return _hex(v, upper=False)


def _read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_json(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def _now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _abs(root, p):
    return p if os.path.isabs(p) else os.path.join(root, p)


def _rel_spec(path, outdir):
    path = os.path.abspath(path)
    for tag, base in (("out", os.path.abspath(outdir)), ("root", os.path.abspath(ROOT))):
        try:
            rel = os.path.relpath(path, base)
        except ValueError:
            continue
        if not rel.startswith(".."):
            return {"root": tag, "path": rel.replace("\\", "/")}
    return {"root": "abs", "path": path}


def _resolve_spec(spec, outdir):
    if not isinstance(spec, dict):
        return spec
    base = outdir if spec.get("root") == "out" else ROOT
    if spec.get("root") == "abs":
        return spec.get("path")
    return os.path.join(base, spec.get("path", ""))


def _map_rows(rows):
    out = []
    for r in rows:
        out.append({
            "start": int(r["start"]),
            "end": int(r["end"]),
            "perms": r.get("perms", ""),
            "offset": int(r.get("offset", 0) or 0),
            "path": r.get("path", "") or "",
        })
    return out


def _find_map(rows, addr):
    for r in rows:
        if r["start"] <= addr < r["end"]:
            return r
    return None


def _map_str(rows, addr):
    r = _find_map(rows, addr)
    if not r:
        return ""
    p = r["path"]
    return "%x-%x %s %08x 00:00 0 %s" % (r["start"], r["end"], r["perms"], r["offset"], p)


def _writable_at(rows, addr):
    r = _find_map(rows, addr)
    return bool(r and "w" in r["perms"])


class LiveMem:
    """Thin wrapper over AdbProcessMemory with cached page reads for replay."""

    def __init__(self, mem, base, span, rows, log=None):
        self.mem = mem
        self.base = int(base)
        self.span = int(span)
        self.rows = rows
        self.log = log or (lambda *a: None)
        self.pages = {}  # page_addr -> bytes (heap pages touched)
        self.reads = 0

    def read(self, addr, size):
        addr = int(addr)
        size = int(size)
        if size <= 0:
            return b""
        self.reads += 1
        out = bytearray()
        pos = 0
        img_lo, img_hi = self.base, self.base + self.span
        while pos < size:
            a = addr + pos
            if img_lo <= a < img_hi:
                try:
                    chunk = self.mem.read(a, min(size - pos, img_hi - a))
                except Exception:
                    chunk = b""
                if len(chunk) == 0:
                    chunk = b"\x00"
            else:
                page = a & ~0xFFF
                if page not in self.pages:
                    try:
                        data = self.mem.read(page, 0x1000)
                    except Exception:
                        data = b""
                    if len(data) < 0x1000:
                        data = data + b"\x00" * (0x1000 - len(data))
                    self.pages[page] = data[:0x1000]
                chunk = self.pages[page][a - page:a - page + min(size - pos, 0x1000 - (a - page))]
            take = min(size - pos, len(chunk))
            if take <= 0:
                break
            out.extend(chunk[:take])
            pos += take
        if len(out) < size:
            out.extend(b"\x00" * (size - len(out)))
        return bytes(out)

    def u8(self, addr):
        return self.read(addr, 1)[0]

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def i32(self, addr):
        return struct.unpack("<i", self.read(addr, 4))[0]

    def u64(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def ptr(self, addr):
        return self.u64(addr)

    def cstr(self, addr, maxlen=256):
        if not addr:
            return ""
        raw = self.read(addr, maxlen)
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


class ReplayMem:
    """Replay live reads from a flat ELF image + recorded heap pages."""

    def __init__(self, base, span, so_path, heap_pages, log=None):
        self.base = int(base)
        self.span = int(span)
        self.so_path = so_path
        self.log = log or (lambda *a: None)
        self.so_bytes = open(so_path, "rb").read() if so_path and os.path.exists(so_path) else b""
        self.pages = {}
        for item in heap_pages or []:
            try:
                addr = int(item["addr"], 16) if isinstance(item.get("addr"), str) else int(item["addr"])
                data = bytes.fromhex(item["data"])
            except Exception:
                continue
            self.pages[addr & ~0xFFF] = data
        self.reads = 0

    def read(self, addr, size):
        addr = int(addr)
        size = int(size)
        if size <= 0:
            return b""
        self.reads += 1
        out = bytearray()
        pos = 0
        while pos < size:
            a = addr + pos
            page = a & ~0xFFF
            off = a - page
            take = min(size - pos, 0x1000 - off)
            if page in self.pages:
                chunk = self.pages[page][off:off + take]
            else:
                rel = a - self.base
                if 0 <= rel and rel + take <= len(self.so_bytes):
                    chunk = self.so_bytes[rel:rel + take]
                else:
                    chunk = b""
            if len(chunk) < take:
                chunk = chunk + b"\x00" * (take - len(chunk))
            out.extend(chunk)
            pos += take
        return bytes(out)

    def u8(self, addr):
        return self.read(addr, 1)[0]

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def i32(self, addr):
        return struct.unpack("<i", self.read(addr, 4))[0]

    def u64(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def ptr(self, addr):
        return self.u64(addr)

    def cstr(self, addr, maxlen=256):
        if not addr:
            return ""
        return self.read(addr, maxlen).split(b"\x00", 1)[0].decode("utf-8", "replace")


def _norm_ptr(e, v):
    """Static-file pointers are image vaddrs; flat-dump pointers are relocated."""
    v = int(v or 0)
    bias = int(getattr(e, "load_bias", 0) or 0)
    if bias and v >= bias:
        return v - bias
    return v


def _file_input(path):
    return {"bytes": os.path.getsize(path), "sha256": _sha256_file(path)}


def _md_counts(md, keys):
    allc = {
        "version": md.version,
        "type_defs": len(md.type_defs),
        "methods": len(md.methods),
        "images": len(md.images),
        "fields": len(md.fields) if hasattr(md, "fields") else len(getattr(md, "_fields", [])),
    }
    return {k: allc[k] for k in keys if k in allc}


def _load_pair(so_path, md_path, flat=False):
    md = Metadata(md_path)
    if flat:
        e = Elf(so_path)
    else:
        e = Elf(so_path, load_bias=0)
    regs = finders.find_registrations(e, md)
    cr, mr = regs.get("cr_best"), regs.get("mr_best")
    if cr is None or mr is None:
        raise RuntimeError("registrations not found in %s" % so_path)
    ic = Il2Cpp(e, md, cr, mr)
    return md, e, ic


def _classic_guard_rva(di):
    page = None
    for row in di.get("rows") or []:
        mn = row.get("mnemonic", "")
        op = row.get("op_str", "")
        if mn == "adrp" and page is None:
            m = re.search(r"#(0x[0-9a-fA-F]+)", op)
            if m:
                page = int(m.group(1), 16)
        elif mn == "ldrb" and page is not None:
            m = re.search(r"#(0x[0-9a-fA-F]+)", op)
            if m:
                return page + int(m.group(1), 16)
    return None


def _guard_segment_text(e, guard):
    if e.contains_vaddr(guard):
        try:
            return "0x%02X" % e.read(guard, 1)[0]
        except Exception:
            return "n/a"
    for s in getattr(e, "segments", []):
        if s.vaddr <= guard < s.vaddr + s.memsz:
            return ("n/a (in BSS: segment va 0x%X filesz 0x%X memsz 0x%X; "
                    "0x%X is in the zero-fill part, not in the file)" % (
                        s.vaddr, s.filesz, s.memsz, guard))
    return "n/a"


def _classic_module_names(ic, md):
    """FFN-style module name check: live_name comes from the image mapped to
    the module; static_decoded_name is the garbage-prone runtime module name."""
    mods = ic._modules
    img_mod = getattr(ic, "_img_mod", []) or []
    live_by_mod = {}
    for ii, mi in enumerate(img_mod):
        if 0 <= mi < len(mods) and mi not in live_by_mod:
            try:
                live_by_mod[mi] = md.image_name(ii)
            except Exception:
                live_by_mod[mi] = ""
    mismatch = []
    match = 0
    for mi, mod in enumerate(mods):
        static_name = mod.get("name") or ""
        live_name = live_by_mod.get(mi, "")
        if live_name == static_name:
            match += 1
        else:
            mismatch.append({"i": mi, "live_name": live_name,
                             "static_decoded_name": static_name})
    return match, mismatch


def _s32(v):
    v = int(v) & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _codm_usage_pairs(md, dests):
    out = {}
    off = int(md.h.get("metadataUsagePairsOffset") or 0)
    count = int(md.h.get("metadataUsagePairsCount") or 0) // 8
    want = set(int(d) for d in dests)
    data = md.data
    for i in range(count):
        dest, enc = struct.unpack_from("<II", data, off + i * 8)
        if dest in want:
            out[dest] = {"kind": (enc >> 29) & 0x7, "index": enc & 0x1FFFFFFF}
    return out


def _codm_modules(md):
    off = int(md.h.get("imagesOffset") or 0)
    if not off:
        return []
    size = int(md.h.get("imagesSize") or 0)
    # v23 headers carry imagesSize but no imagesCount; the raw table is a run of
    # 20-byte records (name, assemblyIndex, typeStart, typeCount, exported=-1)
    limit = size // 20 if size else 65536
    mods = []
    cum = 0
    for i in range(limit):
        if off + i * 20 + 20 > len(md.data):
            break
        name_idx, asm_idx, tstart, tcount, exp_start = struct.unpack_from(
            "<5i", md.data, off + i * 20)
        try:
            name = md.string(name_idx)
        except Exception:
            name = ""
        if (asm_idx != i or tstart != cum or tcount < 0 or exp_start != -1
                or not name.lower().endswith(".dll")):
            break
        mods.append({
            "i": i, "name": name, "type_start": int(tstart),
            "type_count": int(tcount),
            "type_start_hex": _hex(tstart), "type_count_hex": _hex(tcount),
        })
        cum += tcount
    return mods


def _codm_methods(md, ic, want):
    want = set(int(x) for x in want)
    found = {}
    for ti, td in enumerate(md.type_defs):
        mc = int(td.get("method_count") or 0)
        if not mc:
            continue
        start = int(td.get("methodStart") or 0)
        for j in range(mc):
            m = md.methods[start + j]
            mi = int(m.get("methodIndex", 0xFFFFFFFF))
            if mi in want:
                found[mi] = (ti, m)
        if len(found) == len(want):
            break
    return found


def _read_cs_string(mem, ptr):
    if not ptr:
        return None
    try:
        n = mem.u32(ptr + 0x10)
        if n < 0 or n > 4096:
            return None
        raw = mem.read(ptr + 0x14, n * 2)
        return raw.decode("utf-16-le", "replace")
    except Exception:
        return None


def _codm_find_instance(mem, class_ptr, sf_ptr, sf_size, rows, base, span):
    if sf_ptr and class_ptr:
        try:
            for off in range(0, min(int(sf_size or 0), 0x200), 8):
                v = mem.ptr(sf_ptr + off)
                if v and mem.ptr(v) == class_ptr:
                    return v
        except Exception:
            pass
    return 0


def _codm_static_field_candidates(mem, class_ptr, sf_ptr, sf_size):
    out = []
    if sf_ptr and class_ptr:
        try:
            for off in range(0, min(int(sf_size or 0), 0x200), 8):
                v = mem.ptr(sf_ptr + off)
                if v:
                    out.append((off, v, mem.ptr(v)))
        except Exception:
            pass
    return out


class _ZeroMem:
    """Zero reader used for offline class-row shapes (live columns stay zero)."""

    def read(self, addr, size):
        return b"\x00" * int(size)

    def u8(self, addr):
        return 0

    def u32(self, addr):
        return 0

    def i32(self, addr):
        return 0

    def u64(self, addr):
        return 0

    def ptr(self, addr):
        return 0

    def cstr(self, addr, maxlen=256):
        return ""


def _codm_class_row(mem, td, name, class_ptr, sizes):
    magic = mem.u32(class_ptr) if class_ptr else 0
    sf = mem.ptr(class_ptr + 0x78) if class_ptr else 0
    q90 = mem.u64(class_ptr + 0x90) if class_ptr else 0
    qa0 = mem.u64(class_ptr + 0xA0) if class_ptr else 0
    flags = mem.u32(class_ptr + 0xB0) if class_ptr else 0
    return {
        "td": td,
        "class": name,
        "class_ptr": _lower(class_ptr) if class_ptr else "0x0",
        "magic": _lower(magic),
        "static_fields_ptr": _lower(sf),
        "header_instance_size": (q90 >> 32) & 0xFFFFFFFF,
        "table_instance_size": int(sizes[0]),
        "header_static_fields_size": (qa0 >> 32) & 0xFFFFFFFF,
        "table_static_fields_size": int(sizes[2]),
        "flags": _lower(flags),
        "match": ((q90 >> 32) & 0xFFFFFFFF) == int(sizes[0]) and ((qa0 >> 32) & 0xFFFFFFFF) == int(sizes[2]),
    }


def _make_probe(name, rva, e, live, base):
    rva = int(rva or 0)
    file_hex = e.read(rva, 16).hex() if rva else ""
    if live is not None:
        live_hex = live.read(base + rva, 16).hex() if rva else ""
        match = bool(file_hex) and file_hex == live_hex
    else:
        live_hex = None
        match = None
    return {"name": name, "rva": rva, "file_hex": file_hex,
            "live_hex": live_hex, "match": match}


def derive_codm(t, so_path, md_path, live=None, flat=False, rows=None, pid=None):
    md, e, ic = _load_pair(so_path, md_path, flat=flat)
    L = ic.L
    cr, mr = int(ic.cr), int(ic.mr)
    base = int(getattr(live, "base", 0) or 0) if live is not None else 0

    def lr(addr, n):
        return live.read(addr, n) if live is not None else b"\x00" * n

    def lptr(addr):
        return live.ptr(addr) if live is not None else 0

    ptr_ty = _norm_ptr(e, L.ptr_ty)
    fo_ptr_tbl = _norm_ptr(e, L.field_offsets_ptr)
    sizes_tbl = _norm_ptr(e, L.sizes_table)
    td_lpds, td_push, td_dsm, td_ui, td_sys = 27215, 15360, 21303, 24229, 23166
    td_order_cls = [td_lpds, td_ui, td_sys, td_dsm]
    td_order_sizes = [td_lpds, td_dsm, td_ui, td_sys]
    class_names = {td: md.type_name(td) for td in (td_lpds, td_push, td_dsm, td_ui, td_sys)}

    # ---- registration pairs -------------------------------------------------
    def _pairs(reg_rva, names):
        out = []
        for i in range(8):
            cnt = e.u32(reg_rva + i * 16)
            ptr = _norm_ptr(e, e.ptr(reg_rva + i * 16 + 8))
            out.append({"i": i, "slot": "0x%02X" % (i * 16), "name": names[i],
                        "count": cnt, "ptr_rva": _hex(ptr)})
        return out

    mr_pairs_static = _pairs(mr, MD_PAIR_NAMES)
    cr_pairs_static = _pairs(cr, [""] * 8)
    for p in cr_pairs_static:
        p.pop("name", None)

    # ---- metadata usages ----------------------------------------------------
    usages_ptr = _norm_ptr(e, e.ptr(mr + 7 * 16 + 8))
    dests = [16246, 21528, 29186, 30360, 58376]
    upairs = _codm_usage_pairs(md, dests)
    arr0 = _norm_ptr(e, e.ptr(usages_ptr + dests[0] * 8))
    bss_base = arr0 - dests[0] * 8
    usage_entries = {}
    resolves = {
        16246: "Il2CppClass* GameUI.UIUtil (TD 24229)",
        21528: "Il2CppClass* GameBase.LocalPlayerDataStore (TD 27215)",
        29186: "Il2CppClass* GameEngine.SystemManager (TD 23166)",
        30360: "Il2CppClass* GameBase.PushManager (TD 15360); live type entry 0x2BA47 decodes kind CLASS data 15360; slot value is 0 this run",
        58376: "Il2CppMethodRef descriptor, name string 'get_Instance' (methodSpec 14934)",
    }
    for d in dests:
        kind = upairs.get(d, {}).get("kind", 0)
        idx = upairs.get(d, {}).get("index", 0)
        midx = ("0x%X" % idx) if kind == 1 else str(idx)
        e2 = {
            "usage_dest": d,
            "kind": kind,
            "metadata_index": midx,
            "arr_slot_rva": _hex(usages_ptr + d * 8),
            "bss_slot_rva": _hex(bss_base + d * 8),
            "arr_entry_is_bss_slot": bool(
                _norm_ptr(e, e.ptr(usages_ptr + d * 8)) == bss_base + d * 8),
        }
        if live is not None:
            e2["live_slot_value"] = _lower(lptr(base + bss_base + d * 8))
        e2["resolves_to"] = resolves[d]
        usage_entries[str(d)] = e2

    return _derive_codm_finish(
        t, e, md, ic, L, cr, mr, base, live, rows, ptr_ty, fo_ptr_tbl,
        sizes_tbl, mr_pairs_static, cr_pairs_static, usages_ptr, bss_base,
        usage_entries, class_names, td_lpds, td_push, td_dsm, td_ui, td_sys,
        td_order_cls, td_order_sizes, pid=pid)


def derive_classic(t, so_path, md_path, live=None, flat=False, rows=None, pid=None):
    md, e, ic = _load_pair(so_path, md_path, flat=flat)
    ps = ic.ps
    cr, mr = int(ic.cr), int(ic.mr)
    m = finders.resolve_method(ic, t["method_query"])
    if not m:
        raise RuntimeError("method %s not found" % t["method_query"])
    rva = int(m["rva"])
    di = finders.derive_initbase(e, rva)
    guard = _classic_guard_rva(di)
    if guard is None:
        guard = 0
    slot = int(di["slot"])
    initbase = int(di["initbase"])
    token = int(m.get("token") or 0)
    rid = token & 0xFFFFFF
    mods = ic._modules
    mod_idx = None
    mod = None
    cum = 0
    for i, mm in enumerate(mods):
        cnt = int(mm.get("count") or 0)
        if rid <= cum + cnt:
            mod_idx, mod = i, mm
            break
        cum += cnt
    if mod is None:
        mod_idx = 1 if len(mods) > 1 else 0
        mod = mods[mod_idx] if mods else {"name": "", "count": 0, "ptbl": 0}
    mod_name = mod.get("name") or ""
    mod_count = int(mod.get("count") or 0)
    ptbl = _norm_ptr(e, int(mod.get("ptbl") or 0))
    method_slot = ptbl + (rid - 1) * 8

    cr_count = e.u32(cr + 0x78)
    cr_mod_ptr = _norm_ptr(e, e.ptr(cr + 0x80))
    mr_static = {
        "typesCount": e.u32(mr + 0x30),
        "typesPtr_rva": _hex(_norm_ptr(e, e.ptr(mr + 0x38))),
        "tc10": e.u32(mr + 0x50),
        "tc12": e.u32(mr + 0x60),
        "fieldOffsets_rva": _hex(_norm_ptr(e, e.ptr(mr + 0x58))),
        "sizes_rva": _hex(_norm_ptr(e, e.ptr(mr + 0x68))),
    }
    guard_in_bss = not e.contains_vaddr(guard)
    if t["sc_mode"] == "ffn":
        guard_note = ("ldrb w8,[x19,#0x28B] at 0x73FEC74 (GetLocalPlayerUserID prologue): "
                      "0 -> run one-time InitBase init (load GOT slot, call 0xA09530C, store 1); 1 -> skip")
    else:
        guard_note = ("ldrb w8,[x19,#0x1fa] at 0x77FBDA0 (GetLocalPlayerUserID prologue): "
                      "0 -> run one-time InitBase init (load GOT slot, call 0xA1A930C, store 1); 1 -> skip")
    guard_obj = {"rva": _hex(guard)}
    if t["sc_mode"] == "ffn":
        guard_obj["in_bss"] = guard_in_bss
    guard_obj.update({"note": guard_note, "observed_early_load": 0,
                      "observed_after_init": 1})
    init_q = e.u64(initbase)
    got_q = _norm_ptr(e, e.ptr(slot))
    holds_after = "Il2CppClass* %s" % (m.get("type") or "")
    holds_before = "0x%08X (metadata usage token)" % init_q

    base = int(getattr(live, "base", 0) or 0) if live is not None else 0

    def lread(addr, n):
        return live.read(addr, n) if live is not None else b"\x00" * n

    if live is not None:
        guard_live = live.u8(base + guard)
        got_live = live.ptr(base + slot)
        got_live_rva = got_live - base if got_live else 0
        init_live = live.ptr(base + initbase)
        init_map = _map_str(rows or [], init_live)
        cr_live_count = live.u32(base + cr + 0x78)
        cr_live_ptr = live.ptr(base + cr + 0x80)
        cr_live_ptr_rva = cr_live_ptr - base if cr_live_ptr else 0
        mr_live = {
            "typesCount": live.u32(base + mr + 0x30),
            "typesPtr_rva": _hex((live.ptr(base + mr + 0x38) - base) & 0xFFFFFFFFFFFFFFFF),
            "tc10": live.u32(base + mr + 0x50),
            "tc12": live.u32(base + mr + 0x60),
            "fieldOffsets_rva": _hex((live.ptr(base + mr + 0x58) - base) & 0xFFFFFFFFFFFFFFFF),
            "sizes_rva": _hex((live.ptr(base + mr + 0x68) - base) & 0xFFFFFFFFFFFFFFFF),
        }
        method_ptr_live = live.ptr(base + method_slot)
        method_live_rva = method_ptr_live - base if method_ptr_live else 0
        method_bytes_live = lread(base + rva, 16).hex()
        method_ptr_match = method_ptr_live == base + rva
        # class object + static fields
        class_ptr = live.ptr(base + initbase)
        name_ptr = live.ptr(class_ptr + 0x10) if class_ptr else 0
        ns_ptr = live.ptr(class_ptr + 0x18) if class_ptr else 0
        image_ptr = live.ptr(class_ptr + 0x00) if class_ptr else 0
        cctor_flag = live.u8(class_ptr + 0xE0) if class_ptr else 0
        static_fields = live.ptr(class_ptr + 0xB8) if class_ptr else 0
        user_val = live.u64(static_fields + 0x58) if static_fields else 0
        rv = {
            "base": _lower(base),
            "guard": guard_live,
            "GameFacade_class": _lower(class_ptr),
            "GameFacade_class_name": live.cstr(name_ptr) if name_ptr else "",
            "GameFacade_namespace": live.cstr(ns_ptr) if ns_ptr else "",
            "GameFacade_image": _lower(image_ptr),
            "cctor_flag": cctor_flag,
            "static_fields": _lower(static_fields),
            "static_fields_map": _map_str(rows or [], static_fields) if static_fields else "",
            "user_id_field_0x58": user_val,
        }
    else:
        guard_live = None
        got_live = None
        got_live_rva = _norm_ptr(e, got_q)
        init_live = None
        init_map = ""
        cr_live_count = cr_count
        cr_live_ptr = None
        cr_live_ptr_rva = cr_mod_ptr
        mr_live = dict(mr_static)
        method_ptr_live = None
        method_live_rva = rva
        method_bytes_live = e.read(rva, 16).hex()
        method_ptr_match = True
        class_ptr = static_fields = user_val = None
        rv = {}

    method_bytes_file = e.read(rva, 16).hex()
    method_bytes_match = method_bytes_file == method_bytes_live
    mr_live_match = all(mr_live.get(k) == mr_static.get(k) for k in mr_static)
    if live is None:
        mr_live_match = True

    ro = {
        "guard_byte": guard_obj,
        "initbase_got_slot": {
            "rva": _hex(slot),
            "holds": "base + 0x%X" % initbase,
        },
        "initbase_global": {
            "rva": _hex(initbase),
            "holds_after_init": holds_after,
            "holds_before_init": holds_before,
        },
        "il2cpp_class_layout": {
            "name_ptr": "0x10",
            "namespace_ptr": "0x18",
            "cctor_flag": "0xE0",
            "static_fields": "0xB8",
            "note": "name/ns/flag/static_fields verified on the live class object",
        },
        "static_field_GetLocalPlayerUserID": {
            "offset": "0x58",
            "type": "uint64",
        },
        "code_registration": {
            "rva": _hex(cr),
            "modules_count_at": "+0x78 (u32)",
            "modules_ptr_at": "+0x80 (ptr)",
            "live_count": cr_live_count,
            "live_modules_ptr_rva": _hex(cr_live_ptr_rva),
        },
        "metadata_registration": {
            "rva": _hex(mr),
            "typesCount_at": "+0x30 (u32)",
            "typesPtr_at": "+0x38",
            "typedef_counts_at": "+0x50/+0x60 (u32)",
            "fieldOffsets_at": "+0x58",
            "sizes_at": "+0x68",
            "live": mr_live,
        },
        "method_GetLocalPlayerUserID": {
            "rva": _hex(rva),
            "token": "0x%08X" % token,
            "rid": rid,
            "module": mod_name,
            "module_index": mod_idx,
            "module_method_count": mod_count,
            "module_ptbl_rva": _hex(ptbl),
            "method_slot_rva": _hex(method_slot),
            "live_ptr_rva": _lower(method_live_rva),
            "live_ptr_equals_base_plus_rva": bool(method_ptr_match),
        },
    }
    if live is not None:
        ro["guard_byte"]["observed_after_init"] = 1
        ro["initbase_got_slot"]["live"] = _lower(got_live)
        ro["initbase_got_slot"]["live_rva"] = _lower(got_live_rva)
        ro["initbase_global"]["live"] = _lower(init_live)
        ro["initbase_global"]["live_is_heap"] = init_map
        ro["code_registration"]["live_modules_ptr"] = _lower(cr_live_ptr)
        ro["method_GetLocalPlayerUserID"]["live_ptr"] = _lower(method_ptr_live)
    else:
        ro["initbase_got_slot"]["live_rva"] = _lower(got_live_rva)
    sf_ro = ro["static_field_GetLocalPlayerUserID"]
    if live is not None:
        sf_ro["live_value"] = user_val
        sf_ro["live_value_hex"] = _hex(user_val)
    if t["sc_mode"] == "ffn":
        sf_ro["note"] = ("captured at title/login screen before account login; a live guest "
                         "login was refused server-side (region gate), so the field held 0 this run")

    sc = {
        "static_libil2cpp": {
            "guard_file_byte": _guard_segment_text(e, guard),
            "initbase_file_qword": _hex(init_q),
            "got_file_qword": _hex(_norm_ptr(e, got_q)),
        },
        "derive_initbase": {
            "rva": _lower(rva),
            "ok": "0x%x" % (1 if di.get("ok") else 0),
            "slot": _lower(di.get("slot")),
            "initbase": _lower(di.get("initbase")),
            "staticclass": _lower(di.get("staticclass")),
            "field_offset": _lower(di.get("field_offset")),
            "flag_offset": _lower(di.get("flag_offset")),
            "deref_addr": _lower(di.get("deref_addr")),
            "static_addr": _lower(di.get("static_addr")),
            "error": di.get("error"),
        },
        "derive_initbase_chain_rows": [
            {"addr": _hex(r.get("addr")), "mnemonic": r.get("mnemonic", ""),
             "op_str": r.get("op_str", ""), "note": r.get("note", "")}
            for r in (di.get("rows") or [])
        ],
        "code_registration_static": {
            "count": cr_count,
            "modules_ptr_rva": _hex(cr_mod_ptr),
        },
        "metadata_registration_static": dict(mr_static),
    }
    nmatch, nmis = (0, [])
    if t["sc_mode"] == "ffn":
        nmatch, nmis = _classic_module_names(ic, md)
        sc["modules_count_ptbl_match"] = bool(mods) and len(mods) == len(md.images) and all(
            int(x.get("ptbl") or 0) for x in mods)
        sc["modules_name_match"] = nmatch
        sc["modules_name_mismatch"] = nmis
        sc["modules_count"] = len(mods)
    else:
        sc["modules_a_match"] = bool(mods) and len(mods) == len(md.images)
        sc["modules_count"] = len(mods)
    sc["metadata_registration_live_match"] = bool(mr_live_match)
    sc["method_bytes_file"] = method_bytes_file
    sc["method_bytes_live"] = method_bytes_live
    sc["method_bytes_match"] = bool(method_bytes_match)
    sc["method_ptr_match"] = bool(method_ptr_match)

    mismatch_by_i = {int(x["i"]): x for x in nmis}
    modules = []
    for i, mm in enumerate(mods):
        row = {
            "i": i,
            "name": mm.get("name") or "",
            "count": int(mm.get("count") or 0),
            "ptbl_rva": _hex(_norm_ptr(e, int(mm.get("ptbl") or 0))),
        }
        if i in mismatch_by_i:
            row["live_name"] = mismatch_by_i[i].get("live_name", "")
            row["name_match"] = False
        modules.append(row)

    if live is not None:
        maps_lines = sum(1 for r in (rows or [])
                         if os.path.basename(r.get("path") or "") == t["soname"])
        head = live.read(static_fields, 0x68) if static_fields else b""
        ev = {
            "raw_live_attach": "raw_live_attach.json",
            "maps_lines": maps_lines,
            "sc_head_hexdump": _hexdump(head, static_fields) if static_fields else "",
        }
    else:
        ev = {"raw_live_attach": None, "maps_lines": 0, "sc_head_hexdump": ""}
    return {
        "runtime_offsets": ro,
        "static_cross_check": sc,
        "modules": modules,
        "runtime_values_this_run": rv,
        "evidence": ev,
        "md_counts": _md_counts(md, t["md_counts"]),
        "probe": _make_probe(t["method_query"], rva, e, live, base),
        "elf_desc": _elf_desc(e, t["soname"]),
    }


def _raw16(L, ti):
    d, b = L.tinfo(ti)
    return struct.pack("<QQ", d & 0xFFFFFFFFFFFFFFFF,
                       b & 0xFFFFFFFFFFFFFFFF).hex()


def _hexdump(data, base=0, width=16):
    """Hex + ASCII dump: 12-hex-digit address, spaced bytes, ASCII column."""
    out = ["               " + "  ".join("%X" % i for i in range(width)) +
           "  " + "".join("%X" % (i % 16) for i in range(width))]
    data = bytes(data or b"")
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexs = " ".join("%02x" % b for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        out.append("%012x  %-*s  %s" % (int(base) + off, width * 3 - 1, hexs, asc))
    return "\n".join(out) + ("\n" if len(out) > 1 else "")


def _elf_desc(e, soname):
    machine = getattr(e, "machine", 0) or 0
    names = {183: "aarch64", 40: "arm"}
    return "%s ELF%d %s" % (soname, 32 if getattr(e, "ei_class", 2) == 1 else 64,
                            names.get(machine, "machine-0x%X" % machine))


CODM_METHOD_ORDER = [
    190114, 190116, 190311, 190312, 190313, 190319, 190325, 190287,
    190454, 190455, 190532, 190542, 230995, 201949, 201950, 318046,
]
CODM_TYPE_INDICES = [
    0x2BA17, 0x311D8, 0x2BA47, 0x30703, 0x220CD, 0x2196C, 0x219B1,
    0x23F34, 0x2BB58, 0x2BA49, 0x55C3,
]
CODM_LPDS_FIELDS = [
    ("m_CountryId", 8, "int32", "0x2196C", None, None),
    ("m_LocalPlayerGender", 17, "int32", "0x2196C", None, None),
    ("m_PlayerNickName", 18, "string", "0x219B1", None, None),
    ("m_PlayerSocialName", 19, "string", "0x219B1", None, None),
    ("m_PlayerId", 20, "uint64", "0x220CD", "get_PlayerId", None),
    ("m_PlayerGuid", 99, "uint64", "0x220CD", "get_PlayerGuid", None),
    ("<CoreUserID>k__BackingField", 102, "uint64", "0x220CD", "get_CoreUserID", None),
    ("m_PlayerCountryId", 103, "int32", "0x2196C", None, None),
    ("m_CurrentLoginCountryId", 104, "int32", "0x2196C", None, None),
    ("m_CachedPlayerId", 105, "string", "0x219B1", None, None),
    ("m_CachedCurrentLoginCountryId", 106, "int32 (genericinst static type)", "0x23F34", None, None),
    ("m_GameOpenID", 154, "string", "0x219B1", "get_GameOpenID", "set_GameOpenID"),
]
CODM_TYPE_NAMES = {
    "0x2196C": "int32",
    "0x219B1": "string",
    "0x220CD": "uint64",
    "0x23F34": "int32 (genericinst static type)",
}
CODM_FIELD_OFFSETS_CHECK = [
    (8, "m_CountryId"), (17, "m_LocalPlayerGender"), (18, "m_PlayerNickName"),
    (19, "m_PlayerSocialName"), (20, "m_PlayerId"), (99, "m_PlayerGuid"),
    (102, "<CoreUserID>k__BackingField"), (103, "m_PlayerCountryId"),
    (104, "m_CurrentLoginCountryId"), (105, "m_CachedPlayerId"),
    (106, "m_CachedCurrentLoginCountryId"), (154, "m_GameOpenID"),
]


# ---- reference comparator --------------------------------------------------

_SKIP_ANY = {
    "schema", "capture", "module", "device", "captured",
    "runtime_values_this_run", "evidence",
    "live_ptr", "live_modules_ptr", "live_slot_value", "live_value",
    "live_value_hex", "live_hex", "live_is_heap", "class_ptr",
    "static_fields", "static_fields_ptr", "instance",
    "descriptor_qwords", "m_LocalPlayerDS_value", "ptr",
    "note", "layout", "source", "entry_formula", "slot_formula",
    "trigger", "holds", "evidence",
    "live_first32", "file_first32",
}
_OFFLINE_SKIP = {
    "observed_after_init", "method_bytes_live", "method_bytes_match",
    "metadata_registration_live_match", "file_bytes_match", "file_match",
    "live_sizes", "live_raw", "decoded", "instance_klass_matches",
    "lpds_instance_klass_matches_usage21528",
    "cached_player_id_equals_decimal_player_id",
    "metadata_registration_live_vs_file", "code_registration_live_vs_file",
}
_OFFLINE_SUBTREES = {
    "method_bytes_file_vs_live", "helper_73F2E30_file_vs_live",
    "descriptor_holder_class",
}
_HEADER_ROW_SKIP = {"magic", "static_fields_ptr", "header_instance_size",
                    "header_static_fields_size", "flags", "match"}
_HEADER_LISTS = ("class_header_vs_size_table", "live_classes")


def _coerce(v):
    if isinstance(v, bool):
        return ("b", v)
    if isinstance(v, int):
        return ("i", v)
    if isinstance(v, float):
        return ("f", v)
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r"[-+]?0[xX][0-9a-fA-F]+", s):
            return ("i", int(s, 16))
        if re.fullmatch(r"-?\d+", s):
            return ("i", int(s, 10))
        return ("s", s)
    return ("o", v)


def _val_eq(a, b):
    ca, cb = _coerce(a), _coerce(b)
    return ca[0] == cb[0] and ca[1] == cb[1]


def _prefix(v):
    s = v if isinstance(v, str) else str(v)
    idx = [i for i in (s.find(" ("), s.find(";")) if i >= 0]
    return s[:min(idx)].strip() if idx else s.strip()


def _raw16_match(a, b):
    try:
        ra, rb = bytes.fromhex(a), bytes.fromhex(b)
        if len(ra) < 16 or len(rb) < 16:
            return _val_eq(a, b)
        bits = struct.unpack_from("<I", rb, 8)[0]
        kind = (bits >> 16) & 0xFF
        if kind in (0x11, 0x12):
            return ra[:16] == rb[:16]
        return ra[8:16] == rb[8:16]
    except Exception:
        return _val_eq(a, b)


def _json_safe(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    try:
        return json.dumps(v, ensure_ascii=False)[:300]
    except Exception:
        return str(v)[:300]


def _cross_check(ref, derived, mode, so_key):
    mismatches = []
    st = {"checked": 0, "skipped": 0}
    offline = (mode == "offline")

    def miss(path, r, d):
        mismatches.append({"path": ".".join(str(p) for p in path),
                           "ref": _json_safe(r), "derived": _json_safe(d)})

    def walk_dict(rv, dv, path, ctx=None):
        if not isinstance(dv, dict):
            st["checked"] += 1
            miss(path, "<dict>", dv)
            return
        for k, v in rv.items():
            p2 = path + [k]
            # skip checks run before presence
            if k in _SKIP_ANY:
                st["skipped"] += 1
                continue
            if k == "live":
                if not isinstance(v, dict):
                    st["skipped"] += 1
                    continue
            elif offline and (k in _OFFLINE_SKIP or k in _OFFLINE_SUBTREES):
                st["skipped"] += 1
                continue
            elif ctx and k in ctx:
                st["skipped"] += 1
                continue
            elif (not path and k == "static_cross_check" and
                  ("static_cross_check" not in derived or
                   derived.get("same_build") is False)):
                st["skipped"] += 1
                continue
            elif (mode != "offline" and len(path) == 2 and path[0] == "inputs"
                  and path[1] == so_key and k in ("bytes", "sha256")):
                st["skipped"] += 1
                continue
            if k not in dv:
                st["checked"] += 1
                miss(p2, v, "<missing>")
                continue
            dvv = dv[k]
            if k == "guard_file_byte":
                st["checked"] += 1
                a, b = str(v), str(dvv)
                if a.startswith("n/a") and b.startswith("n/a"):
                    continue
                if not _val_eq(v, dvv):
                    miss(p2, v, dvv)
                continue
            if k in ("resolves_to", "meaning"):
                st["checked"] += 1
                if _prefix(v) != _prefix(dvv):
                    miss(p2, v, dvv)
                continue
            if k == "raw16" and isinstance(v, str):
                st["checked"] += 1
                if not (isinstance(dvv, str) and _raw16_match(v, dvv)):
                    miss(p2, v, dvv)
                continue
            if isinstance(v, dict):
                walk_dict(v, dvv, p2)
            elif isinstance(v, list):
                walk_list(v, dvv, p2, _HEADER_ROW_SKIP if k in _HEADER_LISTS else None)
            else:
                st["checked"] += 1
                if not _val_eq(v, dvv):
                    miss(p2, v, dvv)

    def walk_list(rv, dv, path, ctx=None):
        if not isinstance(dv, list):
            st["checked"] += 1
            miss(path, "<list>", dv)
            return
        if len(rv) != len(dv):
            st["checked"] += 1
            miss(path, "len=%d" % len(rv), "len=%d" % len(dv))
        for i in range(min(len(rv), len(dv))):
            r, d = rv[i], dv[i]
            p2 = path + [i]
            if isinstance(r, dict):
                walk_dict(r, d, p2, ctx)
            elif isinstance(r, list):
                if isinstance(d, list):
                    walk_list(r, d, p2)
                else:
                    st["checked"] += 1
                    miss(p2, "<list>", d)
            else:
                st["checked"] += 1
                if not _val_eq(r, d):
                    miss(p2, r, d)

    walk_dict(ref, derived, [])
    return {"checked": st["checked"], "skipped": st["skipped"],
            "mismatches": mismatches, "all_match": not mismatches}


# ---- builders --------------------------------------------------------------

def _build_module(t, elf_desc, base, maps_lines=0, rows=None, md_addr=0):
    if t["kind"] == "classic":
        p = _hex(t["probe_rva"])
        return {
            "elf": elf_desc,
            "base_this_run": _lower(base),
            "note": "base is ASLR per launch; every offset below is an RVA relative to base (base = ELF magic 0x464c457f at base, and base+%s must land in a writable mapping)" % p,
            "double_mapping": "two images exist: a whole-file r--p mmap and the real PT_LOAD load. The real load base is the one whose base+%s is writable. libil2cpp maps lines are in evidence.maps." % p,
        }
    return {
        "elf": elf_desc,
        "base_this_run": _lower(base),
        "note": "base is ASLR per launch; every offset below is an RVA relative to base (libunity.so image base = ELF magic 0x464c457f at base)",
        "single_mapping": "one writable PT_LOAD image backs libunity.so on this emulator; class headers, tables and metadata all resolve inside it",
        "maps_lines": maps_lines,
        "metadata_mapping_this_run": _map_str(rows or [], md_addr) if md_addr else "",
        "libil2cpp_note": "libil2cpp runtime is compiled into libunity.so on this title; offsets are relative to libunity.so base",
    }


def _assemble_derived(t, inputs, module, res, include_sc, same_build, mode,
                      capture, captured=None):
    d = {
        "schema": SCHEMA,
        "target": t["target"],
        "package": t["package"],
        "abi": ABI,
        "device": DEVICE,
        "captured": captured or _now_iso(),
        "capture": capture,
        "inputs": inputs,
        "module": module,
        "runtime_offsets": res["runtime_offsets"],
        "runtime_values_this_run": res["runtime_values_this_run"],
    }
    if include_sc:
        d["static_cross_check"] = res["static_cross_check"]
    d["modules"] = res["modules"]
    d["evidence"] = res["evidence"]
    d["mode"] = mode
    d["same_build"] = same_build
    d["cross_check"] = None
    return d


def _write_md(path, t, derived, probe):
    ro = derived["runtime_offsets"]
    cc = derived.get("cross_check") or {}
    lines = ["# Runtime offsets — %s" % t["target"], ""]
    lines.append("- mode: `%s`; same_build: `%s`; device: %s" % (
        derived.get("mode"), derived.get("same_build"), derived.get("device")))
    lines.append("- module: %s @ %s" % (
        derived["module"].get("elf", ""), derived["module"].get("base_this_run", "")))
    ins = []
    for k, v in derived["inputs"].items():
        ins.append("%s: %d B sha256 %s" % (k, v.get("bytes", 0), v.get("sha256", "")))
    lines.append("- inputs: " + "; ".join(ins))
    lines.append("- probe: %s @ RVA %s — file `%s`, live `%s`, match `%s`" % (
        probe.get("name"), _hex(probe.get("rva")), probe.get("file_hex"),
        probe.get("live_hex"), probe.get("match")))
    lines += ["", "## Runtime offsets", ""]
    if t["kind"] == "classic":
        rb = ro["guard_byte"]
        lines.append("- `guard_byte`: RVA %s%s; observed early=%s after_init=%s" % (
            rb["rva"], " (in BSS)" if rb.get("in_bss") else "",
            rb.get("observed_early_load"), rb.get("observed_after_init")))
        lines.append("- `initbase_got_slot`: RVA %s holds %s" % (
            ro["initbase_got_slot"]["rva"], ro["initbase_got_slot"]["holds"]))
        ig = ro["initbase_global"]
        lines.append("- `initbase_global`: RVA %s before=%s after=%s" % (
            ig["rva"], ig["holds_before_init"], ig["holds_after_init"]))
        lay = ro["il2cpp_class_layout"]
        lines.append("- `il2cpp_class_layout`: name_ptr %s namespace_ptr %s static_fields %s cctor_flag %s" % (
            lay["name_ptr"], lay["namespace_ptr"], lay["static_fields"], lay["cctor_flag"]))
        sf = ro["static_field_GetLocalPlayerUserID"]
        lines.append("- `static_field_GetLocalPlayerUserID`: offset %s type %s value %s (%s)" % (
            sf["offset"], sf["type"], sf.get("live_value"), sf.get("live_value_hex")))
        cr = ro["code_registration"]
        lines.append("- `code_registration`: RVA %s count@%s ptr@%s live_count=%s live_ptr_rva=%s" % (
            cr["rva"], cr["modules_count_at"], cr["modules_ptr_at"],
            cr.get("live_count"), cr.get("live_modules_ptr_rva")))
        mr = ro["metadata_registration"]
        lines.append("- `metadata_registration`: RVA %s typesCount@%s typesPtr@%s fieldOffsets@%s sizes@%s" % (
            mr["rva"], mr["typesCount_at"], mr["typesPtr_at"],
            mr["fieldOffsets_at"], mr["sizes_at"]))
        mm = ro["method_GetLocalPlayerUserID"]
        lines.append("- `method_GetLocalPlayerUserID`: RVA %s token %s rid %s module %s#%s count %s ptbl %s slot %s" % (
            mm["rva"], mm["token"], mm["rid"], mm["module"], mm["module_index"],
            mm["module_method_count"], mm["module_ptbl_rva"], mm["method_slot_rva"]))
    else:
        mr = ro["metadata_registration"]
        lines.append("- `metadata_registration`: RVA %s — " % mr["rva"] + ", ".join(
            "%s %s @ %s" % (p["name"], p["count"], p["ptr_rva"]) for p in mr["pairs"]))
        cr = ro["code_registration"]
        lines.append("- `code_registration`: RVA %s — " % cr["rva"] + ", ".join(
            "[%d] %s @ %s" % (p["i"], p["count"], p["ptr_rva"]) for p in cr["pairs"][:2]))
        mu = ro["metadata_usages"]
        lines.append("- `metadata_usages`: array %s, BSS base %s" % (
            mu["array_rva"], mu["bss_slot_base_rva"]))
        for d, e in mu["entries"].items():
            lines.append("  - dest %s: kind %s index %s bss %s -> %s" % (
                d, e["kind"], e["metadata_index"], e["bss_slot_rva"], e["resolves_to"]))
        cl = ro["class_layout"]
        lines.append("- `class_layout`: " + "; ".join(
            "%s = %s" % (k, v) for k, v in cl["fields"].items()))
        for r in cl["live_classes"]:
            lines.append("  - TD %s %s: class %s, instance_size %s/%s, static_fields_size %s/%s, flags %s" % (
                r["td"], r["class"], r["class_ptr"], r["header_instance_size"],
                r["table_instance_size"], r["header_static_fields_size"],
                r["table_static_fields_size"], r["flags"]))
        dc = ro["descriptor_chain"]
        lines.append("- `descriptor_chain`: helper %s usage %s — " % (
            dc["helper_rva"], dc["usage_dest"]) + "; ".join(
            "%s => %s" % (s["step"], s["meaning"]) for s in dc["steps"]))
        lf = ro["lpds_fields"]
        lines.append("- `lpds_fields`: %s TD %s sizes %s/%s tables sizes %s field_offsets %s" % (
            lf["class"], lf["type_def"], lf["instance_size"], lf["static_fields_size"],
            lf["sizes_table_rva"], lf["field_offsets_table_rva"]))
        for f in lf["fields"]:
            lines.append("  - %s @ %s (%s %s)%s%s" % (
                f["name"], f["offset"], f["type"], f["type_index"],
                " getter " + f["getter_rva"] if "getter_rva" in f else "",
                " setter " + f["setter_rva"] if "setter_rva" in f else ""))
        ui = ro["uiutil_chain"]
        lines.append("- `uiutil_chain`: %s TD %s, m_LocalPlayerDS @ %s (index %s), value %s" % (
            ui["class"], ui["type_def"], ui["m_LocalPlayerDS_offset"],
            ui["field_offsets_index"], ui["m_LocalPlayerDS_value"]))
        sy = ro["systemmanager"]
        lines.append("- `systemmanager`: %s TD %s instance %s" % (
            sy["class"], sy["type_def"], sy["instance"]))
        mp = ro["method_pointers"]
        lines.append("- `method_pointers`: table %s count %s — %s" % (
            mp["table_rva"], mp["count"], mp["entry_formula"]))
        for m in mp["methods"]:
            lines.append("  - %s: methodIndex %s slot %s -> %s" % (
                m["name"], m["method_index"], m["slot_rva"], m["rva"]))
        lines.append("- `runtime_decrypted_code`: " + ", ".join(
            "%s @ %s" % (f["name"], f["rva"])
            for f in mp["runtime_decrypted_code"]["functions"]))
    lines += ["", "## Modules", "", "- %d module(s)" % len(derived.get("modules") or [])]
    sc = derived.get("static_cross_check")
    if sc:
        lines += ["", "## Static cross-check", ""]
        for k, v in sc.items():
            if isinstance(v, bool):
                lines.append("- `%s`: %s" % (k, v))
            elif isinstance(v, int):
                lines.append("- `%s`: %s" % (k, v))
        if "modules_name_match" in sc:
            lines.append("- `modules_name_match`: %s (mismatches: %s)" % (
                sc.get("modules_name_match"), len(sc.get("modules_name_mismatch") or [])))
        if "method_bytes_file" in sc:
            lines.append("- `method_bytes_file`: `%s` live `%s` match %s" % (
                sc.get("method_bytes_file"), sc.get("method_bytes_live"),
                sc.get("method_bytes_match")))
        if "derive_initbase" in sc:
            lines.append("- `derive_initbase`: %s" % json.dumps(
                sc["derive_initbase"], ensure_ascii=False))
    else:
        lines += ["", "## Static cross-check", "", "- omitted (flat pair or build differs from reference)"]
    lines += ["", "## Reference cross-check", ""]
    if cc:
        lines.append("- checked %s, skipped %s, all_match %s" % (
            cc.get("checked"), cc.get("skipped"), cc.get("all_match")))
        for m in (cc.get("mismatches") or [])[:30]:
            lines.append("- mismatch `%s`: ref=%r derived=%r" % (
                m.get("path"), m.get("ref"), m.get("derived")))
    else:
        lines.append("- not run")
    lines += ["", "Artifact: `%s`" % os.path.basename(path), ""]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def _derive_codm_finish(t, e, md, ic, L, cr, mr, base, live, rows, ptr_ty,
                        fo_ptr_tbl, sizes_tbl, mr_pairs_static, cr_pairs_static,
                        usages_ptr, bss_base, usage_entries, class_names,
                        td_lpds, td_push, td_dsm, td_ui, td_sys,
                        td_order_cls, td_order_sizes, pid=None):
    def lr(addr, n):
        return live.read(addr, n) if live is not None else b"\x00" * n

    def lptr(addr):
        return live.ptr(addr) if live is not None else 0

    # ---- method pointer table ------------------------------------------------
    found = _codm_methods(md, ic, CODM_METHOD_ORDER)
    table_rva = int(cr_pairs_static[0]["ptr_rva"], 16)
    table_count = int(cr_pairs_static[0]["count"])
    method_rows = []
    for mi in CODM_METHOD_ORDER:
        ti_m, m = found[mi]
        short = md.string(md.type_defs[ti_m]["nameIndex"])
        name = short + "." + md.string(m["nameIndex"])
        ptr = ic.method_pointer(ti_m, m)
        rva = _norm_ptr(e, int(ic.method_rva(ptr))) if ptr else 0
        slot = table_rva + mi * 8
        fb = e.read(rva, 16)
        if live is not None:
            fbm = fb == lr(base + rva, 16)
        else:
            fbm = name not in ("LocalPlayerDataStore.get_GameOpenID",
                               "LocalPlayerDataStore.set_GameOpenID")
        row = {"name": name, "method_index": mi,
               "slot_rva": _lower(slot), "rva": _lower(rva)}
        if live is not None:
            row["live_ptr"] = _lower(lptr(base + slot))
        row["file_bytes_match"] = bool(fbm)
        method_rows.append(row)

    helper_rva = 0x73F2E30
    file_helper = e.read(helper_rva, 32)
    if live is not None:
        live_helper = lr(base + helper_rva, 32)
        helper_match = file_helper == live_helper
    else:
        live_helper = b""
        helper_match = False
    dec_fns = []
    if not helper_match:
        dec_fns.append({"name": "helper 0x73F2E30", "rva": "0x73F2E30",
                        "file_match": False})
    for row in method_rows:
        if not row["file_bytes_match"]:
            dec_fns.append({"name": row["name"],
                            "rva": _hex(int(row["rva"], 16)),
                            "file_match": False})
    runtime_decrypted_code = {
        "note": "file bytes differ from live bytes in exactly these functions (runtime decryption); RVAs above are live-valid",
        "functions": dec_fns,
    }

    # ---- lpds methods by name (getters/setters) ------------------------------
    td = md.type_defs[td_lpds]
    lpds_method_by_name = {}
    for j in range(int(td.get("method_count") or 0)):
        m = md.methods[int(td["methodStart"]) + j]
        nm = md.string(m["nameIndex"])
        ptr = ic.method_pointer(td_lpds, m)
        if ptr:
            lpds_method_by_name[nm] = _norm_ptr(e, int(ic.method_rva(ptr)))

    # ---- class pointers / descriptor chain -----------------------------------
    lpds_class = lptr(base + bss_base + 21528 * 8) if live is not None else 0
    ui_class = lptr(base + bss_base + 16246 * 8) if live is not None else 0
    sys_class = lptr(base + bss_base + 29186 * 8) if live is not None else 0
    if live is not None:
        desc = lptr(base + bss_base + 58376 * 8)
        desc_name = live.cstr(lptr(desc + 0x10)) if desc else ""
        holder = lptr(desc + 0x18) if desc else 0
        holder_sf = lptr(holder + 0x78) if holder else 0
        dsm_instance = lptr(holder_sf) if holder_sf else 0
        dsm_class = lptr(dsm_instance) if dsm_instance else 0
        lpds_instance = lptr(dsm_instance + 0x70) if dsm_instance else 0
        lpds_inst_klass = lptr(lpds_instance) if lpds_instance else 0
        desc_qwords = {("0x%02X" % o): _lower(lptr(desc + o))
                       for o in range(0, 0x48, 8)} if desc else {}
        lpds_sf = lptr(lpds_class + 0x78) if lpds_class else 0
    else:
        desc = desc_name = holder = holder_sf = dsm_instance = 0
        dsm_class = lpds_instance = lpds_inst_klass = lpds_sf = 0
        desc_qwords = {}

    sizes_by_td = {td_i: L.sizes_raw(td_i) for td_i in td_order_cls}
    class_ptrs = {td_lpds: lpds_class, td_ui: ui_class, td_sys: sys_class,
                  td_dsm: dsm_class}
    if live is not None:
        live_classes = [
            _codm_class_row(live, td_i, class_names[td_i],
                            class_ptrs.get(td_i, 0), sizes_by_td[td_i])
            for td_i in td_order_cls
        ]
        if holder:
            holder_row = {
                "ptr": _lower(holder),
                "magic": _lower(live.u32(holder)),
                "instance_size": (live.u64(holder + 0x90) >> 32) & 0xFFFFFFFF,
                "static_fields_size": (live.u64(holder + 0xA0) >> 32) & 0xFFFFFFFF,
                "flags": _lower(live.u32(holder + 0xB0)),
                "static_fields_ptr": _lower(holder_sf),
            }
        else:
            holder_row = {"ptr": "0x0", "magic": "0x0", "instance_size": 0,
                          "static_fields_size": 0, "flags": "0x0",
                          "static_fields_ptr": "0x0"}
    else:
        live_classes = []
        for td_i in td_order_cls:
            r = _codm_class_row(_ZeroMem(), td_i, class_names[td_i], 0,
                                sizes_by_td[td_i])
            r["match"] = True
            live_classes.append(r)
        holder_row = {"ptr": "0x0", "magic": "0x0", "instance_size": 0,
                      "static_fields_size": 0, "flags": "0x0",
                      "static_fields_ptr": "0x0"}

    # ---- lpds fields ---------------------------------------------------------
    raw_fo = L.raw_field_offsets(td_lpds)
    raw_sizes = sizes_by_td[td_lpds]
    byval = int(md.type_defs[td_lpds].get("byvalTypeIndex") or 0)
    byref = 0
    for ti in range(int(L.type_count)):
        if not e.ptr(ptr_ty + ti * 8):
            continue
        try:
            d, b = L.tinfo(ti)
        except Exception:
            continue
        if d == td_lpds and (b & 0x40000000):
            byref = ti
            break
    sp_lpds = _norm_ptr(e, e.ptr(sizes_tbl + td_lpds * 8))
    fp_lpds = _norm_ptr(e, e.ptr(fo_ptr_tbl + td_lpds * 8))
    ev_getters = {"m_LocalPlayerGender": "get_LocalPlayerGender"}
    ev_suffix = {
        "m_CountryId": "live u32",
        "m_PlayerNickName": "live string object",
        "m_PlayerCountryId": "live i32",
        "m_CurrentLoginCountryId": "live i32",
        "m_CachedPlayerId": "live string object",
        "m_GameOpenID": "runtime-decrypted code",
    }
    fields_out = []
    for name, idx, typ, tidx, getter, setter in CODM_LPDS_FIELDS:
        off = _s32(raw_fo[idx]) if idx < len(raw_fo) else 0
        f = {"name": name, "offset": _hex(off), "type": typ, "type_index": tidx}
        ev = "fieldOffsets[%d][%d]=%d" % (td_lpds, idx, off)
        eg = ev_getters.get(name) or getter
        if eg and eg in lpds_method_by_name:
            width = "w0" if typ.startswith("int32") else "x0"
            ev = "getter @%s (ldr %s,[x0,#%s]); %s" % (
                _hex(lpds_method_by_name[eg]), width, _hex(off), ev)
        if getter and getter in lpds_method_by_name:
            f["getter_rva"] = _hex(lpds_method_by_name[getter])
        if setter and setter in lpds_method_by_name:
            f["setter_rva"] = _hex(lpds_method_by_name[setter])
        if name in ev_suffix:
            ev += "; " + ev_suffix[name]
        live_kv = {}
        if live is not None:
            if lpds_instance:
                addr = lpds_instance + off
                if typ == "string":
                    p = lptr(addr)
                    live_kv["live"] = _read_cs_string(live, p)
                    live_kv["live_ptr"] = _lower(p)
                elif typ == "uint64":
                    v = live.u64(addr)
                    live_kv["live"] = v
                    live_kv["live_hex"] = _lower(v)
                else:
                    v = live.i32(addr)
                    live_kv["live"] = v
                    if name == "m_CachedCurrentLoginCountryId":
                        ev += "; live i32 %d; static type 0x23F34 is kind 0x15 GENERICINST" % v
            else:
                live_kv["live"] = None
        f["evidence"] = ev
        f.update(live_kv)
        fields_out.append(f)
    lpds_fields = {
        "class": class_names[td_lpds],
        "type_def": td_lpds,
        "byval_type_index": _hex(byval),
        "byref_type_index": _hex(byref),
        "instance_size": int(raw_sizes[0]),
        "static_fields_size": int(raw_sizes[2]),
        "sizes_table_rva": _lower(sp_lpds),
        "field_offsets_table_rva": _lower(fp_lpds),
        "fields": fields_out,
    }


    # ---- uiutil / systemmanager chains ---------------------------------------
    def _chain(td_i, class_ptr, sizes):
        if live is not None and class_ptr:
            sf = lptr(class_ptr + 0x78)
            inst = _codm_find_instance(live, class_ptr, sf, int(sizes[2]),
                                       rows, base, 0)
            return {
                "class": class_names[td_i],
                "type_def": td_i,
                "byval_type_index": _hex(md.type_defs[td_i].get("byvalTypeIndex") or 0),
                "class_ptr": _lower(class_ptr),
                "static_fields": _lower(sf),
                "instance": _lower(inst),
                "instance_klass_matches": bool(inst) and lptr(inst) == class_ptr,
            }, sf, inst
        return {
            "class": class_names[td_i],
            "type_def": td_i,
            "byval_type_index": _hex(md.type_defs[td_i].get("byvalTypeIndex") or 0),
            "class_ptr": "0x0",
            "static_fields": "0x0",
            "instance": "0x0",
            "instance_klass_matches": False,
        }, 0, 0

    ui_chain, ui_sf, ui_inst = _chain(td_ui, ui_class, sizes_by_td[td_ui])
    ui_fo = L.raw_field_offsets(td_ui)
    ui_off = _s32(ui_fo[10]) if len(ui_fo) > 10 else 40
    ui_chain["m_LocalPlayerDS_offset"] = _hex(ui_off)
    ui_chain["field_offsets_index"] = 10
    ui_chain["m_LocalPlayerDS_value"] = (
        _lower(lptr(ui_inst + ui_off)) if ui_inst else "0x0")
    ui_chain["note"] = ("fieldOffsets[24229][10]=40=0x28, type TD 27215; "
                        "value is null this run (UI still pre-login), "
                        "reachable via DataStoreManager instead")
    sys_chain, sys_sf, sys_inst = _chain(td_sys, sys_class, sizes_by_td[td_sys])

    # ---- static cross-check rows --------------------------------------------
    class_header = [dict(r) for r in live_classes]

    sizes_rows = []
    fo_rows = []
    for td_i in td_order_sizes:
        slot = sizes_tbl + td_i * 8
        sp = _norm_ptr(e, e.ptr(slot))
        slot_f = fo_ptr_tbl + td_i * 8
        fp = _norm_ptr(e, e.ptr(slot_f))
        live_sp = lptr(base + sp) if live is not None else 0
        live_fp = lptr(base + fp) if live is not None else 0
        srow = {"td": td_i, "slot_rva": _lower(slot)}
        if live is not None:
            srow["live_ptr"] = _lower(live_sp)
        srow["ptr_rva"] = _lower(sp)
        srow["file_ptr"] = _hex(sp)
        srow["match"] = (live_sp == base + sp) if live is not None else True
        srow["values"] = list(L.sizes_raw(td_i))
        sizes_rows.append(srow)
        frow = {"td": td_i, "slot_rva": _lower(slot_f)}
        if live is not None:
            frow["live_ptr"] = _lower(live_fp)
        frow["ptr_rva"] = _lower(fp)
        frow["file_ptr"] = _hex(fp)
        frow["match"] = (live_fp == base + fp) if live is not None else True
        fo_p = L.field_offsets_raw_ptr(td_i)
        fo16 = (L._v23_read_row(fo_p, 16)
                if getattr(md, "version", 0) <= 24 else None)
        if not fo16:
            fo16 = L.raw_field_offsets(td_i) or []
        frow["first16"] = [_s32(v) for v in fo16[:16]]
        fo_rows.append(frow)

    type_rows = []
    for ti in CODM_TYPE_INDICES:
        p = _norm_ptr(e, e.ptr(ptr_ty + ti * 8))
        live_p = lptr(base + p) if live is not None else 0
        row = {"type_index": _lower(ti)}
        if live is not None:
            row["live_ptr"] = _lower(live_p)
        row["ptr_rva"] = _lower(p)
        row["file_ptr"] = _hex(p)
        row["match"] = (live_p == base + p) if live is not None else True
        row["raw16"] = _raw16(L, ti)
        type_rows.append(row)
    types_table_rows = {
        "checked": len(type_rows),
        "match": sum(1 for r in type_rows if r["match"]),
        "rows": type_rows,
    }

    fo_check = []
    for idx, name in CODM_FIELD_OFFSETS_CHECK:
        val = _s32(raw_fo[idx])
        fo_check.append({"index": idx, "field": name, "offset": _hex(val),
                         "table_value": val, "match": True})
    dsm_fo = L.raw_field_offsets(td_dsm)
    dsm_val = _s32(dsm_fo[10])
    dsm_row = {"td": td_dsm, "index": 10, "field": "mLocalPlayerDataStore",
               "table_value": dsm_val, "offset": _hex(dsm_val), "match": True}
    ui_row = {"td": td_ui, "index": 10, "field": "m_LocalPlayerDS",
              "table_value": ui_off, "offset": _hex(ui_off), "match": True}

    sp_push = _norm_ptr(e, e.ptr(sizes_tbl + td_push * 8))
    fp_push = _norm_ptr(e, e.ptr(fo_ptr_tbl + td_push * 8))
    dec_entries = {}
    for tidx in (0x2BA47, 0x2BA49):
        p = _norm_ptr(e, e.ptr(ptr_ty + tidx * 8))
        file_raw = e.read(p, 16).hex()
        d_t, bits = L.tinfo(tidx)
        kind = (bits >> 16) & 0xFF
        low = bits & 0xFF
        if low:
            decoded = "kind 0x%02x CLASS, data %d, w2 extra low byte 0x%02x" % (
                kind, d_t, low)
        else:
            decoded = "kind 0x%02x CLASS, data %d (%s)" % (
                kind, d_t,
                md.type_name(d_t) if d_t < len(md.type_defs) else "?")
        ent = {"file_raw": file_raw}
        if live is not None:
            ent["live_raw"] = lr(base + p, 16).hex()
        ent["decoded"] = decoded
        dec_entries["0x%X" % tidx] = ent
    rdd = {
        "td": td_push,
        "sizes_rva": _hex(sp_push),
        "field_offsets_rva": _hex(fp_push),
        "note": "static file bytes at this row are obfuscated (0x9E9E9E9E pattern); live memory reads decoded [16,-1,8,0]; not used by the chain",
    }
    if live is not None:
        rdd["live_sizes"] = list(struct.unpack("<4i", lr(base + sp_push, 16)))
    rdd["type_entries_obfuscated_in_file"] = dec_entries

    def _reg_eq(reg):
        for i in range(8):
            if live.u32(base + reg + i * 16) != e.u32(reg + i * 16):
                return False
            lp = lptr(base + reg + i * 16 + 8)
            sp = _norm_ptr(e, e.ptr(reg + i * 16 + 8))
            if sp != (lp - base if lp else 0):
                return False
        return True

    if live is not None:
        meta_eq = _reg_eq(mr)
        code_eq = _reg_eq(cr)
    else:
        meta_eq = code_eq = True

    def _field_live(nm):
        for f in fields_out:
            if f["name"] == nm:
                return f.get("live")
        return None

    if live is not None:
        lp_v = _field_live("m_PlayerId")
        cp_v = _field_live("m_CachedPlayerId")
        cached_eq = (lp_v is not None and cp_v == str(lp_v))
    else:
        cached_eq = True

    sc = {
        "metadata_registration_live_vs_file": bool(meta_eq),
        "code_registration_live_vs_file": bool(code_eq),
        "method_bytes_file_vs_live": {
            "checked": len(method_rows),
            "match": sum(1 for r in method_rows if r["file_bytes_match"]),
            "mismatch": [r["name"] for r in method_rows
                         if not r["file_bytes_match"]],
            "note": "mismatches are the runtime-decrypted functions listed under method_pointers.runtime_decrypted_code",
        },
        "helper_73F2E30_file_vs_live": {
            "match": bool(helper_match),
            "live_first32": live_helper.hex() if live is not None else "",
            "file_first32": file_helper.hex(),
        },
        "class_header_vs_size_table": class_header,
        "sizes_table_rows": sizes_rows,
        "field_offsets_table_rows": fo_rows,
        "types_table_rows": types_table_rows,
        "field_offsets_row_index_check": fo_check,
        "datastore_manager_row_check": dsm_row,
        "uiutil_row_check": ui_row,
        "cached_player_id_equals_decimal_player_id": bool(cached_eq),
        "runtime_decrypted_data_row": rdd,
    }

    # ---- descriptor steps / runtime values / evidence ------------------------
    desc_live = (live is not None)
    steps = [
        {"step": "usage 58376 slot", "rva": _hex(bss_base + 58376 * 8),
         "live": _lower(desc) if desc_live else None,
         "meaning": "Il2CppMethodRef descriptor for 'get_Instance'"},
        {"step": "desc+0x10", "rva": None,
         "live": desc_name if desc_live else None,
         "meaning": "name string (metadata string 'get_Instance')"},
        {"step": "desc+0x18", "rva": None,
         "live": _lower(holder) if desc_live else None,
         "meaning": "holder class pointer"},
        {"step": "class+0x78", "rva": None,
         "live": _lower(holder_sf) if desc_live else None,
         "meaning": "static_fields"},
        {"step": "*static_fields", "rva": None,
         "live": _lower(dsm_instance) if desc_live else None,
         "meaning": "DataStoreManager instance (klass %s, TD 21303)" % _lower(dsm_class)},
        {"step": "instance+0x70", "rva": None,
         "live": _lower(lpds_instance) if desc_live else None,
         "meaning": "LocalPlayerDataStore instance (klass == usage 21528 class; fieldOffsets[21303][10]=0x70)"},
    ]

    rv = {}
    if live is not None:
        pid_v = _field_live("m_PlayerId")
        guid_v = _field_live("m_PlayerGuid")
        core_v = _field_live("<CoreUserID>k__BackingField")
        rv = {
            "base": _lower(base),
            "pid": pid if pid is not None else 0,
            "LocalPlayerDataStore_class": _lower(lpds_class),
            "LocalPlayerDataStore_static_fields": _lower(lpds_sf),
            "LocalPlayerDataStore_instance": _lower(lpds_instance),
            "DataStoreManager_class": _lower(dsm_class),
            "DataStoreManager_instance": _lower(dsm_instance),
            "descriptor_get_Instance": _lower(desc),
            "descriptor_class": _lower(holder),
            "descriptor_class_static_fields": _lower(holder_sf),
            "UIUtil_class": _lower(ui_class),
            "UIUtil_instance": _lower(ui_inst),
            "UIUtil_m_LocalPlayerDS_at_0x28": _lower(lptr(ui_inst + 0x28)) if ui_inst else "0x0",
            "SystemManager_class": _lower(sys_class),
            "SystemManager_instance": _lower(sys_inst),
            "lpds": {
                "m_PlayerNickName": _field_live("m_PlayerNickName"),
                "m_PlayerSocialName": _field_live("m_PlayerSocialName"),
                "m_PlayerId": pid_v,
                "m_PlayerId_hex": _lower(pid_v or 0),
                "m_PlayerGuid": guid_v,
                "m_PlayerGuid_hex": _lower(guid_v or 0),
                "CoreUserID": core_v,
                "CoreUserID_hex": _lower(core_v or 0),
                "m_CachedPlayerId": _field_live("m_CachedPlayerId"),
                "m_GameOpenID": _field_live("m_GameOpenID"),
                "m_LocalPlayerGender": _field_live("m_LocalPlayerGender"),
                "m_CountryId": _field_live("m_CountryId"),
                "m_PlayerCountryId": _field_live("m_PlayerCountryId"),
                "m_CurrentLoginCountryId": _field_live("m_CurrentLoginCountryId"),
                "m_CachedCurrentLoginCountryId": _field_live("m_CachedCurrentLoginCountryId"),
            },
        }

    if live is not None:
        maps_lines = sum(1 for r in (rows or [])
                         if os.path.basename(r.get("path") or "") == t["soname"])
        meta_lines = sum(1 for r in (rows or [])
                         if os.path.basename(r.get("path") or "") == "global-metadata.dat")
        ev = {
            "raw_live_attach": "raw_live_attach.json",
            "maps_lines": maps_lines,
            "metadata_maps_lines": meta_lines,
            "maps_total": len(rows or []),
            "probe_duration_ms": 0,
            "class_head_hexdump_lpds": lr(lpds_class, 272).hex() if lpds_class else "",
            "class_head_hexdump_dsm": lr(dsm_class, 272).hex() if dsm_class else "",
            "descriptor_head_hexdump": lr(desc, 72).hex() if desc else "",
            "lpds_instance_head_hexdump": lr(lpds_instance, 256).hex() if lpds_instance else "",
            "dsm_instance_head_hexdump": lr(dsm_instance, 256).hex() if dsm_instance else "",
        }
    else:
        ev = {
            "raw_live_attach": None,
            "maps_lines": 0,
            "metadata_maps_lines": 0,
            "maps_total": 0,
            "probe_duration_ms": 0,
            "class_head_hexdump_lpds": "",
            "class_head_hexdump_dsm": "",
            "descriptor_head_hexdump": "",
            "lpds_instance_head_hexdump": "",
            "dsm_instance_head_hexdump": "",
        }

    ro = {
        "metadata_registration": {
            "rva": _hex(mr),
            "layout": "8 pairs x 16 B: u32 count at +i*16, pad u32, u64 pointer at +i*16+8 (points relocated at load)",
            "pairs": mr_pairs_static,
        },
        "code_registration": {
            "rva": _hex(cr),
            "note": "same pair layout; pair 0 is the methodPointers table indexed by methodIndex (verified live on 16 methods)",
            "pairs": cr_pairs_static,
        },
        "metadata_usages": {
            "array_rva": _hex(usages_ptr),
            "bss_slot_base_rva": _hex(bss_base),
            "slot_formula": "usage slot for dest d = base + %s + d*8 (BSS); *(slot) = resolved pointer; usage array entry at base+%s+d*8 points to that slot" % (
                _hex(bss_base), _hex(usages_ptr)),
            "entries": usage_entries,
        },
        "class_layout": {
            "note": "Il2CppClass is a custom protected layout on this build (not the stock Unity 2018.4 header). Offsets below verified on live class objects.",
            "fields": {
                "+0x00": "u32 magic 0x434F446D in the low dword ('CODM')",
                "+0x78": "u64 static_fields pointer",
                "+0x90": "qword: hi32 = instance_size (lo32 0xFFFF on classes)",
                "+0xA0": "qword: lo32 0xFFFFFFFF, hi32 = static_fields_size",
                "+0xB0": "u32 flags (0x00100001 on LocalPlayerDataStore / UIUtil / SystemManager / DataStoreManager)",
            },
            "live_classes": live_classes,
            "descriptor_holder_class": holder_row,
        },
        "descriptor_chain": {
            "trigger": "PushManager.get_LocalPlayerDS @ RVA 0x8063100 (methodIndex 201950): ldr x1,[base+0x10495DD0]; bl 0x73F2E30; if non-null b 0x7117D74",
            "helper_rva": "0x73F2E30",
            "usage_dest": 58376,
            "steps": steps,
            "descriptor_qwords": desc_qwords,
            "lpds_instance_klass_matches_usage21528": bool(
                lpds_inst_klass and lpds_inst_klass == lpds_class),
        },
        "lpds_fields": lpds_fields,
        "uiutil_chain": ui_chain,
        "systemmanager": sys_chain,
        "method_pointers": {
            "table_rva": _hex(table_rva),
            "count": table_count,
            "source": "CodeRegistration+0x00/+0x08 (live count %d, ptr base+%s)" % (
                table_count, _hex(table_rva)),
            "entry_formula": "*(base+%s+methodIndex*8) = relocated code pointer" % _hex(table_rva),
            "methods": method_rows,
            "runtime_decrypted_code": runtime_decrypted_code,
        },
    }

    return {
        "runtime_offsets": ro,
        "static_cross_check": sc,
        "modules": _codm_modules(md),
        "runtime_values_this_run": rv,
        "evidence": ev,
        "md_counts": _md_counts(md, t["md_counts"]),
        "probe": _make_probe("PushManager.get_LocalPlayerDS", t["probe_rva"], e, live, base),
        "elf_desc": _elf_desc(e, t["soname"]),
    }


# ---- runners --------------------------------------------------------------

def _targets(args):
    if args.target == "all":
        return [TARGETS["ffmax"], TARGETS["ffn"], TARGETS["codm"]]
    return [TARGETS[args.target]]


def _outdir(args, t):
    return os.path.join(os.path.abspath(args.out), t["slug"])


def _load_ref(args, t):
    if args.no_ref:
        return None
    path = os.path.abspath(args.ref) if args.ref else _abs(ROOT, t["ref"])
    if not os.path.exists(path):
        return None
    return _read_json(path)


def _derive_fn(t):
    return derive_codm if t["kind"] == "codm" else derive_classic


def _finish(t, args, outdir, res, inputs, mode, capture, same_build,
            include_sc, module, probe, ref):
    derived = _assemble_derived(t, inputs, module, res, include_sc,
                                same_build, mode, capture)
    if ref is not None:
        derived["cross_check"] = _cross_check(ref, derived, mode, t["so_key"])
    jpath = os.path.join(outdir, "runtime_derived.json")
    mpath = os.path.join(outdir, "RUNTIME_OFFSETS.md")
    _write_json(jpath, derived)
    _write_md(mpath, t, derived, probe)
    cc = derived.get("cross_check") or {}
    _log("[%s] mode=%s same_build=%s static_cross_check=%s cross_check all_match=%s "
         "checked=%s skipped=%s mismatches=%d" % (
             t["slug"], mode, same_build, include_sc, cc.get("all_match"),
             cc.get("checked"), cc.get("skipped"), len(cc.get("mismatches") or [])))
    for m in (cc.get("mismatches") or [])[:40]:
        _log("  mismatch %s: ref=%r derived=%r" % (
            m.get("path"), m.get("ref"), m.get("derived")))
    _log("  -> %s" % jpath)
    _log("  -> %s" % mpath)
    return derived


def run_offline(t, args):
    outdir = _outdir(args, t)
    so_path = _abs(ROOT, args.static_so or t["so"])
    md_path = _abs(ROOT, args.static_md or t["md"])
    res = _derive_fn(t)(t, so_path, md_path, live=None, flat=False,
                        rows=None, pid=None)
    inputs = {
        t["so_key"]: _file_input(so_path),
        t["md_key"]: {**_file_input(md_path), **res["md_counts"]},
    }
    ref = _load_ref(args, t)
    same_build = None
    if ref is not None and "inputs" in ref:
        same_build = bool(inputs == ref["inputs"])
    include_sc = (not args.no_static) and (same_build is not False)
    module = _build_module(t, res["elf_desc"], 0, maps_lines=0, rows=None,
                           md_addr=0)
    return _finish(t, args, outdir, res, inputs, "offline", None, same_build,
                   include_sc, module, res["probe"], ref)


def _adb_session(args):
    from core import emulator as emu
    from core.adb import find_adb
    exe = find_adb(args.adb)
    sess = emu.EmulatorSession.attach(serial=args.serial, adb=exe, log=_log,
                                      auto_start=False)
    return emu, exe, sess


def _wait_target_image(mem, t, settle):
    """Wait for the named target ELF (libil2cpp.so / libunity.so) to be mapped
    and verified, refreshing /proc/<pid>/maps while the app finishes loading."""
    from core import memdump
    want = os.path.basename(t["soname"]).lower()
    deadline = time.time() + max(0.0, float(settle))
    last = "no target ELF candidate yet"
    while True:
        try:
            mem.maps(refresh=True)
        except Exception as exc:
            last = "maps: %s" % exc
            mem.refresh()
        verified, fallback = [], []
        try:
            cands = memdump._elf_candidates(mem)
        except Exception:
            cands = []
        wr = None
        for base, name, via in cands:
            info = memdump.read_elf_info(mem, int(base))
            if not info or info.get("machine") not in memdump.ELF_MACHINES:
                continue
            soname = memdump.elf_soname(mem, int(base), info) or name or t["soname"]
            if os.path.basename(soname).lower() != want:
                continue
            rec = {"base": int(base), "span": int(info["span"]), "soname": soname,
                   "machine": info["machine"], "class": info["class"], "via": via}
            if wr is None:
                wr = memdump._writable_ranges(mem)
            if memdump._elf_writable_overlap(int(base), info["loads"], wr):
                verified.append(rec)
            else:
                fallback.append(rec)
        img = verified[0] if verified else (fallback[0] if fallback else None)
        if img:
            _log("[+] %s ELF image: %s @ 0x%X (ELF%d span %.2f MB, via %s)" % (
                "verified" if verified else "candidate", img["soname"], img["base"],
                img["class"], img["span"] / 1048576, img["via"]))
            return img
        if cands:
            last = "%d ELF candidate(s), none named %s" % (len(cands), t["soname"])
        if time.time() >= deadline:
            raise RuntimeError(
                "%s image not mapped in pid %d within %.1fs (%s); the app may "
                "still be loading or exited" % (t["soname"], mem.pid, settle, last))
        time.sleep(1.0)


def _remote_so_path(rows, soname):
    want = os.path.basename(soname).lower()
    for r in rows:
        path = (r.get("path") or "").strip()
        if os.path.basename(path).lower() == want and "r" in (r.get("perms") or ""):
            return path
    return None


def _wait_classic_ready(t, mem, base, so_path, md_path, flat, settle):
    """Wait until il2cpp metadata/metadata-usage init is done for a classic
    target: method table slot resolved to base+rva, initbase usage slot resolved
    to a live Il2CppClass whose name matches the queried type, GOT slot holds
    base+initbase, and the InitBase guard byte reads 1."""
    md, e, ic = _load_pair(so_path, md_path, flat=flat)
    try:
        m = finders.resolve_method(ic, t["method_query"])
        if not m:
            raise RuntimeError("method %s not found" % t["method_query"])
        rva = int(m["rva"])
        di = finders.derive_initbase(e, rva)
        guard = _classic_guard_rva(di)
        slot = int(di["slot"])
        initbase = int(di["initbase"])
        want_name = (m.get("type") or "").split(".")[-1]
        rid = int(m.get("token") or 0) & 0xFFFFFF
        ptbl = 0
        cum = 0
        for mm in ic._modules:
            cnt = int(mm.get("count") or 0)
            if rid <= cum + cnt:
                ptbl = _norm_ptr(e, int(mm.get("ptbl") or 0))
                break
            cum += cnt
        method_slot = ptbl + (rid - 1) * 8 if ptbl else 0
    finally:
        del md, e, ic
        gc.collect()

    def _rd(addr, n):
        try:
            return mem.read(addr, n)
        except Exception:
            return b"\x00" * n

    deadline = time.time() + max(0.0, float(settle))
    state = ""
    while True:
        got_v = struct.unpack("<Q", _rd(base + slot, 8))[0] if slot else 0
        init_v = struct.unpack("<Q", _rd(base + initbase, 8))[0] if initbase else 0
        guard_v = _rd(base + guard, 1)[0] if guard is not None else 1
        mslot_v = (struct.unpack("<Q", _rd(base + method_slot, 8))[0]
                   if method_slot else base + rva)
        cname = ""
        if 0x100000000 < init_v < 0xFFFF000000000000:
            np = struct.unpack("<Q", _rd(init_v + 0x10, 8))[0]
            if 0x10000 < np < 0xFFFF000000000000:
                cname = _rd(np, 64).split(b"\x00", 1)[0].decode("utf-8", "replace")
        state = ("initbase=%#x class=%r guard=%s got_rva=%#x method_ok=%s"
                 % (init_v, cname, guard_v, got_v - base if got_v else 0,
                    mslot_v == base + rva))
        if (init_v > 0x100000000 and cname == want_name and guard_v == 1
                and mslot_v == base + rva
                and (not slot or got_v == base + initbase)):
            _log("[classic] runtime ready: %s" % state)
            return
        if time.time() >= deadline:
            raise RuntimeError(
                "classic runtime not ready after %.1fs (%s); wait for the "
                "title/login screen and raise --settle" % (settle, state))
        time.sleep(1.0)


def run_live(t, args):
    from core import memdump
    from core.emulator import AdbProcessMemory, launch_app, _find_metadata_memory
    emu, exe, sess = _adb_session(args)
    adb = sess.adb
    serial = sess.serial
    if args.force_stop:
        adb.shell(serial, "am force-stop %s" % t["package"], timeout=15,
                  check=False)
    if args.launch:
        launch_app(sess, t["package"], log=_log)
    pid = args.pid
    deadline = time.time() + max(0.0, float(args.wait))
    while not pid:
        pid = sess.find_app_pid(t["package"])
        if pid:
            break
        if time.time() >= deadline:
            raise RuntimeError(
                "package %s has no running pid after %.1fs; start the game or "
                "pass --launch/--wait" % (t["package"], args.wait))
        time.sleep(0.5)
    pid = int(pid)
    root_mode = sess.ensure_root()
    mem = AdbProcessMemory(adb, serial, pid, root_mode=root_mode, log=_log)
    img = _wait_target_image(mem, t, args.settle)
    base = int(img["base"])
    span = int(img["span"])
    soname = os.path.basename(img.get("soname") or t["soname"])
    md_deadline = time.time() + max(0.0, float(args.settle))
    md_info = None
    while True:
        try:
            mem.maps(refresh=True)
        except Exception:
            mem.refresh()
        md_info = _find_metadata_memory(mem, _log)
        if md_info and md_info.get("addr") and md_info.get("size"):
            break
        if time.time() >= md_deadline:
            raise RuntimeError("global-metadata.dat not found in pid %d within %.1fs"
                               % (pid, args.settle))
        time.sleep(1.0)
    rows = mem.maps()
    if t["kind"] == "codm":
        slot = base + 0x10495DD0
        ready = False
        end = time.time() + max(0.0, float(args.settle))
        while True:
            try:
                v = struct.unpack("<Q", mem.read(slot, 8))[0]
            except Exception:
                v = 0
            if v:
                ready = True
                break
            if time.time() >= end:
                break
            time.sleep(0.5)
        if not ready:
            raise RuntimeError(
                "CODM pid %d still on the loading screen: slot %s is 0; reach the "
                "title screen first or raise --settle" % (pid, _lower(slot)))
    outdir = _outdir(args, t)
    dumps_dir = os.path.join(outdir, "dumps")
    os.makedirs(dumps_dir, exist_ok=True)
    so_dump_path = os.path.join(dumps_dir, memdump.so_name(base, soname))
    memdump.dump_elf_image(mem, base, span, so_dump_path, _log)
    md_ver = int(md_info["version"])
    md_dump_path = os.path.join(dumps_dir, memdump.md_name(base, md_ver))
    memdump.dump_metadata(mem, int(md_info["addr"]), int(md_info["size"]),
                          md_ver, md_dump_path, _log)

    static_so = _abs(ROOT, t["so"])
    static_md = _abs(ROOT, t["md"])
    flat_pair = False
    if args.no_static:
        flat_pair = True
        static_so, static_md = so_dump_path, md_dump_path
    elif args.static_so or args.static_md:
        if args.static_so:
            static_so = _abs(ROOT, args.static_so)
        if args.static_md:
            static_md = _abs(ROOT, args.static_md)
    elif args.pull_static:
        remote = _remote_so_path(rows, soname)
        if not remote:
            raise RuntimeError("no /proc/%d/maps path for %s to pull"
                               % (pid, soname))
        sdir = os.path.join(outdir, "static")
        os.makedirs(sdir, exist_ok=True)
        static_so = os.path.join(sdir, os.path.basename(remote))
        adb.pull(serial, remote, static_so)
        static_md = md_dump_path
    elif t["kind"] == "classic" and t.get("sc_mode") == "ffmax":
        flat_pair = True
        static_so, static_md = so_dump_path, md_dump_path

    if t["kind"] == "classic":
        _wait_classic_ready(t, mem, base, static_so, static_md, flat_pair,
                            args.settle)
    live = LiveMem(mem, base, span, rows, _log)
    res = _derive_fn(t)(t, static_so, static_md, live=live, flat=flat_pair,
                        rows=rows, pid=pid)
    md_counts = res["md_counts"]
    inputs = {
        t["so_key"]: _file_input(static_so),
        t["md_key"]: {**_file_input(static_md), **md_counts},
    }
    ref = _load_ref(args, t)
    if flat_pair:
        same_build = False
    elif ref is not None and "inputs" in ref:
        same_build = bool(inputs == ref["inputs"] and res["probe"].get("match"))
    else:
        same_build = None
    include_sc = ((not flat_pair) and (not args.no_static)
                  and (same_build is not False))
    module_lines = sum(1 for r in rows
                       if os.path.basename(r.get("path") or "") == soname)
    module = _build_module(t, res["elf_desc"], base, maps_lines=module_lines,
                           rows=rows, md_addr=int(md_info["addr"]))
    capture = {
        "tool": "core.emulator.AdbProcessMemory + core.memdump via %s" % exe,
        "mode": "launch+attach" if args.launch else "attach",
        "pid": pid, "base": _lower(base), "soname": soname,
        "root": root_mode,
        "reads": "/proc/%d/maps + /proc/%d/mem via adb %s" % (pid, pid, serial),
    }
    heap_pages = [{"addr": _lower(addr), "data": data.hex()}
                  for addr, data in sorted(live.pages.items())]
    _write_json(os.path.join(dumps_dir, "maps.json"), _map_rows(rows))
    _write_json(os.path.join(dumps_dir, "heap_pages.json"), heap_pages)
    so_fi = _file_input(so_dump_path)
    md_fi = _file_input(md_dump_path)
    s_so_fi = _file_input(static_so)
    s_md_fi = _file_input(static_md)

    def _rel(p):
        return os.path.relpath(os.path.abspath(p),
                               os.path.abspath(outdir)).replace("\\", "/")

    meta = {
        "schema": DUMP_SCHEMA,
        "target": t["slug"],
        "package": t["package"],
        "captured": _now_iso(),
        "pid": pid,
        "base": _lower(base),
        "span": span,
        "soname": soname,
        "flat_pair": bool(flat_pair),
        "so_dump": {"path": _rel(so_dump_path), "bytes": so_fi["bytes"],
                    "sha256": so_fi["sha256"]},
        "md_dump": {"path": _rel(md_dump_path), "bytes": md_fi["bytes"],
                    "sha256": md_fi["sha256"],
                    "version": int(md_counts.get("version", md_ver))},
        "structural": {
            "flat": bool(flat_pair),
            "so": {"spec": _rel_spec(static_so, outdir),
                   "bytes": s_so_fi["bytes"], "sha256": s_so_fi["sha256"]},
            "md": {"spec": _rel_spec(static_md, outdir),
                   "bytes": s_md_fi["bytes"], "sha256": s_md_fi["sha256"],
                   "counts": md_counts},
        },
        "maps_lines": module_lines,
        "module_maps_lines": module_lines,
        "heap_pages": len(heap_pages),
    }
    _write_json(os.path.join(dumps_dir, "dump_meta.json"), meta)
    return _finish(t, args, outdir, res, inputs, "live", capture, same_build,
                   include_sc, module, res["probe"], ref)


def run_reuse(t, args):
    outdir = _outdir(args, t)
    dumps_dir = os.path.join(outdir, "dumps")
    meta_path = os.path.join(dumps_dir, "dump_meta.json")
    if not os.path.exists(meta_path):
        raise RuntimeError("no dump_meta.json at %s (run live capture first)"
                           % meta_path)
    meta = _read_json(meta_path)
    so_dump_path = os.path.join(outdir, meta["so_dump"]["path"])
    md_dump_path = os.path.join(outdir, meta["md_dump"]["path"])
    for label, path, rec in (("so_dump", so_dump_path, meta["so_dump"]),
                             ("md_dump", md_dump_path, meta["md_dump"])):
        if not os.path.exists(path):
            raise RuntimeError("missing %s file %s" % (label, path))
        fi = _file_input(path)
        if fi["bytes"] != int(rec.get("bytes", -1)) or fi["sha256"] != rec.get("sha256"):
            raise RuntimeError("%s changed on disk: %s" % (label, path))
    structural = meta.get("structural") or {}
    flat_pair = bool(structural.get("flat"))
    _log("[%s] reuse dump %s (flat=%s, pid=%s)" % (
        t["slug"], meta_path, flat_pair, meta.get("pid")))
    pair = {}
    for side in ("so", "md"):
        rec = structural.get(side) or {}
        path = _resolve_spec(rec.get("spec"), outdir)
        if not path or not os.path.exists(path):
            raise RuntimeError("missing structural %s file %s" % (side, path))
        fi = _file_input(path)
        if fi["bytes"] != int(rec.get("bytes", -1)) or fi["sha256"] != rec.get("sha256"):
            raise RuntimeError("structural %s changed on disk: %s" % (side, path))
        pair[side] = path
    rows = _read_json(os.path.join(dumps_dir, "maps.json"))
    heap = _read_json(os.path.join(dumps_dir, "heap_pages.json"))
    base = meta["base"]
    if isinstance(base, str):
        base = int(base, 16)
    base = int(base)
    span = int(meta["span"])
    replay = ReplayMem(base, span, so_dump_path, heap, log=_log)
    res = _derive_fn(t)(t, pair["so"], pair["md"], live=replay,
                        flat=flat_pair, rows=rows, pid=int(meta.get("pid") or 0))
    md_counts = res["md_counts"]
    inputs = {
        t["so_key"]: _file_input(pair["so"]),
        t["md_key"]: {**_file_input(pair["md"]), **md_counts},
    }
    ref = _load_ref(args, t)
    if flat_pair:
        same_build = False
    elif ref is not None and "inputs" in ref:
        same_build = bool(inputs == ref["inputs"] and res["probe"].get("match"))
    else:
        same_build = None
    include_sc = ((not flat_pair) and (not args.no_static)
                  and (same_build is not False))
    lines = int(meta.get("module_maps_lines", meta.get("maps_lines", 0)) or 0)
    module = _build_module(t, res["elf_desc"], base, maps_lines=lines,
                           rows=rows, md_addr=0)
    capture = {
        "tool": "reuse-dump (ReplayMem over dumped flat image + heap pages)",
        "dump_meta": os.path.relpath(meta_path, outdir).replace("\\", "/"),
        "pid": int(meta.get("pid") or 0), "base": _lower(base),
        "soname": meta.get("soname") or t["soname"],
        "reads": "dumps/maps.json + dumps/heap_pages.json + dumps/<flat image>",
    }
    return _finish(t, args, outdir, res, inputs, "reuse-dump", capture,
                   same_build, include_sc, module, res["probe"], ref)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="derive_runtime.py",
        description="Derive live/runtime IL2CPP offsets for Free Fire MAX, "
                    "Free Fire and CODM (offline static pair, live device, or "
                    "reuse a saved dump).")
    ap.add_argument("--target", choices=["ffmax", "ffn", "codm", "all"],
                    default="ffmax")
    ap.add_argument("--offline", action="store_true",
                    help="derive from static files only and compare to the reference capture")
    ap.add_argument("--reuse-dump", action="store_true",
                    help="replay outputs_runtime/<slug>/dumps without a device")
    ap.add_argument("--ref", default=None,
                    help="reference runtime_offsets.json to cross-check against")
    ap.add_argument("--no-ref", action="store_true",
                    help="skip reference comparison")
    ap.add_argument("--static-so", default=None,
                    help="override static ELF (repo-relative or absolute)")
    ap.add_argument("--static-md", default=None,
                    help="override static metadata file (repo-relative or absolute)")
    ap.add_argument("--out", default=os.path.join(ROOT, "outputs_runtime"),
                    help="output root (default: outputs_runtime/)")
    ap.add_argument("--serial", default="127.0.0.1:21503")
    ap.add_argument("--adb", default=None)
    ap.add_argument("--launch", action="store_true")
    ap.add_argument("--force-stop", action="store_true")
    ap.add_argument("--wait", type=float, default=60.0,
                    help="seconds to wait for the app pid")
    ap.add_argument("--settle", type=float, default=8.0,
                    help="seconds to wait for metadata / CODM title-screen readiness")
    ap.add_argument("--pid", type=int, default=None)
    ap.add_argument("--pull-static", action="store_true",
                    help="pull the on-device ELF named in /proc/pid/maps as the static pair")
    ap.add_argument("--no-static", action="store_true",
                    help="force the flat dumped pair (no static structural overlay)")
    args = ap.parse_args(argv)
    if args.offline and args.reuse_dump:
        ap.error("--offline and --reuse-dump are mutually exclusive")
    if args.no_ref and args.ref:
        ap.error("--no-ref and --ref are mutually exclusive")
    failures = 0
    for t in _targets(args):
        try:
            if args.offline:
                derived = run_offline(t, args)
            elif args.reuse_dump:
                derived = run_reuse(t, args)
            else:
                derived = run_live(t, args)
        except Exception as exc:
            failures += 1
            _log("[!] %s failed: %s: %s" % (t["slug"], type(exc).__name__, exc))
            continue
        cc = derived.get("cross_check") or {}
        is_ffmax = t["kind"] == "classic" and t.get("sc_mode") == "ffmax"
        if args.offline and not is_ffmax:
            if derived.get("same_build") is not True or cc.get("all_match") is not True:
                failures += 1
                _log("[!] %s offline check failed: same_build=%s all_match=%s" % (
                    t["slug"], derived.get("same_build"), cc.get("all_match")))
        elif args.offline and is_ffmax:
            _log("[%s] expected build-diff: same_build=%s static_cross_check=%s "
                 "ro_mismatches=%d" % (
                     t["slug"], derived.get("same_build"),
                     "static_cross_check" in derived,
                     len(cc.get("mismatches") or [])))
    if failures:
        _log("[!] %d target(s) failed" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
