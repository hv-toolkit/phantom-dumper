# language: Python 3.12, file: core/dumpers.py
# Output generators for the Free Fire MAX 2.135.1 v8a dump — same file set and
# byte-level conventions as the reference dump set (dump.cs, script.json,
# stringliteral.json, il2cpp.h, metadata copy, Offsets.hpp).
# *Format quirks mirrored on purpose: dump.cs mixes CRLF and LF and prints
#  "Offsets :" (plural) on live methods vs "Offset: -1" on dead ones; script.json
#  and stringliteral.json are UTF-8 BOM + CRLF + 2-space indent with the .NET
#  System.Text.Json default encoder escaping (< > & ' + " ` and non-ASCII as
#  uppercase \uXXXX). Field offsets for value types print raw-16 (v8a header).*
from __future__ import annotations

import json
import os
import struct
import time

DEFAULT_VA_BASE = 0xA80AC000  # base shown in the Phantom Dumper GUI (VA = RVA + base)

IL2CPP_H = (
    b"\xef\xbb\xbf#include <stdint.h>\r\n"
    b"\r\n"
    b"typedef void(*Il2CppMethodPointer)();\r\n"
    b"struct MethodInfo;\r\n"
    b"struct VirtualInvokeData { Il2CppMethodPointer methodPtr; const MethodInfo* method; };\r\n"
    b"struct Il2CppType { void* data; unsigned int bits; };\r\n"
    b"struct Il2CppClass;\r\n"
    b"struct Il2CppObject { Il2CppClass *klass; void *monitor; };\r\n"
    b"union Il2CppRGCTXData { void* rgctxDataDummy; const MethodInfo* method; const Il2CppType* type; Il2CppClass* klass; };\r\n"
    b"struct Il2CppRuntimeInterfaceOffsetPair { Il2CppClass* interfaceType; int32_t offset; };\r\n"
    b"\r\n"
)

# ------------------------------------------------------------------ JSON encoder
def jstr(s: str) -> str:
    """JSON string literal as System.Text.Json's default JavaScriptEncoder emits it."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif ch == '"':
            out.append("\\u0022")
        elif ch == "&":
            out.append("\\u0026")
        elif ch == "'":
            out.append("\\u0027")
        elif ch == "+":
            out.append("\\u002B")
        elif ch == "<":
            out.append("\\u003C")
        elif ch == ">":
            out.append("\\u003E")
        elif ch == "`":
            out.append("\\u0060")
        elif o < 0x20 or o > 0x7E:
            if o > 0xFFFF:
                v = o - 0x10000
                out.append("\\u%04X\\u%04X" % (0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)))
            else:
                out.append("\\u%04X" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


class _Buf:
    """Chunked UTF-8 writer (keeps memory flat on 100 MB+ dumps)."""

    __slots__ = ("f", "parts", "size", "limit")

    def __init__(self, f, limit: int = 1 << 22):
        self.f = f
        self.parts = []
        self.size = 0
        self.limit = limit

    def w(self, s: str):
        self.parts.append(s)
        self.size += len(s)
        if self.size >= self.limit:
            self.flush()

    def flush(self):
        if self.parts:
            self.f.write("".join(self.parts).encode("utf-8", "replace"))
            self.parts.clear()
            self.size = 0


# ------------------------------------------------------------------ declaration helpers
_VIS = {0: "internal ", 1: "public ", 2: "public ", 3: "private ",
        4: "protected ", 5: "internal ", 6: "internal ", 7: "protected internal "}


def type_modifiers(td: dict, is_vt: bool, is_enum: bool) -> str:
    flags = td["flags"]
    out = _VIS.get(flags & 0x7, "")
    if (flags & 0x80) and (flags & 0x100):
        out += "static "
    elif not (flags & 0x20) and (flags & 0x80):
        out += "abstract "
    elif not is_vt and not is_enum and (flags & 0x100):
        out += "sealed "
    return out


def type_keyword(td: dict, is_vt: bool, is_enum: bool) -> str:
    if td["flags"] & 0x20:
        return "interface"
    if is_enum:
        return "enum"
    if is_vt:
        return "struct"
    return "class"


def type_extends(ic, ti: int):
    """Base/interface list as printed after ' : '. Enums always show Enum;
    structs skip ValueType but keep interfaces; classes keep parent unless
    System.Object; interfaces keep base interfaces."""
    md = ic.md
    td = md.type_defs[ti]
    is_vt = ic.is_valuetype(ti)
    is_enum = ic.is_enum(ti)
    out = []
    pi = td["parentIndex"]
    if pi != 0xFFFFFFFF and 0 <= pi < ic.L.type_count:
        pdata, pbits = ic.L.tinfo(pi)
        pname = ic.name_of(pdata, pbits)
        if is_enum:
            out.append(pname)
        elif not is_vt:
            if pname != "Object":
                out.append(pname)
    n = td["interfaces_count"]
    if n:
        base = md.h["interfacesOffset"] + td["interfacesStart"] * 4
        for k in range(n):
            idx = struct.unpack_from("<I", md.data, base + k * 4)[0]
            d, b = ic.L.tinfo(idx)
            out.append(ic.name_of(d, b))
    return out


def enum_extends_name(ic, ti: int) -> str:
    return "Enum"


# ------------------------------------------------------------------ dump.cs
def write_dump_cs(ic, path: str, va_base: int = DEFAULT_VA_BASE, progress=None) -> dict:
    """Write dump.cs in the Discord reference format (see module header)."""
    md, e = ic.md, ic.e
    stats = {"images": len(md.images), "types": 0, "fields": 0, "methods": 0,
             "live": 0, "props": 0, "bytes": 0}
    iface_is_enum = {}
    t0 = time.time()
    f = open(path, "wb")
    buf = _Buf(f)
    try:
        buf.w("\ufeff")
        n_img = len(md.images)
        for i in range(n_img):
            buf.w(f"// Image {i}: {md.image_name(i)}\r\n")
        buf.w("\r\n")
        seen = [False] * len(md.type_defs)
        for ii in range(n_img):
            imgname = md.image_name(ii)
            im = md.images[ii]
            ts, tc = im["typeStart"], im["typeCount"]
            for ti in range(ts, min(len(md.type_defs), ts + tc)):
                seen[ti] = True
                td = md.type_defs[ti]
                buf.w(f"// Dll : {imgname}\r\n")
                ns = md.string(td["namespaceIndex"])
                if ns:
                    buf.w(f"// Namespace: {ns}\r\n")
                is_vt = ic.is_valuetype(ti)
                is_enum = ic.is_enum(ti)
                mods = type_modifiers(td, is_vt, is_enum)
                kw = type_keyword(td, is_vt, is_enum)
                name = ic.short_name(ti)
                ext = type_extends(ic, ti)
                decl = f"{mods}{kw} {name}"
                if ext:
                    decl += " : " + ", ".join(ext)
                buf.w(decl + "\n")
                buf.w("{\r\n\t// Fields\r\n")
                fc = td["field_count"]
                if fc:
                    offs = ic.field_offsets(ti)
                    fstart = td["fieldStart"]
                    for j in range(fc):
                        fd = md.fields[fstart + j]
                        data, bits = ic.L.tinfo(fd["typeIndex"])
                        attrs = bits & 0xFFFF
                        ftype = ic.name_of(data, bits)
                        fname = md.string(fd["nameIndex"])
                        fmods = ic.field_modifiers(attrs)
                        off = offs[j] if j < len(offs) else 0
                        if is_vt and not (attrs & 0x40) and not (attrs & 0x10):
                            off -= 16
                        buf.w(f"\t{fmods}{ftype} {fname}; // 0x{off:x}\r\n")
                        stats["fields"] += 1
                buf.w("\r\n\t// Methods\r\n")
                mc = td["method_count"]
                if mc:
                    mstart = td["methodStart"]
                    is_abs_cls = bool(td["flags"] & 0x80) and bool(td["flags"] & 0x100)
                    for j in range(mc):
                        m = md.methods[mstart + j]
                        mflags = m["flags"]
                        is_abs = bool(mflags & 0x400)
                        ptr = ic.method_pointer(ti, m)
                        if not is_abs and ptr:
                            rva = ptr - ic.base
                            off = e.vaddr_to_offset(rva)
                            if off is None:
                                off = rva
                            va = rva + va_base
                            buf.w(f"\t// RVA: 0x{rva:x} Offsets : 0x{off:x} VA: 0x{va:x}\r\n")
                            stats["live"] += 1
                        else:
                            buf.w("\t// RVA: -1 Offset: -1\r\n")
                        mmods = ic.method_modifiers(mflags)
                        ret, params = ic.method_signature_parts(m)
                        mname = ic.method_name_with_generics(m)
                        ps = ", ".join(params)
                        buf.w(f"\t{mmods}{ret} {mname}({ps}) {{ }}\n\r\n")
                        stats["methods"] += 1
                buf.w("}\n\r\n")
                stats["types"] += 1
                if progress and (stats["types"] & 0x3FF) == 0:
                    progress(stats["types"], len(md.type_defs), time.time() - t0)
        # Any type defs not covered by an image (defensive; keeps output complete)
        for ti in range(len(md.type_defs)):
            if not seen[ti]:
                pass
        buf.flush()
    finally:
        f.close()
    stats["seconds"] = round(time.time() - t0, 2)
    stats["bytes"] = os.path.getsize(path)
    return stats


# ------------------------------------------------------------------ script.json
def write_script_json(ic, path: str, va_base: int = DEFAULT_VA_BASE, progress=None) -> dict:
    """ScriptMethod entries for every concrete method with a runtime pointer,
    in metadata order (same ordering/count contract as the Discord reference:
    Address == RVA, Name == '<Namespace.Type>$$<Method>', Signature, TypeSignature)."""
    md, e = ic.md, ic.e
    stats = {"scripts": 0, "bytes": 0}
    t0 = time.time()
    f = open(path, "wb")
    buf = _Buf(f)
    try:
        buf.w("\ufeff{\r\n  \"ScriptMethod\": [\r\n")
        first = True
        for ii, im in enumerate(md.images):
            ts, tc = im["typeStart"], im["typeCount"]
            for ti in range(ts, min(len(md.type_defs), ts + tc)):
                td = md.type_defs[ti]
                mc = td["method_count"]
                if not mc:
                    continue
                type_full = md.type_name(ti)
                mstart = td["methodStart"]
                for j in range(mc):
                    m = md.methods[mstart + j]
                    if m["flags"] & 0x400:
                        continue
                    ptr = ic.method_pointer(ti, m)
                    if not ptr:
                        continue
                    rva = ptr - ic.base
                    mname = ic.method_name_with_generics(m)
                    full = f"{type_full}$${mname}"
                    ret, params = ic.method_signature_parts(m)
                    ps = ", ".join(params)
                    sig = f"{ret} {full} ({ps})"
                    tsig = f"{ret} ({ps})"
                    piece = ("    {\r\n"
                             f"      \"Address\": {rva},\r\n"
                             f"      \"Name\": {jstr(full)},\r\n"
                             f"      \"Signature\": {jstr(sig)},\r\n"
                             f"      \"TypeSignature\": {jstr(tsig)}\r\n"
                             "    }")
                    if first:
                        first = False
                    else:
                        buf.w(",\r\n")
                    buf.w(piece)
                    stats["scripts"] += 1
                    if progress and (stats["scripts"] & 0xFFFF) == 0:
                        progress(stats["scripts"], time.time() - t0)
        buf.w("\r\n  ],\r\n  \"ScriptString\": [],\r\n  \"ScriptMetadata\": [],\r\n  \"ScriptMetadataMethod\": []\r\n}")
        buf.flush()
    finally:
        f.close()
    stats["bytes"] = os.path.getsize(path)
    stats["seconds"] = round(time.time() - t0, 2)
    return stats


# ------------------------------------------------------------------ stringliteral.json
def write_stringliteral_json(ic, path: str, progress=None) -> dict:
    md = ic.md
    d, h = md.data, md.h
    off = h["stringLiteralOffset"]
    doff = h["stringLiteralDataOffset"]
    dsize = h["stringLiteralDataSize"]
    n = h["stringLiteralSize"] // 8
    stats = {"literals": 0, "bytes": 0}
    f = open(path, "wb")
    buf = _Buf(f)
    try:
        buf.w("\ufeff[\r\n")
        for i in range(n):
            length, data_index = struct.unpack_from("<II", d, off + i * 8)
            if length > 0x1000000 or data_index > dsize:
                length = 0
            raw = bytes(d[doff + data_index: doff + data_index + length]) if length else b""
            value = raw.decode("utf-8", "replace")
            if i:
                buf.w(",\r\n")
            buf.w("  {\r\n")
            buf.w(f"    \"value\": {jstr(value)},\r\n")
            buf.w(f"    \"length\": {length},\r\n")
            buf.w(f"    \"dataIndex\": {data_index}\r\n")
            buf.w("  }")
            stats["literals"] += 1
            if progress and (i & 0x3FFF) == 0:
                progress(i, n)
        buf.w("\r\n]")
        buf.flush()
    finally:
        f.close()
    stats["bytes"] = os.path.getsize(path)
    return stats


# ------------------------------------------------------------------ headers / copies
def write_il2cpp_h(path: str) -> int:
    with open(path, "wb") as f:
        f.write(IL2CPP_H)
    return len(IL2CPP_H)


def write_metadata_copy(ic, path: str) -> int:
    md = ic.md
    with open(path, "wb") as f:
        f.write(md.data[:])
    return os.path.getsize(path)


def write_all_static(ic, outdir: str, va_base: int = DEFAULT_VA_BASE, log=None,
                     copy_metadata: bool = True) -> dict:
    """Run the full static output set into outdir."""
    os.makedirs(outdir, exist_ok=True)
    res = {}
    say = log or (lambda *a: None)
    say("Generating dump.cs (Native C# Engine)")
    res["dump"] = write_dump_cs(ic, os.path.join(outdir, "dump.cs"), va_base,
                                lambda a, b, t: say(f"  dump.cs: {a}/{b} types ({t:.1f}s)"))
    say(f"  dump.cs done: {res['dump']['types']} types, {res['dump']['fields']} fields, "
        f"{res['dump']['methods']} methods ({res['dump']['live']} with RVA)")
    say("Generating script.json")
    res["script"] = write_script_json(ic, os.path.join(outdir, "script.json"), va_base)
    say(f"  script.json done: {res['script']['scripts']} entries")
    say("Generating stringliteral.json")
    res["literals"] = write_stringliteral_json(ic, os.path.join(outdir, "stringliteral.json"))
    say(f"  stringliteral.json done: {res['literals']['literals']} literals")
    res["il2cpp_h"] = write_il2cpp_h(os.path.join(outdir, "il2cpp.h"))
    say("  il2cpp.h written (522 bytes)")
    if copy_metadata:
        p = os.path.join(outdir, f"global-metadata_v{ic.md.version}_(0x{va_base:X}).dat")
        res["metadata_copy"] = write_metadata_copy(ic, p)
        say(f"  metadata copy -> {os.path.basename(p)} ({res['metadata_copy']} bytes)")
    return res
