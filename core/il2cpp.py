# language: Python 3.12, file: core/il2cpp.py
# IL2CPP runtime view over a parsed ELF (ELF64 arm64-v8a or ELF32 armeabi-v7a)
# + global-metadata.dat: CodeRegistration module table -> image mapping,
# token->method pointer lookup, type/field/method naming. Pointer-sized table
# slots and strides follow elf.ptr_size (8 v8a / 4 v7a).
# *Il2CppCodeRegistration field offsets are pointer-scaled: codeGenModulesCount
#  at +15*ps (+0x78 on v8a / +0x3C on v7a), codeGenModules at +16*ps
#  (+0x80 / +0x40), module {name@0, count@ps, methodPointers@2*ps}. Method
#  pointers live in relocated pointer arrays: read them with elf.ptr(), never
#  raw slices (disk bytes are zero). CR/MR are auto-discovered via
#  finders.find_registrations() when not passed explicitly.*
from __future__ import annotations

import struct

from .layout import Layout, align_up, NONE_INDEX

# Registration addresses are never hardcoded: when cr/mr are not passed in,
# finders.find_registrations() discovers both from the ELF + metadata.

_PRIM_NAMES = {
    0x01: "Void", 0x02: "Boolean", 0x03: "Char", 0x04: "SByte", 0x05: "Byte",
    0x06: "Int16", 0x07: "UInt16", 0x08: "Int32", 0x09: "UInt32",
    0x0A: "Int64", 0x0B: "UInt64", 0x0C: "Single", 0x0D: "Double",
    0x0E: "String", 0x0F: "IntPtr", 0x10: "IntPtr", 0x12: "Object",
    0x14: "Array", 0x16: "TypedReference", 0x18: "IntPtr", 0x19: "UIntPtr",
    0x1B: "IntPtr", 0x1C: "Object", 0x1D: "Array",
}

# Field / param attribute bits (ECMA-335).
FIELD_ACCESS_MASK = 0x7
FIELD_PRIVATE, FIELD_FAMANDASSEM, FIELD_ASSEMBLY, FIELD_FAMILY, FIELD_FAMORASSEM, FIELD_PUBLIC = 1, 2, 3, 4, 5, 6
FIELD_STATIC = 0x10

PARAM_IN, PARAM_OUT = 0x0001, 0x0002

METHOD_ACCESS_MASK = 0x7
METHOD_PRIVATE, METHOD_FAMANDASSEM, METHOD_ASSEM, METHOD_FAMILY, METHOD_FAMORASSEM, METHOD_PUBLIC = 1, 2, 3, 4, 5, 6
METHOD_STATIC = 0x10
METHOD_FINAL = 0x20
METHOD_VIRTUAL = 0x40
METHOD_HIDE_BYSIG = 0x80
METHOD_PINVOKE_IMPL = 0x2000
METHOD_ABSTRACT = 0x0400
METHOD_SPECIAL_NAME = 0x0800
METHOD_RTSPECIALNAME = 0x1000
METHOD_VTABLE_LAYOUT_MASK = 0x0100
METHOD_NEW_SLOT = 0x0100
METHOD_REUSE_SLOT = 0x0000

TYPE_ATTRIBUTE_VISIBILITY_MASK = 0x7
TYPE_ATTRIBUTE_NOT_PUBLIC = 0x0
TYPE_ATTRIBUTE_PUBLIC = 0x1
TYPE_ATTRIBUTE_NESTED_PUBLIC = 0x2
TYPE_ATTRIBUTE_NESTED_PRIVATE = 0x3
TYPE_ATTRIBUTE_NESTED_FAMILY = 0x4
TYPE_ATTRIBUTE_NESTED_ASSEMBLY = 0x5
TYPE_ATTRIBUTE_NESTED_FAM_AND_ASSEM = 0x6
TYPE_ATTRIBUTE_NESTED_FAM_OR_ASSEM = 0x7
TYPE_ATTRIBUTE_INTERFACE = 0x20
TYPE_ATTRIBUTE_ABSTRACT = 0x80
TYPE_ATTRIBUTE_SEALED = 0x100


class Il2Cpp:
    def __init__(self, elf, md, cr: int | None = None, mr: int | None = None,
                 layout: Layout | None = None):
        self.e = elf
        self.md = md
        self.ps = int(getattr(elf, "ptr_size", 8) or 8)
        if cr is None or mr is None:
            from . import finders
            regs = finders.find_registrations(elf, md)
            if cr is None:
                cr = regs["cr_best"]
            if mr is None:
                mr = regs["mr_best"]
            if cr is None or mr is None:
                raise RuntimeError(
                    "Il2CppCodeRegistration/MetadataRegistration not found in %s "
                    "(ELF%d %s)" % (getattr(elf, "path", "?"), 32 if self.ps == 4 else 64,
                                    getattr(elf, "abi_name", "?")))
        self.cr = int(cr)
        self.mr = int(mr)
        self.L = layout or Layout(elf, md, self.mr)
        # module load base: 0 for a static .so, runtime base for a memory dump
        # (flat memory images carry relocated pointers; Elf detects the bias)
        self.base = int(getattr(elf, "load_bias", 0) or 0)
        self._short = {}
        self._type_image = None
        self._img_mod = None
        self._modules = []
        self._v23_mp = None
        self._load_modules()
        self._build_type_image_map()

    # ------------------------------------------------------------------ modules
    def _load_modules(self):
        e, cr, ps = self.e, self.cr, self.ps
        # v23 (Unity 2018.4–2019.1): no codeGenModules table — method pointers
        # live in one global array at CR[0]=count, CR[1]=pointer, indexed by
        # Il2CppMethodDefinition.methodIndex (0xFFFFFFFF = no pointer).
        if self.md.version <= 24:
            cnt = e.u32(cr)
            tbl = e.ptr(cr + ps)
            if 0 < cnt < 0x1000000 and tbl and e.contains_vaddr(tbl):
                self._v23_mp = (cnt, tbl)
        count = e.u32(cr + 15 * ps)
        arr = e.ptr(cr + 16 * ps)
        mods = []
        if count < 0x10000 and arr:
            for i in range(count):
                m = e.ptr(arr + i * ps)
                if not m:
                    continue
                namep = e.ptr(m)
                nm = e.cstr(namep) if namep else ""
                cnt = e.u32(m + ps)
                ptbl = e.ptr(m + 2 * ps)
                mods.append({"addr": m, "name": nm, "count": cnt, "ptbl": ptbl})
        self._modules = mods
        # map image -> module (exact name+count, then unique count, then name)
        imgs = self.md.images
        ntd = len(self.md.type_defs)
        img_counts = []
        for im in imgs:
            tot = 0
            for ts, tc in self.md.image_type_ranges(im):
                tot += sum(self.md.type_defs[t]["method_count"]
                           for t in range(max(0, ts), min(ntd, ts + tc)))
            img_counts.append(tot)
        self._img_counts = img_counts
        used = set()
        img_mod = [-1] * len(imgs)
        for ii, im in enumerate(imgs):
            nm = self.md.image_name(ii)
            for mi, mo in enumerate(mods):
                if mi in used:
                    continue
                if mo["name"] == nm and mo["count"] == img_counts[ii]:
                    img_mod[ii] = mi
                    used.add(mi)
                    break
        for ii in range(len(imgs)):
            if img_mod[ii] >= 0:
                continue
            cands = [mi for mi, mo in enumerate(mods) if mi not in used and mo["count"] == img_counts[ii]]
            if len(cands) == 1:
                img_mod[ii] = cands[0]
                used.add(cands[0])
        for ii, im in enumerate(imgs):
            if img_mod[ii] >= 0:
                continue
            nm = self.md.image_name(ii)
            for mi, mo in enumerate(mods):
                if mi not in used and mo["name"] == nm:
                    img_mod[ii] = mi
                    used.add(mi)
                    break
        self._img_mod = img_mod

    def _build_type_image_map(self):
        n = len(self.md.type_defs)
        arr = [-1] * n
        for ii, im in enumerate(self.md.images):
            for ts, tc in self.md.image_type_ranges(im):
                for t in range(max(0, ts), min(n, ts + tc)):
                    arr[t] = ii
        self._type_image = arr

    def image_of_type(self, ti: int) -> int:
        if 0 <= ti < len(self._type_image):
            return self._type_image[ti]
        return -1

    def image_name_of_type(self, ti: int) -> str:
        ii = self.image_of_type(ti)
        return self.md.image_name(ii) if ii >= 0 else ""

    def assembly_name_of_type(self, ti: int) -> str:
        return self.image_name_of_type(ti)

    def module_of_image(self, ii: int):
        mi = self._img_mod[ii] if 0 <= ii < len(self._img_mod) else -1
        return self._modules[mi] if mi >= 0 else None

    # ------------------------------------------------------------------ v23 maps
    def _v23_method_by_index(self):
        """{methodIndex: (ti, method)} for v23 global methodPointers lookups."""
        got = getattr(self, "_v23_mbi", None)
        if got is None:
            got = {}
            md = self.md
            for ti, td in enumerate(md.type_defs):
                st, mc = td["methodStart"], td["method_count"]
                for j in range(mc):
                    m = md.methods[st + j]
                    mi = m.get("methodIndex", NONE_INDEX)
                    if mi != NONE_INDEX:
                        got[mi] = (ti, m)
            self._v23_mbi = got
        return got

    def _v23_ptr_index(self):
        """{method_pointer: methodIndex} reverse map over the v23 pointer array."""
        got = getattr(self, "_v23_pm", None)
        if got is None:
            got = {}
            mp = self._v23_mp
            if mp:
                cnt, tbl = mp
                ps = self.ps
                for i in range(cnt):
                    p = self.e.ptr(tbl + i * ps)
                    if p:
                        got.setdefault(p, i)
            self._v23_pm = got
        return got

    # ------------------------------------------------------------------ names
    def short_name(self, ti: int) -> str:
        got = self._short.get(ti)
        if got is None:
            got = self.md.string(self.md.type_defs[ti]["nameIndex"])
            self._short[ti] = got
        return got or "?"

    def definition_name(self, ti: int) -> str:
        """Namespace-qualified typedef name (for script.json)."""
        return self.md.type_name(ti) if 0 <= ti < len(self.md.type_defs) else "?"

    def generic_param_name(self, gpidx: int) -> str:
        gp = self.md.generic_parameters
        if 0 <= gpidx < len(gp):
            return self.md.string(gp[gpidx]["nameIndex"])
        return "?"

    def name_of(self, data: int, bits: int, _depth: int = 0) -> str:
        """Short C#-ish type name for an Il2CppType value (dump.cs style)."""
        if _depth > 16:
            return "?"
        ty = (bits >> 16) & 0xFF
        if ty == 0x11 or ty == 0x12:  # VALUETYPE / CLASS typedef
            if 0 <= data < len(self.md.type_defs):
                return self.short_name(data)
            return "?"
        if ty == 0x15:  # GENERICINST
            got = self.L._gen_parts(data)
            if got:
                return self.short_name(got[0])
            # fallback: Il2CppGenericClass.type points to the definition's Il2CppType
            if data and self.e.contains_vaddr(data):
                tp = self.e.ptr(data)
                if tp and self.e.contains_vaddr(tp):
                    d2, b2 = self.L.read_type(tp)
                    t2 = (b2 >> 16) & 0xFF
                    if t2 in (0x11, 0x12) and 0 <= d2 < len(self.md.type_defs):
                        return self.short_name(d2)
            return "?"
        if ty == 0x13 or ty == 0x1E:  # VAR / MVAR
            return self.generic_param_name(data)
        if ty == 0x1D:  # SZARRAY: data points at element Il2CppType
            ed, eb = self.L.read_type(data) if data and self.e.contains_vaddr(data) else (0, 0)
            return self.name_of(ed, eb, _depth + 1) + "[]"
        if ty == 0x14:  # ARRAY: data points at Il2CppArrayType { Il2CppType* etype; uint8 rank; ... }
            if data and self.e.contains_vaddr(data):
                ep = self.e.ptr(data)
                rank = self.e.u32(data + self.ps) & 0xFF
                ed, eb = self.L.read_type(ep) if ep and self.e.contains_vaddr(ep) else (0, 0)
                return self.name_of(ed, eb, _depth + 1) + "[" + "," * max(0, rank - 1) + "]"
            return "?"
        if ty == 0x0F or ty == 0x10:  # PTR / BYREF
            if data and self.e.contains_vaddr(data):
                ed, eb = self.L.read_type(data)
                return self.name_of(ed, eb, _depth + 1) + ("*" if ty == 0x0F else "")
            return "?"
        return _PRIM_NAMES.get(ty, "?")

    def type_name(self, tidx: int) -> str:
        """Short name of type definition `tidx` (byval Il2CppType)."""
        if not (0 <= tidx < len(self.md.type_defs)):
            return "?"
        data, bits = self.L.tinfo(self.md.type_defs[tidx]["byvalTypeIndex"])
        return self.name_of(data, bits)

    # ------------------------------------------------------------------ methods
    def method_pointer(self, ti: int, m: dict) -> int:
        """Runtime pointer (vaddr in image space) for a method, 0 if none."""
        if self.md.version <= 24:
            mp = self._v23_mp
            if not mp:
                return 0
            idx = m.get("methodIndex", NONE_INDEX)
            if idx == NONE_INDEX or idx >= mp[0]:
                return 0
            return self.e.ptr(mp[1] + idx * self.ps)
        ii = self.image_of_type(ti)
        if ii < 0:
            return 0
        mo = self.module_of_image(ii)
        if not mo:
            return 0
        rid = m["token"] & 0xFFFFFF
        if rid < 1 or rid > mo["count"]:
            return 0
        return self.e.ptr(mo["ptbl"] + (rid - 1) * self.ps)

    def method_rva(self, ptr: int) -> int:
        return ptr - self.base

    def va(self, ptr: int) -> int:
        return ptr

    def file_offset(self, ptr: int) -> int:
        off = self.e.vaddr_to_offset(self.method_rva(ptr) if self.base else ptr)
        return off if off is not None else 0

    # ------------------------------------------------------------------ fields
    def default_ctx(self, ti: int):
        """Pointer-sized placeholder shapes for a generic definition's own type
        parameters, so its field offsets can be laid out at all (il2cpp lays
        generic definitions with pointer-sized VAR slots)."""
        td = self.md.type_defs[ti]
        gci = td["genericContainerIndex"]
        if gci == NONE_INDEX or gci >= len(self.md.generic_containers):
            return None
        cont = self.md.generic_containers[gci]
        st = cont["genericParameterStart"]
        return {st + k: (self.ps, self.ps) for k in range(cont["type_argc"])}

    def field_offsets(self, ti: int):
        """Field offsets in metadata convention (value-type instance fields carry
        the +16 header). Never None: unresolved fields fall back to raw table
        entries or a best-effort stride."""
        return self.field_offsets_ex(ti)[0]

    def field_offsets_ex(self, ti: int):
        """(offsets, source) where source is 'enum', 'fieldOffsets', 'layout'
        or 'stride'. v29+ keeps layout-first (the raw table carries decoys and
        explicit-layout unions); v23 trusts a non-zero raw row first because
        the compact layout walk is unreliable when parent types are opaque."""
        td = self.md.type_defs[ti]
        fc = td["field_count"]
        if fc == 0:
            return [], "layout"
        vt = self.is_valuetype(ti)
        if vt and self.is_enum(ti):
            out = [0] * fc
            for j in range(fc):
                f = self.md.fields[td["fieldStart"] + j]
                nm = self.md.string(f["nameIndex"])
                attrs = self.L.tinfo(f["typeIndex"])[1] & 0xFFFF
                if attrs & 0x40:  # literal
                    out[j] = 0
                elif nm == "value__":
                    out[j] = self.L.header  # raw row: value__ sits at header + 0
                else:
                    out[j] = 0
            return out, "enum"
        ctx = self.default_ctx(ti) if self.is_generic_def(ti) else None
        raw = self.L.raw_field_offsets(ti)
        if self.md.version <= 24 and raw is not None and any(raw):
            return list(raw), "fieldOffsets"
        got = self.L.field_offsets(ti, ctx)
        if got is not None:
            return got, "layout"
        if raw is not None:
            return list(raw), "fieldOffsets"
        # best-effort sequential layout using computable shapes
        out = []
        off = 0 if vt else (self.L._class_base(ti, ctx) or self.L.header)
        stat = 0
        for j in range(fc):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.L.tinfo(f["typeIndex"])
            attrs = bits & 0xFFFF
            if attrs & 0x40:
                out.append(0)
                continue
            sh = self.L.shape_from_raw(data, bits, ctx)
            sz, al = sh if sh else (self.ps, self.ps)
            if attrs & 0x10:
                stat = align_up(stat, al)
                out.append(stat)
                stat += sz
            else:
                off = align_up(off, al)
                out.append(off + (self.L.header if vt else 0))
                off += sz
        return out, "stride"

    def is_valuetype(self, ti: int) -> bool:
        return self.L.is_valuetype(ti)

    def is_enum(self, ti: int) -> bool:
        return self.L.is_enum(ti)

    def is_interface(self, ti: int) -> bool:
        return self.L.is_interface(ti)

    def is_generic_def(self, ti: int) -> bool:
        return self.L.is_generic_def(ti)

    # ------------------------------------------------------------------ signatures
    def method_name_with_generics(self, m: dict) -> str:
        name = self.md.string(m["nameIndex"])
        gci = m["genericContainerIndex"]
        if gci != NONE_INDEX and 0 <= gci < len(self.md.generic_containers):
            cont = self.md.generic_containers[gci]
            st = cont["genericParameterStart"]
            params = [self.generic_param_name(st + k) for k in range(cont["type_argc"])]
            name += "<" + ", ".join(params) + ">"
        return name

    @staticmethod
    def field_modifiers(attrs: int) -> str:
        out = ""
        access = attrs & FIELD_ACCESS_MASK
        out += {FIELD_PRIVATE: "private ", FIELD_PUBLIC: "public ", FIELD_FAMILY: "protected ",
                FIELD_ASSEMBLY: "internal ", FIELD_FAMANDASSEM: "internal ",
                FIELD_FAMORASSEM: "protected internal "}.get(access, "")
        if attrs & 0x40:  # literal
            out += "const "
        else:
            if attrs & FIELD_STATIC:
                out += "static "
            if attrs & 0x20:  # init-only
                out += "readonly "
        return out

    def param_string(self, p: dict) -> str:
        data, bits = self.L.tinfo(p["typeIndex"])
        attrs = bits & 0xFFFF
        byref = bool(bits & 0x40000000)
        prefix = ""
        if byref:
            if attrs & PARAM_OUT and not (attrs & PARAM_IN):
                prefix = "out "
            elif attrs & PARAM_IN and not (attrs & PARAM_OUT):
                prefix = "in "
            else:
                prefix = "ref "
        else:
            if attrs & PARAM_IN:
                prefix += "[In] "
            if attrs & PARAM_OUT:
                prefix += "[Out] "
        name = self.md.string(p["nameIndex"])
        return f"{prefix}{self.name_of(data, bits)} {name}"

    def method_signature_parts(self, m: dict):
        data, bits = self.L.tinfo(m["returnType"])
        ret = ("ref " if bits & 0x40000000 else "") + self.name_of(data, bits)
        params = [self.param_string(self.md.params[m["parameterStart"] + j])
                  for j in range(m["parameterCount"])]
        return ret, params

    def method_name_full(self, m: dict) -> str:
        """Method name with generic parameter list (e.g. Foo<T, U>)."""
        return self.method_name_with_generics(m)

    @staticmethod
    def method_modifiers(flags: int) -> str:
        out = ""
        access = flags & METHOD_ACCESS_MASK
        out += {METHOD_PRIVATE: "private ", METHOD_PUBLIC: "public ", METHOD_FAMILY: "protected ",
                METHOD_ASSEM: "internal ", METHOD_FAMANDASSEM: "internal ",
                METHOD_FAMORASSEM: "protected internal "}.get(access, "")
        if flags & METHOD_STATIC:
            out += "static "
        if flags & METHOD_ABSTRACT:
            out += "abstract "
            if (flags & METHOD_VTABLE_LAYOUT_MASK) == METHOD_REUSE_SLOT:
                out += "override "
        elif flags & METHOD_FINAL:
            if (flags & METHOD_VTABLE_LAYOUT_MASK) == METHOD_REUSE_SLOT:
                out += "sealed override "
        elif flags & METHOD_VIRTUAL:
            if (flags & METHOD_VTABLE_LAYOUT_MASK) == METHOD_NEW_SLOT:
                out += "virtual "
            else:
                out += "override "
        if flags & METHOD_PINVOKE_IMPL:
            out += "extern "
        return out

    # ------------------------------------------------------------------ strings
    def string_literals(self):
        """List of (value_bytes, length, dataIndex) from the metadata literal table."""
        md = self.md
        d, h = md.data, md.h
        n = h["stringLiteralSize"] // 8
        out = []
        for i in range(n):
            length, data_index = struct.unpack_from("<II", d, h["stringLiteralOffset"] + i * 8)
            if length > 0x1000000:
                length = 0
            a = h["stringLiteralDataOffset"] + data_index
            raw = bytes(d[a:a + length]) if 0 <= data_index < h["stringLiteralDataSize"] + 0x1000 else b""
            out.append((raw, length, data_index))
        return out
