# language: Python 3.12, file: core/layout.py
# IL2CPP metadata v29-v31 layout reconstruction engine (ELF64 + ELF32/ILP32).
# *The protector decoys the registration `sizes` and `fieldOffsets` tables: whole
#  rows are replaced with XOR-looking filler (0x4C4C4C4C / 0xB3B3B3B3 runs) so a
#  dumper that trusts the table prints garbage sizes and 4GB field offsets. This
#  engine rebuilds instance/native sizes and field offsets from metadata: field
#  alignment, parent-chain accumulation, enum underlying types, generic
#  instantiation (Il2CppGenericClass -> class_inst args) and VAR substitution.
#  All pointer-sized quantities scale with elf.ptr_size (4 for armeabi-v7a,
#  8 for arm64-v8a): object header = 2*ps, Il2CppType.bits at +ps, MR table
#  strides = k*ps.*
from __future__ import annotations

import struct

# Il2CppTypeEnum -> (size, alignment) for non-composite primitive/ref kinds.
_PRIM = {
    0x01: (0, 1),   # VOID (never a field type)
    0x02: (1, 1),   # BOOLEAN
    0x03: (2, 2),   # CHAR
    0x04: (1, 1),   # I1
    0x05: (1, 1),   # U1
    0x06: (2, 2),   # I2
    0x07: (2, 2),   # U2
    0x08: (4, 4),   # I4
    0x09: (4, 4),   # U4
    0x0a: (8, 8),   # I8
    0x0b: (8, 8),   # U8
    0x0c: (4, 4),   # R4
    0x0d: (8, 8),   # R8
    0x0e: (8, 8),   # STRING
    0x0f: (8, 8),   # PTR
    0x10: (8, 8),   # BYREF
    0x12: (8, 8),   # CLASS
    0x14: (8, 8),   # ARRAY
    0x16: (8, 8),   # TYPEDBYREF
    0x18: (8, 8),   # I (native int)
    0x19: (8, 8),   # U (native uint)
    0x1b: (8, 8),   # FNPTR
    0x1c: (8, 8),   # OBJECT
    0x1d: (8, 8),   # SZARRAY
}

# Kinds whose width is one native pointer (4 on ELF32, 8 on ELF64).
_PTR_KINDS = (0x0E, 0x0F, 0x10, 0x12, 0x14, 0x16, 0x18, 0x19, 0x1B, 0x1C, 0x1D)

_STATIC = 0x10
_LITERAL = 0x40
_INTERFACE = 0x20
_VALUETYPE_BIT = 0x80000000

NONE_INDEX = 0xFFFFFFFF


def align_up(value: int, align: int) -> int:
    if align <= 1:
        return value
    return (value + align - 1) & ~(align - 1)


def ctx_key(ctx):
    if not ctx:
        return ()
    return tuple(sorted(ctx.items()))


class Layout:
    """Reconstructs IL2CPP type layouts from metadata + generic tables."""

    def __init__(self, elf, md, mr=0xA4397F0):
        self.e = elf
        self.md = md
        self.MR = mr
        self.ps = ps = int(getattr(elf, "ptr_size", 8) or 8)
        self.header = 2 * ps  # Il2CppObject { klass, monitor }
        self._prim = prim = dict(_PRIM)
        for k in _PTR_KINDS:
            prim[k] = (ps, ps)

        # Il2CppMetadataRegistration table offsets: 16 pointer-sized fields (k*ps)
        self.generic_classes_count = elf.u32(mr + 0 * ps)
        self.generic_classes_ptr = elf.ptr(mr + 1 * ps)
        self.generic_insts_count = elf.u32(mr + 2 * ps)
        self.generic_insts_ptr = elf.ptr(mr + 3 * ps)
        self.type_count = elf.u32(mr + 6 * ps)
        self.ptr_ty = elf.ptr(mr + 7 * ps)
        self.field_offsets_ptr = elf.ptr(mr + 11 * ps)
        self.sizes_ptr = elf.ptr(elf.ptr(mr + 13 * ps))

        self._td = md.type_defs
        self._gc = md.generic_containers
        self._gp = md.generic_parameters
        self._tcache = {}
        self._vt_flag = {}
        self._enum = {}
        self._vt_memo = {}
        self._cls_memo = {}
        self._gen_memo = {}
        self._name = {}

    # ------------------------------------------------------------------ reads
    def name(self, ti: int) -> str:
        got = self._name.get(ti)
        if got is None:
            got = self.md.type_name(ti)
            self._name[ti] = got
        return got

    def sizes_raw(self, ti: int):
        b = self.e.read(self.sizes_ptr + ti * 16, 16)
        if len(b) != 16:
            return (0, 0, 0, 0)
        return struct.unpack("<4i", b)

    def field_offsets_raw_ptr(self, ti: int) -> int:
        return self.e.ptr(self.field_offsets_ptr + ti * self.ps)

    def raw_field_offsets(self, ti: int):
        """fieldOffsets row from the registration table, or None if missing/corrupt.
        Any entry >= 16 MB is never a real field offset (decoy filler or XOR'd
        ASCII text), so the row is rejected and the layout engine rebuilds it."""
        p = self.field_offsets_raw_ptr(ti)
        fc = self._td[ti]["field_count"]
        if not (p and fc and self.e.contains_vaddr(p)):
            return None
        b = self.e.read(p, fc * 4)
        if len(b) != fc * 4:
            return None
        vals = list(struct.unpack("<%dI" % fc, b))
        if any(v >= 0x1000000 for v in vals):
            return None
        return vals

    def clean_row(self, ti: int):
        """(instance, native, static, thread) sizes row if it passed the sanity
        gate, else None. Decoy rows carry XOR-looking filler / negative natives."""
        r = self.sizes_raw(ti)
        if self.is_valuetype(ti):
            ok = (1 <= r[1] < 0x4000000 and r[0] == self.header + r[1]
                  and 0 <= r[2] < 0x4000000 and 0 <= r[3] < 0x4000000)
        else:
            ok = (r[1] == -1 and 0 <= r[0] < 0x4000000
                  and 0 <= r[2] < 0x4000000 and 0 <= r[3] < 0x4000000)
        return r if ok else None

    def tinfo(self, tidx: int):
        """(data, bits) of an Il2CppType by its metadata typeIndex."""
        if tidx in self._tcache:
            return self._tcache[tidx]
        if 0 <= tidx < self.type_count:
            tp = self.e.ptr(self.ptr_ty + tidx * self.ps)
            got = (self.e.ptr(tp), self.e.u32(tp + self.ps)) if tp else (0, 0)
        else:
            got = (0, 0)
        self._tcache[tidx] = got
        return got

    def type_at_index(self, tidx: int):
        data, bits = self.tinfo(tidx)
        return (bits >> 16) & 0xFF, data, bits & 0xFFFF, bits

    def read_type(self, addr: int):
        return self.e.ptr(addr), self.e.u32(addr + self.ps)

    # ------------------------------------------------------------------ flags
    def is_valuetype(self, ti: int) -> bool:
        got = self._vt_flag.get(ti)
        if got is None:
            bits = self.tinfo(self._td[ti]["byvalTypeIndex"])[1]
            got = bool(bits & _VALUETYPE_BIT)
            self._vt_flag[ti] = got
        return got

    def is_interface(self, ti: int) -> bool:
        return bool(self._td[ti]["flags"] & _INTERFACE)

    def is_generic_def(self, ti: int) -> bool:
        return self._td[ti]["genericContainerIndex"] != NONE_INDEX

    def is_enum(self, ti: int) -> bool:
        got = self._enum.get(ti)
        if got is not None:
            return got
        got = False
        if self.is_valuetype(ti):
            td = self._td[ti]
            pi = td["parentIndex"]
            if pi != NONE_INDEX:
                pty, pdata, _, _ = self.type_at_index(pi)
                if pty in (0x11, 0x12) and 0 <= pdata < len(self._td):
                    if self.name(pdata) == "System.Enum":
                        got = True
            if not got and td["field_count"]:
                f0 = self.md.fields[td["fieldStart"]]
                if self.md.string(f0["nameIndex"]) == "value__":
                    got = True
        self._enum[ti] = got
        return got

    def parent_ti(self, ti: int):
        pi = self._td[ti]["parentIndex"]
        if pi == NONE_INDEX or pi < 0 or pi >= self.type_count:
            return None
        pty, pdata, _, _ = self.type_at_index(pi)
        if pty in (0x11, 0x12, 0x1c) and 0 <= pdata < len(self._td):
            return pdata
        return None

    # ------------------------------------------------------------------ shapes
    def shape_from_raw(self, data: int, bits: int, ctx=None):
        """(byte_size, alignment) for a field of this raw Il2CppType."""
        ty = (bits >> 16) & 0xFF
        if ty == 0x11:  # VALUETYPE typedef
            return self.vt_shape(data, ctx)
        if ty == 0x13:  # VAR
            if ctx and data in ctx:
                return ctx[data]
            return None
        if ty == 0x15:  # GENERICINST
            if bits & _VALUETYPE_BIT:
                return self.geninst_vt_shape(data, ctx)
            return (self.ps, self.ps)
        return self._prim.get(ty)

    def field_shape(self, tidx: int, ctx=None):
        data, bits = self.tinfo(tidx)
        return self.shape_from_raw(data, bits, ctx)

    # ------------------------------------------------------------------ values
    def vt_shape(self, ti: int, ctx=None):
        """(native_size, alignment) of a value type; None if unresolved."""
        key = (ti, ctx_key(ctx))
        if key in self._vt_memo:
            return self._vt_memo[key]
        self._vt_memo[key] = None  # cycle guard
        res = self._vt_shape(ti, ctx)
        self._vt_memo[key] = res
        return res

    def _field_max_align(self, ti: int, ctx=None):
        """Largest natural alignment among a value type's instance fields."""
        td = self._td[ti]
        al = 1
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.tinfo(f["typeIndex"])
            if bits & 0xFFFF & (_STATIC | _LITERAL):
                continue
            sh = self.shape_from_raw(data, bits, ctx)
            if sh is None:
                return None
            if sh[1] > al:
                al = sh[1]
        return al

    def _explicit_shape(self, ti: int, align: int, ctx=None):
        """Recover a value type's (size, align) from its own clean fieldOffsets
        row. Explicit-layout unions ([FieldOffset]) overlap fields; the row is
        the only truthful place their real size lives. Instance offsets in that
        row carry the object header (2*ps), so relative offset = raw - header."""
        raw = self.raw_field_offsets(ti)
        if raw is None:
            return None
        td = self._td[ti]
        end = 0
        any_inst = False
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.tinfo(f["typeIndex"])
            attrs = bits & 0xFFFF
            if attrs & (_STATIC | _LITERAL):
                continue
            sh = self.shape_from_raw(data, bits, ctx)
            if sh is None:
                return None
            any_inst = True
            off = raw[j] - self.header
            if off < 0:
                return None
            if off + sh[0] > end:
                end = off + sh[0]
        if not any_inst:
            return None
        return (align_up(end, align), align)

    def _vt_shape(self, ti: int, ctx):
        td = self._td[ti]
        if self.is_enum(ti):
            for j in range(td["field_count"]):
                f = self.md.fields[td["fieldStart"] + j]
                if self.md.string(f["nameIndex"]) == "value__":
                    sh = self.field_shape(f["typeIndex"], ctx)
                    if sh:
                        return sh
                    return None
            if td["field_count"]:
                return self.field_shape(self.md.fields[td["fieldStart"]]["typeIndex"], ctx)
            return None

        nm = self.name(ti)
        if "__StaticArrayInitTypeSize=" in nm:
            # Roslyn's fixed static-array marker struct: native size = N bytes.
            try:
                n = int(nm.split("=", 1)[1])
                return (n, 1)
            except ValueError:
                pass

        if nm.endswith("e__FixedBuffer") and td["field_count"] == 1:
            # C# fixed buffer struct: one element field repeated N times. The
            # clean sizes row carries the byte size; the element gives alignment.
            f0 = self.md.fields[td["fieldStart"]]
            elem = self.field_shape(f0["typeIndex"], ctx)
            row = self.clean_row(ti)
            if row is not None:
                return (row[1], elem[1] if elem else 1)
            return elem

        # Concrete non-generic value type: a clean sizes row is authoritative for
        # the native size (covers explicit-layout unions, fixed buffers, jvalue,
        # Variant, Decimal, ...); alignment is the max natural field alignment.
        row = self.clean_row(ti) if (ctx is None and not self.is_generic_def(ti)) else None
        if row is not None:
            al = self._field_max_align(ti, ctx)
            if al is None:
                al = 1
            return (row[1], al)

        # Decoy sizes row: a clean fieldOffsets row still reveals the true extent
        # (explicit unions like ProtoBuf.DiscriminatedUnion32/32Object land here).
        if ctx is None and not self.is_generic_def(ti):
            al = self._field_max_align(ti, None)
            if al is not None:
                ex = self._explicit_shape(ti, al, None)
                if ex is not None:
                    return ex

        off = 0
        al = 1
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            attrs = self.tinfo(f["typeIndex"])[1] & 0xFFFF
            if attrs & (_STATIC | _LITERAL):
                continue
            sh = self.field_shape(f["typeIndex"], ctx)
            if sh is None:
                return None
            sz, a = sh
            off = align_up(off, a)
            off += sz
            if a > al:
                al = a
        if off == 0:
            return (1, 1)  # il2cpp sizes empty structs as 1 byte
        return (align_up(off, al), al)

    # ------------------------------------------------------------------ classes
    def class_layout(self, ti: int, ctx=None):
        """(instance_size, fields_end) of a reference type; None if unresolved."""
        key = (ti, ctx_key(ctx))
        if key in self._cls_memo:
            return self._cls_memo[key]
        self._cls_memo[key] = None
        res = self._class_layout(ti, ctx)
        self._cls_memo[key] = res
        return res

    def _class_layout(self, ti: int, ctx):
        td = self._td[ti]
        if self.is_valuetype(ti) or self.is_generic_def(ti) and ctx is None:
            # generic definitions have no single layout without type arguments
            if self.is_valuetype(ti):
                return None
        if self.is_interface(ti):
            return (0, self.header)

        # Runtime-provided classes: no managed fields, but il2cpp gives them inline
        # storage (System.Array's length/bounds, COM wrapper slots, ...). Their clean
        # sizes row is the only truth; the field walk below would return the header.
        # 64-bit v8a values (Array 32, ComObject/ComDelegate 176, FullyShared 8) are
        # the reference; the same rows on armeabi-v7a give the ILP32 equivalents.
        nm = self.name(ti)
        if nm == "<Module>":
            return (1, -1)
        if nm in ("System.Array", "System.__Il2CppComObject", "System.__Il2CppComDelegate",
                  "Unity.IL2CPP.Metadata.__Il2CppFullySharedGenericType"):
            row = self.clean_row(ti)
            if row is not None and row[0] >= self.header:
                return (row[0], row[0])
            if nm == "System.Array":
                sz = align_up(2 * self.ps + self.ps + 4, self.ps)
                return (sz, sz)
            if nm == "Unity.IL2CPP.Metadata.__Il2CppFullySharedGenericType":
                return (self.ps, self.ps)
            sz = 176 if self.ps == 8 else 88
            return (sz, sz)

        base = self._class_base(ti, ctx)
        if base is None:
            return None
        off = base
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            attrs = self.tinfo(f["typeIndex"])[1] & 0xFFFF
            if attrs & (_STATIC | _LITERAL):
                continue
            sh = self.field_shape(f["typeIndex"], ctx)
            if sh is None:
                return None
            sz, a = sh
            off = align_up(off, a)
            off += sz
        return (align_up(off, self.ps), off)

    def _class_base(self, ti: int, ctx):
        td = self._td[ti]
        pi = td["parentIndex"]
        if pi == NONE_INDEX or pi < 0 or pi >= self.type_count:
            return self.header
        pty, pdata, _, pbits = self.type_at_index(pi)
        if pty == 0x1c:  # System.Object
            return self.header
        if pty == 0x11:  # invalid class parent; treat as root object
            return self.header
        if pty == 0x12:
            if pdata == ti:
                return self.header
            pr = self.class_layout(pdata, ctx)
            return None if pr is None else pr[1]
        if pty == 0x15:
            if pbits & _VALUETYPE_BIT:
                return self.header
            pr = self.geninst_class_layout(pdata, ctx)
            return None if pr is None else pr[1]
        return self.header

    # ------------------------------------------------------------------ generics
    def _gen_parts(self, gc_ptr: int):
        """Parse Il2CppGenericClass: (def_ti, def_valuetype, tuple(arg type ptrs))."""
        if gc_ptr in self._gen_memo:
            return self._gen_memo[gc_ptr]
        res = None
        ps = self.ps
        if gc_ptr and self.e.contains_vaddr(gc_ptr):
            tptr = self.e.ptr(gc_ptr)
            ci = self.e.ptr(gc_ptr + ps)
            if tptr and ci and self.e.contains_vaddr(tptr) and self.e.contains_vaddr(ci):
                gdata, gbits = self.read_type(tptr)
                gty = (gbits >> 16) & 0xFF
                if gty in (0x11, 0x12) and 0 <= gdata < len(self._td):
                    argc = self.e.u32(ci)
                    argv = self.e.ptr(ci + ps)
                    args = []
                    if argc <= 64 and argv and self.e.contains_vaddr(argv):
                        ok = True
                        for k in range(argc):
                            ap = self.e.ptr(argv + k * ps)
                            if not ap or not self.e.contains_vaddr(ap):
                                ok = False
                                break
                            args.append(ap)
                        if ok:
                            res = (gdata, gty == 0x11, tuple(args))
        self._gen_memo[gc_ptr] = res
        return res

    def _gen_ctx(self, gc_ptr: int, ctx):
        """Resolve gc's instantiation args in the outer ctx; returns (def_ti, def_vt, local_ctx)."""
        parts = self._gen_parts(gc_ptr)
        if parts is None:
            return None
        def_ti, def_vt, arg_ptrs = parts
        td = self._td[def_ti]
        gci = td["genericContainerIndex"]
        if gci == NONE_INDEX or gci >= len(self._gc):
            return None
        cont = self._gc[gci]
        if len(arg_ptrs) != cont["type_argc"]:
            return None
        start = cont["genericParameterStart"]
        local = {}
        for k, ap in enumerate(arg_ptrs):
            adata, abits = self.read_type(ap)
            sh = self.shape_from_raw(adata, abits, ctx)
            if sh is None:
                return None
            local[start + k] = sh
        return (def_ti, def_vt, local)

    def geninst_vt_shape(self, gc_ptr: int, ctx=None):
        got = self._gen_ctx(gc_ptr, ctx)
        if got is None:
            return None
        def_ti, def_vt, local = got
        return self.vt_shape(def_ti, local)

    def geninst_class_layout(self, gc_ptr: int, ctx=None):
        got = self._gen_ctx(gc_ptr, ctx)
        if got is None:
            return None
        def_ti, def_vt, local = got
        if def_vt:
            return None
        return self.class_layout(def_ti, local)

    # ------------------------------------------------------------------ offsets
    def _raw_vt_offsets_if_consistent(self, ti: int, native: int):
        """The registration fieldOffsets row for a value type when it is
        internally consistent with the native size: explicit-layout unions
        (BytesToInt, Variant, jvalue, Decimal, NumberBuffer, ...) keep an
        intact row whose overlapping offsets no sequential pass can rebuild."""
        raw = self.raw_field_offsets(ti)
        if raw is None:
            return None
        td = self._td[ti]
        end = 0
        any_inst = False
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.tinfo(f["typeIndex"])
            attrs = bits & 0xFFFF
            if attrs & _LITERAL:
                continue
            sh = self.shape_from_raw(data, bits, None)
            if sh is None:
                return None
            sz, a = sh
            v = raw[j]
            if v >= 0x1000000:
                return None
            if attrs & _STATIC:
                continue
            if v < self.header:
                return None
            rel = v - self.header
            if rel + sz > native:
                return None
            if rel + sz > end:
                end = rel + sz
            any_inst = True
        if any_inst and end <= 0:
            return None
        return raw

    def _union_instance_offsets(self, ti: int, native: int, ctx=None):
        """Explicit-layout union recovery when the fieldOffsets row is gone.
        owner[k] holds the footprint of the field holding byte k. A new field
        first takes a free aligned run; failing that it may overlay bytes of
        strictly wider fields (Color32.r/g/b/a share rgba's 4 bytes; equal
        sized fields such as FloatToUint.fVal/uVal or U.p8/p32/p64/i stack at
        offset 0)."""
        td = self._td[ti]
        owner = [0] * native
        res = {}
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.tinfo(f["typeIndex"])
            attrs = bits & 0xFFFF
            if attrs & (_LITERAL | _STATIC):
                continue
            sh = self.shape_from_raw(data, bits, ctx)
            if sh is None:
                return None
            sz, a = sh
            if sz > native:
                return None
            cands = list(range(0, native - sz + 1, a))
            pick = None
            for o in cands:
                if all(owner[o + k] == 0 for k in range(sz)):
                    pick = o
                    break
            if pick is None:
                for o in cands:
                    if all(owner[o + k] == 0 or owner[o + k] > sz for k in range(sz)):
                        pick = o
                        break
            if pick is None:
                pick = cands[0] if cands else 0
            res[j] = self.header + pick
            for k in range(sz):
                if pick + k < native and (owner[pick + k] == 0 or owner[pick + k] > sz):
                    owner[pick + k] = sz
        return res

    def field_offsets(self, ti: int, ctx=None):
        """Reconstructed field offsets (raw metadata convention: value types +16),
        or None if any instance field is unresolved. Literal/static fields are
        also laid out (statics from 0)."""
        td = self._td[ti]
        vt = self.is_valuetype(ti)
        if vt and self.is_enum(ti):
            return None
        native = None
        if vt and ctx is None and not self.is_generic_def(ti):
            row = self.clean_row(ti)
            if row is not None:
                native = row[1]
                raw = self._raw_vt_offsets_if_consistent(ti, native)
                if raw is not None:
                    return list(raw)
        out = []
        if vt:
            off = 0
            stat = 0
        else:
            base = self._class_base(ti, ctx)
            if base is None:
                return None
            off = base
            stat = 0
        for j in range(td["field_count"]):
            f = self.md.fields[td["fieldStart"] + j]
            data, bits = self.tinfo(f["typeIndex"])
            attrs = bits & 0xFFFF
            if attrs & _LITERAL:
                out.append(0)
                continue
            sh = self.shape_from_raw(data, bits, ctx)
            if sh is None:
                return None
            sz, a = sh
            if attrs & _STATIC:
                stat = align_up(stat, a)
                out.append(stat)
                stat += sz
            else:
                off = align_up(off, a)
                out.append(off + (self.header if vt else 0))
                off += sz
        if vt and native is not None and off > native:
            # sequential pass overflowed the native size: explicit union whose
            # fieldOffsets row is missing/decoy. Rebuild the overlapping slots.
            uo = self._union_instance_offsets(ti, native, ctx)
            if uo is not None:
                for j, val in uo.items():
                    out[j] = val
        return out
