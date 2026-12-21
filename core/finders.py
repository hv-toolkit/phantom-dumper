# language: Python 3.12, file: core/finders.py
# Discovery and search primitives shared by the GUI tabs and CLI tools:
# AOB patterns with ?? wildcards, InitBase/StaticClass chain derivation (capstone),
# corrected Il2CppCodeRegistration / Il2CppMetadataRegistration scan (ELF64 and
# ELF32, pointer size from elf.ptr_size), knock keyword scan, entity search and
# class layout dump.
# *The CR layout is pointer-scaled: `codeGenModulesCount` at +15*ps (+0x78 on
#  arm64 / +0x3C on arm/v7a), `codeGenModules` at +16*ps; MR type-def count at
#  +10*ps and +12*ps plus a typedef byval round-trip, so a decoy run of the
#  count cannot win. Every candidate is scored on live structure, never returned
#  on a bare pattern hit. 64-bit-only zero padding slots (+0x7C / +0x54,+0x64)
#  are skipped on 32-bit where no such padding exists.*
from __future__ import annotations

import re
import struct

from . import deps

DEFAULT_VA_BASE = 0xA80AC000  # display base for VA readouts only (never drives discovery)
_V23_XOR = 0x9E9E9E9E  # v23 masked Il2CppType records (data lo/hi + bits)

_EM_AARCH64 = 0xB7
_READABLE_KINDS = (0x11, 0x12, 0x55)  # VALUETYPE / CLASS / (generic inst typedef)

_md = None
_md_arm = None


def _capstone():
    global _md
    if _md is None:
        cap = deps.ensure("capstone", deps.CAPSTONE_SPEC)
        _md = cap.Cs(cap.CS_ARCH_ARM64, cap.CS_MODE_ARM)
    return _md


def _capstone_arm32():
    global _md_arm
    if _md_arm is None:
        cap = deps.ensure("capstone", deps.CAPSTONE_SPEC)
        _md_arm = cap.Cs(cap.CS_ARCH_ARM, cap.CS_MODE_ARM)
    return _md_arm


def va_display(e, vaddr: int, va_base: int = DEFAULT_VA_BASE) -> int:
    """Runtime VA for an image-relative vaddr: static file -> vaddr + va_base;
    flat memory dump (auto load_bias) -> vaddr + load_bias."""
    bias = int(getattr(e, "load_bias", 0) or 0)
    return vaddr + (bias if bias else va_base)


def fmt_hex(v: int) -> str:
    return "0x%X" % v if v >= 0 else str(v)


# ====================================================================== AOB
def parse_aob(pattern: str):
    """Compile a hex byte pattern with ?? wildcards into (compiled_regex, nbytes).
    Supports `??`/`?` full-byte wildcards and nibble wildcards (`A?`, `?F`)."""
    toks = pattern.replace(",", " ").split()
    if not toks:
        raise ValueError("empty AOB pattern")
    parts = []
    n = 0
    for t in toks:
        t = t.strip()
        if t in ("??", "?"):
            parts.append(b".")
            n += 1
            continue
        if len(t) != 2 or not all(c in "0123456789abcdefABCDEF?" for c in t):
            raise ValueError("bad AOB token %r (want 2 hex digits or ??)" % t)
        hi, lo = t[0], t[1]
        if hi == "?" and lo == "?":
            parts.append(b".")
        elif hi == "?":
            v = int(lo, 16)
            parts.append(b"[" + b"".join(b"\\x%02x" % ((h << 4) | v) for h in range(16)) + b"]")
        elif lo == "?":
            v = int(hi, 16) << 4
            parts.append(b"[\\x%02x-\\x%02x]" % (v, v + 0xF))
        else:
            parts.append(re.escape(bytes([int(t, 16)])))
        n += 1
    return re.compile(b"".join(parts), re.DOTALL), n


def aob_scan(e, pattern: str, scope: str = "all", limit: int = 2000,
             va_base: int = DEFAULT_VA_BASE) -> list[dict]:
    """Scan the ELF image for a byte pattern. scope: 'all' (whole file) or
    'exec' (executable PT_LOAD segments only). Returns matches with file offset,
    RVA (link-time vaddr), display VA and the matched bytes."""
    rx, n = parse_aob(pattern)
    hits = []
    if scope == "exec":
        ranges = [(s.offset, s.offset + s.filesz) for s in e.segments
                  if s.executable and s.filesz]
    else:
        ranges = [(0, len(e.data))]
    mv = memoryview(e.data)
    for start, end in ranges:
        if start >= end:
            continue
        chunk = mv[start:end]
        for m in rx.finditer(chunk):
            off = start + m.start()
            va = e.offset_to_vaddr(off)
            if va is None:
                continue
            hits.append({"offset": off, "rva": va,
                         "va": va_display(e, va, va_base),
                         "bytes": m.group(0).hex().upper()})
            if len(hits) >= limit:
                return hits
    return hits


# ====================================================================== InitBase
_REG_LDR = re.compile(
    r"^(x\d+|w\d+),\s*\[(x\d+|sp|w\d+|fp|lr)(?:,\s*#(-?(?:0x[0-9a-fA-F]+|\d+)))?\]$")
_ADRP = re.compile(r"^(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)$")


def derive_initbase(e, rva: int, max_insns: int = 160) -> dict:
    """Recover the classic IL2CPP init chain from a function entry. Dispatches
    on the ELF word size: AArch64 uses ADRP+LDR literal pages, ARM32 uses a
    literal pool with PC = instruction + 8."""
    if int(getattr(e, "ptr_size", 8) or 8) == 4:
        return _derive_initbase_arm32(e, rva, max_insns)
    return _derive_initbase_arm64(e, rva, max_insns)


_ARM_LDR_REG = re.compile(
    r"^(r\d+|lr),\s*\[pc,\s*(r\d+)(?:,\s*lsl\s*#?(\d+))?\]$")
_ARM_LDR_IMM = re.compile(
    r"^(r\d+|lr),\s*\[(r\d+|pc|sp|lr)(?:,\s*#(-?(?:0x[0-9a-fA-F]+|\d+)))?\]$")
_ARM_LDRD = re.compile(
    r"^(r\d+),\s*(r\d+),\s*\[(r\d+)(?:,\s*#(-?(?:0x[0-9a-fA-F]+|\d+)))?\]$")
_ARM_ADD_PC = re.compile(r"^(r\d+),\s*pc,\s*(r\d+)$")
_ARM_CMP = re.compile(r"^(r\d+),\s*#(?:0x[0-9a-fA-F]+|\d+)$")


def _derive_initbase_arm32(e, rva: int, max_insns: int = 160) -> dict:
    """Walk an ARM32 function and recover the IL2CPP init chain:
        ldr rX,[pc,#imm]  -> literal pool word (PC = addr + 8)
        add rX,pc,rX      -> literal + PC = absolute address (guard flag)
        ldr rX,[pc,rX]    -> GOT slot holding InitBase (offset added to PC)
        ldr rX,[rY]       -> deref InitBase -> Il2CppClass*
        ldr rX,[rY,#imm]  -> init flag (compared to zero) / StaticClass
        ldrd rX,rY,[rZ,#imm] -> InitField inside the static_fields block
    The flag load is told from the StaticClass load by what follows it: the
    flag result is `cmp`d against zero, the StaticClass result is used as a
    base register for the next load."""
    code = e.read(rva, max_insns * 4)
    if not code:
        return {"rva": rva, "ok": False, "error": "unmapped RVA 0x%X" % rva,
                "rows": [], "slot": None, "initbase": None,
                "staticclass": None, "field_offset": None, "flag_offset": None}
    md = _capstone_arm32()
    insns = list(md.disasm(code, rva))
    regs = {}
    rows = []
    slot = None
    initbase = None
    staticclass = None
    field_offset = None
    flag_offset = None
    deref_addr = None
    static_addr = None

    def _next_uses_as_base(rd):
        """Does the next meaningful instruction consume rd as a load base?"""
        for j in range(idx + 1, min(idx + 4, len(insns))):
            n = insns[j]
            if n.mnemonic in ("ldr", "ldrd", "ldrb", "ldrh", "ldm"):
                return ("[%s" % rd) in n.op_str or ("[%s," % rd) in n.op_str
        return False

    def _next_cmps(rd):
        for j in range(idx + 1, min(idx + 4, len(insns))):
            n = insns[j]
            if n.mnemonic in ("cmp", "tst", "teq") and n.op_str.startswith(rd + ","):
                return True
            if n.mnemonic in ("ldr", "ldrd", "ldrb", "bl", "b", "bx"):
                return False
        return False

    for idx, ins in enumerate(insns):
        mn, ops = ins.mnemonic, ins.op_str
        note = ""
        pc8 = (ins.address + 8) & 0xFFFFFFFF
        if mn == "ldr":
            m = _ARM_LDR_REG.match(ops)
            if m:
                rd, rm, sh = m.group(1), m.group(2), m.group(3)
                src = regs.get(rm)
                if src and "value" in src and src.get("kind") in ("lit", "rel", "addr"):
                    off = src["value"] << (int(sh) if sh else 0)
                    addr = (pc8 + off) & 0xFFFFFFFF
                    val = e.u32(addr)
                    regs[rd] = {"kind": "got", "slot": addr, "value": val}
                    if slot is None and val and e.contains_vaddr(val):
                        slot, initbase = addr, val
                        note = "GOT slot 0x%X -> InitBase 0x%X" % (addr, val)
                    else:
                        note = "GOT slot 0x%X -> 0x%X" % (addr, val)
                    rows.append({"addr": ins.address, "mnemonic": mn,
                                 "op_str": ops, "note": note})
                    continue
                regs[rd] = {"kind": "unknown"}
                rows.append({"addr": ins.address, "mnemonic": mn, "op_str": ops, "note": ""})
                continue
            m = _ARM_LDR_IMM.match(ops)
            if m:
                rd, rn, imm_s = m.group(1), m.group(2), m.group(3)
                imm = int(imm_s, 0) if imm_s else 0
                if rn == "pc":
                    addr = (pc8 + imm) & 0xFFFFFFFF
                    val = e.u32(addr)
                    regs[rd] = {"kind": "lit", "value": val}
                    note = "literal [0x%X] = 0x%X" % (addr, val)
                else:
                    src = regs.get(rn)
                    if src and src.get("kind") == "got":
                        addr = (src["value"] + imm) & 0xFFFFFFFF
                        val = e.u32(addr)
                        if imm == 0 and slot is not None and src.get("slot") == slot:
                            if deref_addr is None:
                                deref_addr = addr
                            regs[rd] = {"kind": "deref", "value": val}
                            note = "deref InitBase [0x%X]" % addr
                        else:
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                    elif src and src.get("kind") == "deref":
                        addr = (src["value"] + imm) & 0xFFFFFFFF
                        val = e.u32(addr)
                        if imm != 0 and _next_cmps(rd) and flag_offset is None:
                            flag_offset = imm
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "init flag +0x%X (compared to zero)" % imm
                        elif imm != 0 and staticclass is None and _next_uses_as_base(rd):
                            staticclass = imm
                            static_addr = addr
                            regs[rd] = {"kind": "static", "value": val, "off": imm}
                            note = "StaticClass +0x%X (load [0x%X])" % (imm, addr)
                        elif imm != 0 and staticclass is not None and field_offset is None:
                            field_offset = imm
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "field offset +0x%X (load [0x%X])" % (imm, addr)
                        else:
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                    elif src and src.get("kind") == "static":
                        addr = (src["value"] + imm) & 0xFFFFFFFF
                        val = e.u32(addr)
                        if imm != 0 and field_offset is None:
                            field_offset = imm
                            note = "field offset +0x%X (load [0x%X])" % (imm, addr)
                        else:
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                        regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                    elif src and src.get("kind") in ("addr", "lit", "ptr") and "value" in src:
                        addr = (src["value"] + imm) & 0xFFFFFFFF
                        val = e.u32(addr)
                        regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                        note = "load [0x%X] -> 0x%X" % (addr, val)
                    else:
                        regs[rd] = {"kind": "unknown"}
                rows.append({"addr": ins.address, "mnemonic": mn, "op_str": ops, "note": note})
                continue
        elif mn == "ldrd":
            m = _ARM_LDRD.match(ops)
            if m:
                rd, rd2, rn, imm_s = m.group(1), m.group(2), m.group(3), m.group(4)
                imm = int(imm_s, 0) if imm_s else 0
                src = regs.get(rn)
                if src and src.get("kind") == "static":
                    addr = (src["value"] + imm) & 0xFFFFFFFF
                    val = e.u32(addr)
                    if imm != 0 and field_offset is None:
                        field_offset = imm
                        note = "field offset +0x%X (ldrd [0x%X] -> 0x%X)" % (imm, addr, val)
                    else:
                        note = "ldrd [0x%X] -> 0x%X" % (addr, val)
                    regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                    if rd2 != "pc":
                        regs[rd2] = {"kind": "ptr", "value": e.u32(addr + 4), "addr": addr + 4}
        elif mn == "add":
            m = _ARM_ADD_PC.match(ops)
            if m:
                rd, rm = m.group(1), m.group(2)
                src = regs.get(rm)
                if src and "value" in src:
                    val = (pc8 + src["value"]) & 0xFFFFFFFF
                    regs[rd] = {"kind": "addr", "value": val}
                    note = "addr 0x%X" % val
        elif mn in ("ldrb", "ldrh", "ldrsb", "ldrsh"):
            m = _ARM_LDR_IMM.match(ops)
            if m:
                rd, rn, imm_s = m.group(1), m.group(2), m.group(3)
                imm = int(imm_s, 0) if imm_s else 0
                src = regs.get(rn)
                if src and "value" in src:
                    addr = (src["value"] + imm) & 0xFFFFFFFF
                    val = e.u32(addr) & (0xFF if mn == "ldrb" or mn == "ldrsb" else 0xFFFF)
                    regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                    note = "%s [0x%X] = 0x%X" % (mn, addr, val)
        elif mn in ("bl", "blx"):
            note = "call %s" % ops
        rows.append({"addr": ins.address, "mnemonic": mn, "op_str": ops, "note": note})
        if mn in ("pop", "ldm") and "pc" in ops and field_offset is not None:
            break
        if mn == "bx" and ops.strip() == "lr" and field_offset is not None:
            break
    ok = slot is not None and initbase is not None
    return {"rva": rva, "ok": ok, "rows": rows, "slot": slot, "initbase": initbase,
            "staticclass": staticclass, "field_offset": field_offset,
            "flag_offset": flag_offset, "deref_addr": deref_addr,
            "static_addr": static_addr,
            "error": None if ok else "no GOT slot/InitBase chain found"}


def _derive_initbase_arm64(e, rva: int, max_insns: int = 160) -> dict:
    """Walk a function linearly and recover the classic IL2CPP init chain:
        ADRP+LDR xN,[page,#slot]  -> GOT slot holding InitBase
        LDR xM,[xN]               -> deref InitBase
        LDR xM,[xM,#imm]          -> StaticClass offset (64-bit load only)
        LDR xM,[xM,#imm]          -> field offset
    Only 64-bit `ldr x` loads advance the offsets, so the 32-bit init-flag load
    (e.g. ldr w8,[x0,#0xe0]) is reported separately and never mistaken for
    StaticClass."""
    code = e.read(rva, max_insns * 4)
    if not code:
        return {"rva": rva, "ok": False, "error": "unmapped RVA 0x%X" % rva,
                "rows": [], "slot": None, "initbase": None,
                "staticclass": None, "field_offset": None, "flag_offset": None}
    md = _capstone()
    regs = {}
    rows = []
    slot = None
    initbase = None
    staticclass = None
    field_offset = None
    flag_offset = None
    deref_addr = None
    static_addr = None
    for ins in md.disasm(code, rva):
        mn, ops = ins.mnemonic, ins.op_str
        note = ""
        if mn == "adrp":
            m = _ADRP.match(ops)
            if m:
                rd, page = m.group(1), int(m.group(2), 0)
                regs[rd] = {"kind": "page", "value": page}
                note = "page 0x%X" % page
        elif mn == "ldr":
            m = _REG_LDR.match(ops)
            if m:
                rd, rn, imm_s = m.group(1), m.group(2), m.group(3)
                imm = int(imm_s, 0) if imm_s else 0
                is64 = rd.startswith("x")
                src = regs.get(rn)
                if is64:
                    if src and src["kind"] == "page":
                        addr = src["value"] + imm
                        val = e.u64(addr)
                        regs[rd] = {"kind": "got", "slot": addr, "value": val}
                        if slot is None and val and e.contains_vaddr(val):
                            slot, initbase = addr, val
                            note = "GOT slot 0x%X -> InitBase 0x%X" % (addr, val)
                        else:
                            note = "GOT slot 0x%X -> 0x%X" % (addr, val)
                    elif src and src["kind"] == "got":
                        addr = src["value"] + imm
                        val = e.u64(addr)
                        if imm == 0 and src.get("slot") == slot:
                            if deref_addr is None:
                                deref_addr = addr
                            regs[rd] = {"kind": "deref", "value": val}
                            note = "deref InitBase [0x%X]" % addr
                        else:
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                    elif src and src["kind"] == "deref":
                        addr = src["value"] + imm
                        val = e.u64(addr)
                        if imm != 0 and staticclass is None:
                            staticclass = imm
                            static_addr = addr
                            regs[rd] = {"kind": "static", "value": val, "off": imm}
                            note = "StaticClass +0x%X (load [0x%X])" % (imm, addr)
                        else:
                            regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                    elif src and src["kind"] == "static":
                        addr = src["value"] + imm
                        val = e.u64(addr)
                        if imm != 0 and field_offset is None:
                            field_offset = imm
                            note = "field offset +0x%X (load [0x%X])" % (imm, addr)
                        else:
                            note = "load [0x%X] -> 0x%X" % (addr, val)
                        regs[rd] = {"kind": "ptr", "value": val, "addr": addr}
                    else:
                        regs[rd] = {"kind": "unknown"}
                else:
                    # 32-bit load: report the init flag but never advance offsets
                    if src and src["kind"] == "deref" and imm != 0 and flag_offset is None:
                        flag_offset = imm
                        note = "init flag +0x%X (32-bit)" % imm
        rows.append({"addr": ins.address, "mnemonic": mn, "op_str": ops, "note": note})
        if mn == "ret" and (field_offset is not None or len(rows) > 24):
            break
    ok = slot is not None and initbase is not None
    return {"rva": rva, "ok": ok, "rows": rows, "slot": slot, "initbase": initbase,
            "staticclass": staticclass, "field_offset": field_offset,
            "flag_offset": flag_offset, "deref_addr": deref_addr,
            "static_addr": static_addr,
            "error": None if ok else "no GOT slot/InitBase chain found"}


# ---------------------------------------------------------------- descriptor chain
# Custom protected builds do not have the classic `InitBase` GOT slot: the
# singleton accessor loads an Il2CppMethodRef descriptor out of a metadataUsages
# BSS slot and calls a descriptor resolver. The two struct offsets below are the
# only non-code facts: they come from the live runtime capture
# (runtime_codm_1.0.60/RUNTIME_OFFSETS.md, custom 0x434F446D Il2CppClass layout),
# because the resolver itself is runtime-decrypted on disk.
_V23_DESC_CLASS_OFF = 0x18          # Il2CppMethodRef -> holder Il2CppClass*
_V23_DESC_STATIC_FIELDS_OFF = 0x78  # custom Il2CppClass -> static_fields
_A64_ADRP_LDR = re.compile(
    r"^(x\d+|w\d+),\s*\[(x\d+)(?:,\s*#(-?(?:0x[0-9a-fA-F]+|\d+)))?\]!?$")
_DESCRIPTOR_METHOD_NAMES = ("get_LocalPlayerDS", "get_Instance")


def _in_image(e, vaddr: int) -> bool:
    """True when `vaddr` falls in a PT_LOAD extent, including the BSS tail
    (memsz > filesz). contains_vaddr only covers file-backed bytes, which is
    wrong for metadataUsages slots living in .bss."""
    if not vaddr:
        return False
    for s in e.segments:
        if s.vaddr <= vaddr < s.vaddr + s.memsz:
            return True
    return False


def _a64_usage_slot(insns):
    """First `adrp xR,#page` + `ldr xN,[xR,#imm]` pair -> (slot RVA, index, base
    register). A load off an ADRP page is a global/metadata-usage slot."""
    pages = {}
    for i, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            parts = [t.strip() for t in ins.op_str.split(",", 1)]
            if len(parts) == 2:
                try:
                    pages[parts[0]] = int(parts[1].lstrip("#"), 0)
                except ValueError:
                    pass
        elif ins.mnemonic == "ldr":
            m = _A64_ADRP_LDR.match(ins.op_str)
            if m and m.group(2) in pages:
                imm = int(m.group(3), 0) if m.group(3) else 0
                return (pages[m.group(2)] + imm) & 0xFFFFFFFF, i, m.group(2)
    return None, -1, None


def _a64_tail_field_offset(e, tail_rva):
    """First 64-bit load in the tail accessor whose base is not an ADRP page,
    carrying a non-zero displacement: the singleton field read."""
    md = _capstone()
    pages = set()
    for ins in md.disasm(e.read(tail_rva, 192), tail_rva):
        if ins.mnemonic == "adrp":
            parts = [t.strip() for t in ins.op_str.split(",", 1)]
            if parts:
                pages.add(parts[0])
        elif ins.mnemonic == "ldr":
            m = _A64_ADRP_LDR.match(ins.op_str)
            if not m or m.group(2) in pages:
                continue
            imm = int(m.group(3), 0) if m.group(3) else 0
            if 0 < imm < 0x10000:
                return imm
    return None


def derive_descriptor_chain(ic, max_candidates: int = 4000) -> dict:
    """v23+ protected build: recover the descriptor-based InitBase chain.

    trigger accessor -> `adrp`+`ldr` gives the metadataUsages BSS slot RVA; the
    following `bl` is the descriptor resolver; the tail `b` is the singleton
    field accessor whose first displaced load gives the field offset; the usage
    index is found by scanning MR's metadataUsages array for the slot RVA.

    Returns None when the build has no such chain (v29+ or no match)."""
    e, md = ic.e, ic.md
    if getattr(md, "version", 0) > 24:
        return None
    ps = int(getattr(ic, "ps", 8) or 8)
    if ps != 8:
        return None
    MR = int(getattr(ic, "mr", 0) or 0)
    if not MR:
        return None
    usages_ptr = e.ptr(MR + 15 * ps)
    usages_count = e.u32(MR + 14 * ps)
    if usages_ptr:
        # On a memory dump every relocated pointer is an absolute VA; the slot
        # RVAs below are image-relative, so normalize before comparing.
        usages_ptr = e._norm_vaddr(usages_ptr)
    if not (usages_ptr and e.contains_vaddr(usages_ptr) and usages_count):
        return None
    cap = _capstone()
    usage_dest = None
    checked = 0
    # Try get_LocalPlayerDS candidates before get_Instance so the singleton
    # accessor that carries the field read wins deterministically.
    for want in _DESCRIPTOR_METHOD_NAMES:
        for ti, td in enumerate(md.type_defs):
            if td["method_count"] == 0:
                continue
            for j in range(td["method_count"]):
                m = md.methods[td["methodStart"] + j]
                if md.string(m["nameIndex"]) != want:
                    continue
                checked += 1
                if checked > max_candidates * 8:
                    break
                ptr = ic.method_pointer(ti, m)
                if not ptr:
                    continue
                rva = ic.method_rva(ptr)
                if not e.contains_vaddr(rva):
                    continue
                insns = list(cap.disasm(e.read(rva, 128), rva))
                slot, at, base_reg = _a64_usage_slot(insns)
                if slot is None or not _in_image(e, slot):
                    continue
                # helper: first `bl` after the usage load
                helper = None
                for n in insns[at + 1:at + 4]:
                    if n.mnemonic == "bl":
                        try:
                            helper = int(n.op_str.strip().lstrip("#"), 0)
                        except ValueError:
                            helper = None
                        break
                # tail: unconditional branch to the singleton accessor
                tail = None
                for n in insns[at + 1:]:
                    if n.mnemonic == "b":
                        try:
                            tail = int(n.op_str.strip().lstrip("#"), 0)
                        except ValueError:
                            tail = None
                        break
                if not (helper and tail and _in_image(e, helper) and _in_image(e, tail)):
                    continue
                field_offset = _a64_tail_field_offset(e, tail)
                if field_offset is None:
                    continue
                # usage index: metadataUsages[d] == slot RVA (built once)
                if usage_dest is None:
                    usage_dest = {}
                    for d in range(usages_count):
                        v = e.ptr(usages_ptr + d * ps)
                        if v:
                            v = e._norm_vaddr(v)
                            if v not in usage_dest:
                                usage_dest[v] = d
                dest = usage_dest.get(slot)
                if dest is None:
                    continue
                return {
                "kind": "descriptor",
                "ok": True,
                "rva": rva,
                "method": "%s::%s" % (md.type_name(ti), md.string(m["nameIndex"])),
                "slot": slot,
                "initbase": slot,
                "dest": dest,
                "usages_ptr": usages_ptr,
                "usages_count": usages_count,
                "bss_base": slot - dest * ps,
                "helper": helper,
                "tail": tail,
                "desc_class": _V23_DESC_CLASS_OFF,
                "staticclass": _V23_DESC_STATIC_FIELDS_OFF,
                "field_offset": field_offset,
                "flag_offset": None,
                "deref_addr": None,
                "static_addr": None,
                "error": None,
                "rows": [],
            }
    return None


def format_initbase(res: dict, va_base: int = DEFAULT_VA_BASE) -> str:
    lines = []
    head = "[*] InitBase derivation — RVA 0x%X" % res["rva"]
    if res.get("method"):
        m = res["method"]
        head += "  (%s::%s)" % (m["type"], m["name"])
    lines.append(head)
    for r in res.get("rows", []):
        ln = "    0x%X  %-8s %s" % (r["addr"], r["mnemonic"], r["op_str"])
        if r.get("note"):
            ln = "%-58s ; %s" % (ln, r["note"])
        lines.append(ln)
    lines.append("")
    lines.append("InitBase     : %s" % ("0x%08X" % res["initbase"] if res.get("initbase") is not None else "-"))
    lines.append("GOT slot     : %s" % (fmt_hex(res["slot"]) if res.get("slot") is not None else "-"))
    lines.append("StaticClass  : %s" % ("+0x%X" % res["staticclass"] if res.get("staticclass") is not None else "-"))
    lines.append("Field offset : %s" % ("+0x%X" % res["field_offset"] if res.get("field_offset") is not None else "-"))
    if res.get("flag_offset") is not None:
        lines.append("Init flag    : +0x%X (32-bit, ignored for StaticClass)" % res["flag_offset"])
    lines.append("Verified     : %s" % ("yes (GOT -> InitBase -> deref -> StaticClass -> field)"
                                       if res.get("ok") and res.get("staticclass") is not None
                                       and res.get("field_offset") is not None else "partial"))
    return "\n".join(lines)


# ====================================================================== registrations
def _decode_type_slot(e, tptr: int, ps: int, v23: bool, ntd: int = 0):
    """(data, bits) of an Il2CppType record. v23 builds may mask the whole
    record with XOR 0x9E9E9E9E or keep a masked shadow copy at +0x10000; plain
    (relocation-resolved), masked and shadow forms are validated on the payload
    so a random byte pattern cannot pass on kind alone."""
    b = e.read(tptr, ps + 4)
    if len(b) < ps + 4:
        return (0, 0)
    if ps == 8:
        raw_data = struct.unpack_from("<Q", b, 0)[0]
        bits = struct.unpack_from("<I", b, 8)[0]
        mask = _V23_XOR | (_V23_XOR << 32)
    else:
        raw_data = struct.unpack_from("<I", b, 0)[0]
        bits = struct.unpack_from("<I", b, 4)[0]
        mask = _V23_XOR
    data = e.uptr(tptr)

    def _ok(d, bt):
        k = (bt >> 16) & 0xFF
        if not (1 <= k <= 0x1F):
            return False
        if v23 and ntd:
            if k in (0x11, 0x12) and not (0 <= d < ntd):
                return False
            if k in (0x14, 0x15, 0x1D, 0x0F, 0x10) and not (
                    0 < d < (1 << 32) and e.contains_vaddr(d)):
                return False
            if k in (0x13, 0x1E) and not (0 <= d < 0x100000):
                return False
        return True

    if not v23:
        return data, bits
    if _ok(data, bits):
        return data, bits
    xd, xb = raw_data ^ mask, bits ^ _V23_XOR
    if _ok(xd, xb):
        return xd, xb
    sp = tptr + 0x10000
    if e.contains_vaddr(sp):
        sb = e.read(sp, ps + 4)
        if len(sb) == ps + 4:
            if ps == 8:
                sraw = struct.unpack_from("<Q", sb, 0)[0]
                sbits = struct.unpack_from("<I", sb, 8)[0]
            else:
                sraw = struct.unpack_from("<I", sb, 0)[0]
                sbits = struct.unpack_from("<I", sb, 4)[0]
            sx, sxb = sraw ^ mask, sbits ^ _V23_XOR
            if _ok(sx, sxb):
                return sx, sxb
            sd = e.uptr(sp)
            if _ok(sd, sbits):
                return sd, sbits
    return (0, 0)


def _v23_method_pointer_count(md) -> int:
    """Number of v23 methods that carry a methodPointers slot (methodIndex != -1)."""
    return sum(1 for m in md.methods if m.get("methodIndex", 0xFFFFFFFF) != 0xFFFFFFFF)


def find_code_registration_v23(e, md) -> list[dict]:
    """v23 Il2CppCodeRegistration: eight (count, pointer) pairs starting with
    the global methodPointers array, whose count equals the number of methods
    with a valid methodIndex. Scan writable segments for that count, require
    the array mapped and a sample of entries landing in executable segments."""
    ps = int(getattr(e, "ptr_size", 8) or 8)
    count = _v23_method_pointer_count(md)
    if count <= 0:
        return []
    pat = struct.pack("<I", count)
    out = []
    for seg in e.segments:
        if not seg.writable:
            continue
        pos, end = seg.offset, seg.offset + seg.filesz
        while True:
            hit = e.data.find(pat, pos, end)
            if hit < 0:
                break
            pos = hit + 1
            if hit % ps:
                continue
            va = e.offset_to_vaddr(hit)
            if va is None:
                continue
            tbl = e.ptr(va + ps)
            if not (tbl and e.contains_vaddr(tbl)):
                continue
            idxs = sorted({0, 1, 2, count // 4, count // 2, (3 * count) // 4, count - 1})
            good = tot = 0
            for ix in idxs:
                if not (0 <= ix < count):
                    continue
                v = e.ptr(tbl + ix * ps)
                tot += 1
                if v and e.is_exec_vaddr(v):
                    good += 1
            if not tot or good < max(1, (tot * 2) // 3):
                continue
            pairs_ok = 0
            for k in range(1, 8):
                c = e.u32(va + (2 * k) * ps)
                p = e.ptr(va + (2 * k + 1) * ps)
                if c == 0 or (p and e.contains_vaddr(p)):
                    pairs_ok += 1
            if pairs_ok < 6:
                continue
            out.append({"va": va, "method_pointers": tbl, "count": count,
                        "pairs_ok": pairs_ok, "score": (good, pairs_ok)})
    out.sort(key=lambda c: c["score"], reverse=True)
    return out


def find_code_registration(e, md) -> list[dict]:
    """Scan writable segments for Il2CppCodeRegistration:
    count at +15*ps (image count 49 on MAX v8a; 4-byte count), +0x7c zero on
    64-bit, pointer table at +16*ps. A candidate must resolve every module
    pointer and score on image-name matches plus valid module structs
    (count>0, mapped pointer table)."""
    names = {md.image_name(i) for i in range(len(md.images))}
    count = len(md.images)
    ps = int(getattr(e, "ptr_size", 8) or 8)
    if count <= 0 or count > 0x10000:
        return []
    pat = struct.pack("<I", count)
    out = []
    for seg in e.segments:
        if not seg.writable:
            continue
        pos, end = seg.offset, seg.offset + seg.filesz
        while True:
            hit = e.data.find(pat, pos, end)
            if hit < 0:
                break
            pos = hit + 1
            start = hit - 15 * ps
            if start < seg.offset or (start % ps):
                continue
            va = e.offset_to_vaddr(start)
            if va is None:
                continue
            if ps == 8 and e.u32(va + 0x7C) != 0:
                continue
            arr = e.ptr(va + 16 * ps)
            if not arr or not e.contains_vaddr(arr):
                continue
            mods = [e.ptr(arr + i * ps) for i in range(count)]
            if not all(m and e.contains_vaddr(m) for m in mods):
                continue
            name_ok = 0
            valid_mods = 0
            for m in mods:
                np = e.ptr(m)
                nm = e.cstr(np, 128) if np and e.contains_vaddr(np) else ""
                if nm in names:
                    name_ok += 1
                c = e.u32(m + ps)
                pt = e.ptr(m + 2 * ps)
                if 0 < c < 1_000_000 and pt and e.contains_vaddr(pt):
                    valid_mods += 1
            if name_ok >= max(1, count // 4) or valid_mods >= count:
                out.append({"va": va, "name_matches": name_ok, "valid_modules": valid_mods,
                            "module_count": count, "modules_ptr": arr,
                            "score": (valid_mods, name_ok)})
    out.sort(key=lambda c: c["score"], reverse=True)
    return out


def find_metadata_registration(e, md) -> list[dict]:
    """Scan writable segments for Il2CppMetadataRegistration: typeDef count at
    +10*ps and +12*ps (64-bit also zeros at +10*ps+4 / +12*ps+4), typesCount at
    +6*ps in range, type table + fieldOffsets + typeDefSizes mapped, and a
    sample of typedefs round-trips through byvalTypeIndex -> Il2CppType
    (data == ti, readable kind)."""
    td_count = len(md.type_defs)
    ps = int(getattr(e, "ptr_size", 8) or 8)
    if td_count <= 0:
        return []
    v23 = getattr(md, "version", 0) <= 24
    sample = sorted({min(td_count - 1, (td_count * k) // 24) for k in range(24)})
    pat = struct.pack("<I", td_count)
    out = []
    for seg in e.segments:
        if not seg.writable:
            continue
        pos, end = seg.offset, seg.offset + seg.filesz
        while True:
            hit = e.data.find(pat, pos, end)
            if hit < 0:
                break
            pos = hit + 1
            start = hit - 10 * ps
            if start < seg.offset or (start % ps):
                continue
            va = e.offset_to_vaddr(start)
            if va is None:
                continue
            if not (e.u32(va + 10 * ps) == td_count and e.u32(va + 12 * ps) == td_count):
                continue
            if ps == 8 and not (e.u32(va + 0x54) == 0 and e.u32(va + 0x64) == 0):
                continue
            tc = e.u32(va + 6 * ps)
            tp = e.ptr(va + 7 * ps)
            if not (0 < tc < 8_000_000 and tp and e.contains_vaddr(tp)):
                continue
            fo = e.ptr(va + 11 * ps)
            sz = e.ptr(va + 13 * ps)
            if not (fo and e.contains_vaddr(fo) and sz and e.contains_vaddr(sz)):
                continue
            good = tested = 0
            for ti in sample:
                byv = md.type_defs[ti]["byvalTypeIndex"]
                if not (0 <= byv < tc):
                    continue
                tptr = e.ptr(tp + byv * ps)
                if not (tptr and e.contains_vaddr(tptr)):
                    continue
                tested += 1
                data, bits = _decode_type_slot(e, tptr, ps, v23, td_count)
                if data == ti and ((bits >> 16) & 0xFF) in _READABLE_KINDS:
                    good += 1
            if tested >= 4 and good >= max(3, (tested * 3) // 5):
                out.append({"va": va, "good": good, "sampled": tested,
                            "types_count": tc, "types_ptr": tp, "field_offsets": fo,
                            "sizes_ptr": sz, "score": good})
    out.sort(key=lambda c: c["score"], reverse=True)
    return out


def find_registrations(e, md) -> dict:
    if getattr(md, "version", 0) <= 24:
        crs = find_code_registration_v23(e, md)
    else:
        crs = find_code_registration(e, md)
    mrs = find_metadata_registration(e, md)
    return {"cr": crs, "mr": mrs,
            "cr_best": crs[0]["va"] if crs else None,
            "mr_best": mrs[0]["va"] if mrs else None}


# ====================================================================== method lookup
def _method_pointer_fast(ic, mo, m, ti=None) -> int:
    if getattr(ic.md, "version", 0) <= 24:
        return ic.method_pointer(ti, m) if ti is not None else 0
    rid = m["token"] & 0xFFFFFF
    if rid < 1 or rid > mo["count"]:
        return 0
    return ic.e.ptr(mo["ptbl"] + (rid - 1) * ic.ps)


def _rva_to_method_v23(ic, rva: int):
    md = ic.md
    mp = getattr(ic, "_v23_mp", None)
    if not mp:
        return None
    ptr = rva + ic.base
    mi = ic._v23_ptr_index().get(ptr)
    if mi is None:
        return None
    hit = ic._v23_method_by_index().get(mi)
    if not hit:
        return None
    ti, m = hit
    return {"ti": ti, "type": md.type_name(ti),
            "name": md.string(m["nameIndex"]), "rva": rva, "ptr": ptr,
            "token": m["token"]}


def rva_to_method(ic, rva: int):
    """Resolve a function RVA back to its metadata method (first live match)."""
    md = ic.md
    base = ic.base
    if getattr(md, "version", 0) <= 24:
        return _rva_to_method_v23(ic, rva)
    for ti, td in enumerate(md.type_defs):
        mc = td["method_count"]
        if not mc:
            continue
        ii = ic.image_of_type(ti)
        mo = ic.module_of_image(ii) if ii >= 0 else None
        if not mo:
            continue
        for j in range(mc):
            m = md.methods[td["methodStart"] + j]
            ptr = _method_pointer_fast(ic, mo, m, ti)
            if ptr and (ptr - base) == rva:
                return {"ti": ti, "type": md.type_name(ti),
                        "name": md.string(m["nameIndex"]), "rva": rva, "ptr": ptr,
                        "token": m["token"]}
    return None


def resolve_method(ic, query: str):
    """Accepts a hex/number RVA or a method name / Type::Method (exact first,
    then substring). Returns the match dict or None."""
    q = (query or "").strip()
    if not q:
        return None
    try:
        if q.lower().startswith("0x"):
            return rva_to_method(ic, int(q, 16))
        if q.isdigit():
            return rva_to_method(ic, int(q, 10))
    except ValueError:
        pass
    md = ic.md
    ql = q.lower()
    owner_q, meth_q = None, ql
    if "::" in ql:
        owner_q, meth_q = ql.rsplit("::", 1)
    fallback = None
    for ti, td in enumerate(md.type_defs):
        mc = td["method_count"]
        if not mc:
            continue
        tname = md.type_name(ti)
        tl = tname.lower()
        short = md.string(td["nameIndex"]).lower()
        if owner_q is not None:
            if not (tl == owner_q or tl.endswith("." + owner_q) or tl.endswith("." + owner_q)
                    or short == owner_q or tl == owner_q.replace("::", ".")):
                continue
        for j in range(mc):
            m = md.methods[td["methodStart"] + j]
            nm = md.string(m["nameIndex"])
            nl = nm.lower()
            hit = (nl == meth_q) if owner_q is not None else (nl == ql)
            if not hit and owner_q is None and ql in nl:
                # substring match only as a fallback
                ptr = ic.method_pointer(ti, m)
                if ptr and fallback is None:
                    fallback = {"ti": ti, "type": tname, "name": nm,
                                "rva": ptr - ic.base, "ptr": ptr, "token": m["token"]}
                continue
            if hit:
                ptr = ic.method_pointer(ti, m)
                if ptr:
                    return {"ti": ti, "type": tname, "name": nm,
                            "rva": ptr - ic.base, "ptr": ptr, "token": m["token"]}
                if fallback is None:
                    fallback = {"ti": ti, "type": tname, "name": nm,
                                "rva": None, "ptr": 0, "token": m["token"]}
    return fallback


# ====================================================================== entities
def find_type(ic, query: str):
    """Resolve a type by full name, short name, or unique substring. Returns ti or None."""
    q = (query or "").strip()
    if not q:
        return None
    md = ic.md
    if q.isdigit() and int(q) < len(md.type_defs):
        return int(q)
    ql = q.lower()
    short_hit = None
    sub_hit = None
    for ti, td in enumerate(md.type_defs):
        full = md.type_name(ti)
        short = md.string(td["nameIndex"])
        if full == q or full.lower() == ql:
            return ti
        if short.lower() == ql and short_hit is None:
            short_hit = ti
        if sub_hit is None and ql in full.lower():
            sub_hit = ti
    return short_hit if short_hit is not None else sub_hit


def search_entities(ic, query: str, kind: str = "all", limit: int = 250) -> dict:
    """Case-insensitive substring search over type names, method names
    (Type::Method aware) and field names. kind: all|classes|methods|fields."""
    md = ic.md
    q = (query or "").strip().lower()
    out = {"query": query, "classes": [], "methods": [], "fields": [],
           "counts": {"classes": 0, "methods": 0, "fields": 0}}
    if not q:
        return out
    want_cls = kind in ("all", "classes")
    want_m = kind in ("all", "methods")
    want_f = kind in ("all", "fields")
    base = ic.base
    for ti, td in enumerate(md.type_defs):
        tname = md.type_name(ti)
        if want_cls and q in tname.lower():
            out["counts"]["classes"] += 1
            if len(out["classes"]) < limit:
                kind_s = "enum" if ic.is_enum(ti) else ("struct" if ic.is_valuetype(ti)
                                                        else ("interface" if ic.is_interface(ti) else "class"))
                out["classes"].append({"ti": ti, "name": tname, "kind": kind_s,
                                       "image": ic.image_name_of_type(ti),
                                       "token": td["token"], "fields": td["field_count"],
                                       "methods": td["method_count"]})
        if want_m and td["method_count"]:
            tl = tname.lower()
            for j in range(td["method_count"]):
                m = md.methods[td["methodStart"] + j]
                nm = md.string(m["nameIndex"])
                if q in nm.lower() or q in (tl + "::" + nm.lower()):
                    out["counts"]["methods"] += 1
                    if len(out["methods"]) < limit:
                        ptr = ic.method_pointer(ti, m)
                        rva = (ptr - base) if ptr else 0
                        out["methods"].append({
                            "ti": ti, "type": tname, "name": nm,
                            "rva": rva, "va": va_display(ic.e, rva) if rva else 0,
                            "offset": ic.e.vaddr_to_offset(ptr if ptr else 0) or 0,
                            "token": m["token"], "live": bool(ptr)})
        if want_f and td["field_count"]:
            for j in range(td["field_count"]):
                f = md.fields[td["fieldStart"] + j]
                nm = md.string(f["nameIndex"])
                if q in nm.lower():
                    out["counts"]["fields"] += 1
                    if len(out["fields"]) < limit:
                        out["fields"].append({"ti": ti, "type": tname, "name": nm})
    return out


def knock_scan(ic, keyword: str = "knock", limit: int = 2000,
               include_enums: bool = False) -> dict:
    """Keyword scan over class fields (real layout offsets via field_offsets;
    enum fields skipped unless include_enums) and methods (RVA / VA / file
    offset, live flag). Returns fields + methods lists."""
    md = ic.md
    kw = (keyword or "").strip().lower()
    res = {"keyword": keyword, "fields": [], "methods": [], "field_total": 0,
           "method_total": 0, "live_in_methods": 0}
    if not kw:
        return res
    base = ic.base
    e = ic.e
    for ti, td in enumerate(md.type_defs):
        tname = md.type_name(ti)
        fc = td["field_count"]
        if fc:
            is_enum = ic.is_enum(ti)
            if is_enum and not include_enums:
                fc = 0
            offs = None
            for j in range(fc):
                f = md.fields[td["fieldStart"] + j]
                nm = md.string(f["nameIndex"])
                if kw not in nm.lower():
                    continue
                res["field_total"] += 1
                if len(res["fields"]) >= limit:
                    continue
                if is_enum:
                    res["fields"].append({"ti": ti, "type": tname, "name": nm,
                                          "type_name": ic.name_of(*ic.L.tinfo(f["typeIndex"])),
                                          "offset": None, "enum": True})
                    continue
                if offs is None:
                    offs = ic.field_offsets(ti)
                data, bits = ic.L.tinfo(f["typeIndex"])
                attrs = bits & 0xFFFF
                res["fields"].append({
                    "ti": ti, "type": tname, "name": nm,
                    "type_name": ic.name_of(data, bits),
                    "offset": offs[j] if j < len(offs) else None,
                    "modifiers": ic.field_modifiers(attrs).strip(),
                    "static": bool(attrs & 0x10), "enum": False})
        mc = td["method_count"]
        if mc:
            for j in range(mc):
                m = md.methods[td["methodStart"] + j]
                nm = md.string(m["nameIndex"])
                if kw not in nm.lower():
                    continue
                res["method_total"] += 1
                ptr = ic.method_pointer(ti, m)
                if ptr:
                    res["live_in_methods"] += 1
                if len(res["methods"]) >= limit:
                    continue
                rva = (ptr - base) if ptr else 0
                res["methods"].append({
                    "ti": ti, "type": tname, "name": nm,
                    "rva": rva, "va": va_display(e, rva) if rva else 0,
                    "offset": e.vaddr_to_offset(ptr) if ptr else None,
                    "token": m["token"], "live": bool(ptr)})
    return res


# ====================================================================== class layout
def _type_kind(ic, ti: int) -> str:
    if ic.is_interface(ti):
        return "interface"
    if ic.is_enum(ti):
        return "enum"
    if ic.is_valuetype(ti):
        return "struct"
    return "class"


def class_layout(ic, target, va_base: int = DEFAULT_VA_BASE) -> dict | None:
    """Structured layout for one type (ti or name/query): header, real field
    offsets (rebuilt via Layout when the registration table is corrupt), methods
    with RVA/VA/file offset and signatures."""
    ti = target if isinstance(target, int) else find_type(ic, str(target))
    if ti is None or not (0 <= ti < len(ic.md.type_defs)):
        return None
    md, e, base = ic.md, ic.e, ic.base
    td = md.type_defs[ti]
    tname = md.type_name(ti)
    offs = ic.field_offsets(ti) if td["field_count"] else []
    fields = []
    for j in range(td["field_count"]):
        f = md.fields[td["fieldStart"] + j]
        nm = md.string(f["nameIndex"])
        data, bits = ic.L.tinfo(f["typeIndex"])
        attrs = bits & 0xFFFF
        fields.append({
            "index": j, "name": nm, "type": ic.name_of(data, bits),
            "offset": offs[j] if j < len(offs) else None,
            "modifiers": ic.field_modifiers(attrs).strip(),
            "static": bool(attrs & 0x10), "literal": bool(attrs & 0x40),
            "token": f["token"]})
    methods = []
    live = 0
    for j in range(td["method_count"]):
        m = md.methods[td["methodStart"] + j]
        nm = md.string(m["nameIndex"])
        ptr = ic.method_pointer(ti, m)
        rva = (ptr - base) if ptr else 0
        if ptr:
            live += 1
        try:
            ret, params = ic.method_signature_parts(m)
        except Exception:
            ret, params = "?", []
        methods.append({
            "index": j, "name": ic.method_name_with_generics(m), "rva": rva,
            "va": va_display(e, rva, va_base) if rva else 0,
            "offset": e.vaddr_to_offset(ptr) if ptr else None,
            "live": bool(ptr), "token": m["token"],
            "modifiers": ic.method_modifiers(m["flags"]).strip(),
            "return": ret, "params": params, "slot": m["slot"]})
    layer = {
        "ti": ti, "kind": _type_kind(ic, ti), "namespace": md.string(td["namespaceIndex"]),
        "name": md.string(td["nameIndex"]), "full_name": tname, "token": td["token"],
        "image": ic.image_name_of_type(ti), "flags": td["flags"],
        "parent_ti": td["parentIndex"], "parent": ic.name_of(*ic.L.tinfo(td["parentIndex"])) if td.get("parentIndex", -1) != 0xFFFFFFFF else "",
        "field_count": td["field_count"], "method_count": td["method_count"], "live_methods": live,
        "properties": td["property_count"], "events": td["event_count"],
        "interfaces": td["interfaces_count"], "fields": fields, "methods": methods,
        "generic": ic.is_generic_def(ti),
    }
    return layer


def format_class_layout(lay: dict) -> str:
    out = []
    out.append("// %s  (%s, image %s)" % (lay["full_name"], lay["kind"], lay["image"]))
    out.append("// ti=%d  token=0x%08X  parent=%s  fields=%d  methods=%d (%d live)" % (
        lay["ti"], lay["token"], lay.get("parent") or "-", lay["field_count"],
        lay["method_count"], lay["live_methods"]))
    out.append("")
    out.append("class %s%s" % (lay["full_name"], "  // generic" if lay.get("generic") else ""))
    out.append("{")
    if lay["fields"]:
        out.append("\t// Fields")
        for f in lay["fields"]:
            off = "0x%X" % f["offset"] if f["offset"] is not None else "n/a"
            out.append("\t%s %s %s; // %s" % (f["modifiers"], f["type"], f["name"], off))
    if lay["methods"]:
        out.append("")
        out.append("\t// Methods")
        for m in lay["methods"]:
            if m["live"]:
                out.append("\t// RVA: 0x%X Offsets : 0x%X VA: 0x%X" % (m["rva"], m["offset"] or 0, m["va"]))
            else:
                out.append("\t// RVA: -1 Offset: -1")
            head = (m["modifiers"] + " ") if m["modifiers"] else ""
            sig = "%s%s %s(%s) { }" % (head, m["return"], m["name"], ", ".join(m["params"]))
            out.append("\t" + sig)
    out.append("}")
    return "\n".join(out)
