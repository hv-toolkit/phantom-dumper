# language: Python 3.12, file: core/ida_bridge.py
# Optional IDA Pro bridge: load ida/ida_export.json (repo-relative)
# (written by tools/ida_export.py inside IDA Pro), cross-check its probes and
# target functions against the local ELF/metadata view, and optionally pull a
# fresh export through tools/ida_http.py (local ida-mcp HTTP endpoint).
# *ida_http.py reassigns sys.stdout at import; that is why the pull runs as a
#  subprocess instead of importing the client here. IDA's .so loader may leave
#  R_AARCH64_RELATIVE slots as 0 in its database — a probe qword of 0 where our
#  reader resolves a relocation is reported as `ida_zero`, not a hard mismatch.*
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXPORT_DIR = os.path.join(ROOT, "ida")
DEFAULT_EXPORT = os.path.join(DEFAULT_EXPORT_DIR, "ida_export.json")
IDA_HTTP = os.path.join(ROOT, "tools", "ida_http.py")
IDA_EXPORT = os.path.join(ROOT, "tools", "ida_export.py")

PROBE_ADDRS = [0xA59CF10, 0xAAD4360, 0xAAD4368, 0xAAD4370, 0xAE4D44A, 0xAE4D456]
KNOWN_TARGETS = {
    "COW.GameFacade::GetLocalPlayerUserID": 0x7800B9C,
    "COW.GameFacade::CurrentLocalPlayerID": 0x780220C,
}


CHAIN_TOKENS = {
    "COW.GameFacade::GetLocalPlayerUserID": [
        ("off_A59CF10", "GOT slot 0xA59CF10 for InitBase"),
        ("off_AAD4360", "slot value -> InitBase 0xAAD4360"),
        ("#0xE0", "cctor init flag (checked, ignored)"),
        ("#0xB8", "StaticClass offset"),
        ("#0x58", "field offset"),
    ],
}


def _int(v, default=None):
    if v is None:
        return default
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if not s:
        return default
    try:
        return int(s, 0)
    except ValueError:
        return default


TARGET_LABELS = ("COW.GameFacade::GetLocalPlayerUserID",
                 "COW.GameFacade::CurrentLocalPlayerID")


def build_targets_manifest(ic) -> dict:
    """Targets/probes for tools/ida_export.py on the loaded image: method
    labels that resolve in this metadata plus registration and InitBase
    addresses (InitBase only when the derive chain resolves)."""
    from . import finders
    probes = []
    targets = {}
    for v in (getattr(ic, "cr", None), getattr(ic, "mr", None)):
        if v:
            probes.append(int(v))
    for label in TARGET_LABELS:
        try:
            m = finders.resolve_method(ic, label)
        except Exception:
            m = None
        if m and m.get("rva"):
            targets[label] = int(m["rva"])
            if label == "COW.GameFacade::GetLocalPlayerUserID":
                res = finders.derive_initbase(ic.e, m["rva"])
                if res.get("ok") and res.get("initbase"):
                    ib = int(res["initbase"])
                    probes.extend([ib, ib + 8, ib + 16])
                    if res.get("slot"):
                        probes.append(int(res["slot"]))
    seen = set()
    out = []
    for p in probes:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return {"targets": targets, "probes": out}


def export_status(path: str = DEFAULT_EXPORT) -> dict:
    """File presence + basic metadata for the IDA export (never raises)."""
    st = {"path": path, "exists": os.path.isfile(path), "size": 0, "mtime": 0,
          "age": None, "error": None}
    if st["exists"]:
        try:
            st["size"] = os.path.getsize(path)
            st["mtime"] = os.path.getmtime(path)
            st["age"] = max(0, int(time.time() - st["mtime"]))
        except OSError as exc:
            st["error"] = str(exc)
    return st


def load_export(path: str = DEFAULT_EXPORT) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("ida_export.json root is not an object")
    return data


def try_load_export(path: str = DEFAULT_EXPORT):
    """Returns (data, error_text). error_text is None on success."""
    if not os.path.isfile(path):
        return None, "no IDA export at %s (run tools/ida_export.py in IDA Pro)" % path
    try:
        return load_export(path), None
    except Exception as exc:
        return None, "cannot parse %s: %s" % (path, exc)


def summarize(export: dict) -> dict:
    targets = export.get("targets") or {}
    tsummary = {}
    for label, t in targets.items():
        if not isinstance(t, dict) or "error" in t:
            tsummary[label] = {"error": (t or {}).get("error", "missing")}
            continue
        pc = t.get("pseudocode")
        tsummary[label] = {
            "start": t.get("start"), "end": t.get("end"), "name": t.get("name", ""),
            "insns": len(t.get("disasm") or []), "calls": len(t.get("calls") or []),
            "xrefs": len(t.get("xrefs_to") or []),
            "pseudocode": bool(pc), "pseudocode_error": (pc if pc and str(pc).startswith("decompile unavailable") else None),
        }
    return {
        "input_file": export.get("input_file", ""),
        "imagebase": export.get("imagebase", "0x0"),
        "function_count": int(export.get("function_count") or 0),
        "segment_count": len(export.get("segments") or []),
        "probing": len(export.get("probe_addrs") or {}),
        "targets": tsummary,
        "exports": len(export.get("exports") or []),
    }


def _reloc_bytes(elf, addr: int, size: int = 16) -> bytes:
    """16-byte read with RELATIVE relocations applied (pointer-sized words:
    8-byte on ELF64, 4-byte on ELF32). elf.read() returns raw on-disk bytes
    (0 in every reloc slot); IDA shows the loader-relocated pointers, so the
    byte compare must use ptr()."""
    if elf.vaddr_to_offset(addr) is None:
        return b""
    ps = int(getattr(elf, "ptr_size", 8) or 8)
    out = bytearray()
    while len(out) < size:
        out += int(elf.ptr(addr + len(out))).to_bytes(ps, "little")
    return bytes(out[:size])


def _in_zerofill(elf, addr: int) -> bool:
    """True when addr lies in the NOBITS tail (filesz..memsz) of a PT_LOAD."""
    for s in getattr(elf, "segments", []):
        if s.filesz < s.memsz and s.vaddr + s.filesz <= addr < s.vaddr + s.memsz:
            return True
    return False


def _is_reference(ic) -> bool:
    return (ic is not None
            and int(getattr(ic, "cr", 0) or 0) == 0xA2BAD60
            and int(getattr(ic, "mr", 0) or 0) == 0xA4397F0)


def crosscheck(export: dict, elf, md=None, ic=None) -> dict:
    """Compare IDA's probe qwords / target function addresses against ours.
    A MAX v8a reference export is checked strictly (fixed probe list, known
    targets, InitBase chain tokens); any other export is checked against the
    probes it carries and method names resolved in the loaded metadata."""
    strict = _is_reference(ic)
    rows = []
    matches = mismatches = zeros = uninit = 0
    probes = export.get("probe_addrs") or {}
    probe_low = {str(k).lower(): v for k, v in probes.items()}
    if strict:
        probe_addrs = list(PROBE_ADDRS)
    else:
        probe_addrs = []
        for k in probes:
            v = _int(k)
            if v is not None and v not in probe_addrs:
                probe_addrs.append(v)
        probe_addrs.sort()
    for addr in probe_addrs:
        key = "0x%x" % addr
        ent = probe_low.get(key) or {}
        ida_q = _int(ent.get("qword"))
        local_q = elf.ptr(addr)
        raw_hex = (elf.read(addr, 16) or b"").hex()
        view_hex = _reloc_bytes(elf, addr, 16).hex()
        ida_hex = (ent.get("bytes") or "").lower()
        byte_match = bool(ida_hex) and ida_hex == view_hex[:len(ida_hex)]
        if ida_q is None:
            status = "missing"
        elif ida_q == local_q:
            status = "match"
            matches += 1
        elif ida_q == 0 and local_q:
            status = "ida_zero"
            zeros += 1
        elif (local_q == 0 and _in_zerofill(elf, addr) and ida_hex
              and set(ida_hex) == {"f"}):
            # *.so loader maps NOBITS as 0xFF default bytes; the file is zero.
            status = "ida_uninit"
            uninit += 1
        else:
            status = "mismatch"
            mismatches += 1
        rows.append({"kind": "probe", "name": key, "ida": ida_q, "local": local_q,
                     "status": status, "bytes_match": byte_match,
                     "ida_bytes": ida_hex, "local_bytes": view_hex,
                     "raw_bytes": raw_hex, "zerofill": _in_zerofill(elf, addr)})
    imagebase = _int(export.get("imagebase"), 0) or 0
    targets = export.get("targets") or {}
    for label, t in targets.items():
        expected = KNOWN_TARGETS.get(label) if strict else None
        if expected is None and ic is not None:
            try:
                from . import finders
                m = finders.resolve_method(ic, label)
                expected = m["rva"] if m else None
            except Exception:
                expected = None
        if not isinstance(t, dict) or "error" in t:
            rows.append({"kind": "target", "name": label, "status": "error",
                         "ida": None, "local": expected,
                         "detail": str((t or {}).get("error", "missing"))})
            mismatches += 1
            continue
        start = _int(t.get("start"))
        rva = (start - imagebase) if start is not None else None
        status = "match" if (rva is not None and expected is not None and rva == expected) else (
            "unverified" if expected is None else "mismatch")
        if status == "match":
            matches += 1
        elif status == "mismatch":
            mismatches += 1
        rows.append({"kind": "target", "name": label, "ida": rva, "local": expected,
                     "status": status, "start": t.get("start"), "end": t.get("end"),
                     "insns": len(t.get("disasm") or []),
                     "calls": len(t.get("calls") or []),
                     "pseudocode": bool(t.get("pseudocode"))})
    # IDA target coverage: every known MAX target must be present in a
    # reference export (other targets only verify what the export carries)
    missing_targets = [k for k in KNOWN_TARGETS if k not in targets] if strict else []
    for label in missing_targets:
        rows.append({"kind": "target", "name": label, "status": "missing",
                     "ida": None, "local": KNOWN_TARGETS[label]})
        mismatches += 1
    # IDA disassembly evidence for the InitBase chain (the load-bearing claim)
    chain = []
    if strict:
        for label, tokens in CHAIN_TOKENS.items():
            t = targets.get(label) or {}
            blob = "\n".join(t.get("disasm") or [])
            for tok, what in tokens:
                chain.append({"target": label, "token": tok, "what": what,
                              "found": tok in blob})
    chain_missing = [c for c in chain if not c["found"]]
    return {"rows": rows, "matches": matches, "mismatches": mismatches,
            "ida_zero": zeros, "ida_uninit": uninit,
            "chain": chain, "chain_missing": len(chain_missing),
            "ok": mismatches == 0 and not chain_missing,
            "input_file": export.get("input_file", ""),
            "imagebase": export.get("imagebase", "0x0"),
            "function_count": int(export.get("function_count") or 0),
            "exported_targets": len(targets)}


def format_crosscheck(res: dict) -> str:
    out = []
    out.append("[*] IDA export: %s" % (res.get("input_file") or "?"))
    out.append("    imagebase %s | functions %s | targets %s" % (
        res.get("imagebase"), res.get("function_count"), res.get("exported_targets")))
    out.append("    matches %d | mismatches %d | ida_zero %d | ida_uninit %d" % (
        res["matches"], res["mismatches"], res["ida_zero"], res.get("ida_uninit", 0)))
    out.append("")
    out.append("  %-6s %-42s %-18s %-18s %s" % ("KIND", "NAME", "IDA", "LOCAL", "STATUS"))
    for r in res["rows"]:
        def hx(v):
            return "-" if v is None else "0x%X" % v
        extra = ""
        if r["kind"] == "probe" and r.get("status") == "ida_uninit":
            extra = "  bss 0xFF fill (local zero)"
        elif r["kind"] == "probe" and r.get("bytes_match"):
            extra = "  bytes=ok"
        elif r["kind"] == "target" and r.get("start"):
            extra = "  insns=%d calls=%d pc=%s" % (r.get("insns", 0), r.get("calls", 0),
                                                  "yes" if r.get("pseudocode") else "no")
        out.append("  %-6s %-42s %-18s %-18s %s%s" % (
            r["kind"], r["name"], hx(r.get("ida")), hx(r.get("local")),
            r["status"], extra))
    chain = res.get("chain") or []
    if chain:
        okc = sum(1 for c in chain if c["found"])
        out.append("")
        out.append("  chain evidence (GetLocalPlayerUserID disasm): %d/%d tokens" % (okc, len(chain)))
        for c in chain:
            out.append("    [%s] %-14s %s" % ("ok" if c["found"] else "MISS", c["token"], c["what"]))
    if res["ok"]:
        out.append("")
        out.append("[ok] IDA export cross-check passed")
    else:
        out.append("")
        out.append("[!] %d mismatch(es), %d chain token(s) missing — inspect above" % (
            res["mismatches"], res.get("chain_missing", 0)))
    return "\n".join(out)


def pull_export(timeout: int = 120, log=None) -> dict:
    """Run tools/ida_http.py py tools/ida_export.py in a subprocess. Returns
    {ok, returncode, output, export_exists, error}; never raises on failure."""
    say = log or (lambda *a: None)
    cmd = [sys.executable, IDA_HTTP, "py", IDA_EXPORT, str(int(timeout))]
    say("[*] IDA pull: " + " ".join(cmd))
    res = {"ok": False, "returncode": None, "output": "", "export_exists": False, "error": None}
    try:
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout + 120)
        res["returncode"] = cp.returncode
        res["output"] = ((cp.stdout or "") + ("\n" + cp.stderr if cp.stderr else "")).strip()
        res["export_exists"] = os.path.isfile(DEFAULT_EXPORT)
        low = res["output"].lower()
        if cp.returncode == 0 and res["export_exists"] and "tool_error" not in low \
                and "failed" not in low and "refused" not in low and "error" not in low:
            res["ok"] = True
        else:
            res["error"] = res["output"][:600] or ("exit code %s" % cp.returncode)
    except subprocess.TimeoutExpired:
        res["error"] = "IDA pull timed out after %ds" % (timeout + 120)
    except Exception as exc:
        res["error"] = str(exc)
    return res


def _main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "status"
    if cmd == "status":
        st = export_status()
        print("export: %s" % st["path"])
        print("exists: %s  size: %d  age: %s" % (st["exists"], st["size"], st["age"]))
        data, err = try_load_export()
        if err:
            print("[!] " + err)
            return 1
        s = summarize(data)
        print(json.dumps(s, indent=1))
        return 0
    if cmd == "pull":
        timeout = int(args[1]) if len(args) > 1 else 120
        r = pull_export(timeout, log=print)
        if r["output"]:
            print(r["output"][:4000])
        print("ok=%s returncode=%s export_exists=%s" % (r["ok"], r["returncode"], r["export_exists"]))
        return 0 if r["ok"] else 1
    if cmd == "summary":
        data, err = try_load_export()
        if err:
            print("[!] " + err)
            return 1
        print(json.dumps(summarize(data), indent=1))
        return 0
    if cmd == "crosscheck":
        data, err = try_load_export()
        if err:
            print("[!] " + err)
            return 1
        from .elf import Elf64
        from .metadata import Metadata
        from .il2cpp import Il2Cpp
        so = args[1] if len(args) > 1 else os.path.join(ROOT, "input", "libil2cpp.so")
        md_p = args[2] if len(args) > 2 else os.path.join(ROOT, "input", "global-metadata.dat")
        e = Elf64(so)
        md = Metadata(md_p)
        ic = Il2Cpp(e, md)
        res = crosscheck(data, e, md, ic)
        print(format_crosscheck(res))
        return 0 if res["ok"] else 1
    if cmd == "manifest":
        so = args[1] if len(args) > 1 else os.path.join(ROOT, "input", "libil2cpp.so")
        md_p = args[2] if len(args) > 2 else os.path.join(ROOT, "input", "global-metadata.dat")
        out = args[3] if len(args) > 3 else os.path.join(DEFAULT_EXPORT_DIR, "ida_targets.json")
        from .elf import Elf64
        from .metadata import Metadata
        from .il2cpp import Il2Cpp
        e = Elf64(so)
        md = Metadata(md_p)
        ic = Il2Cpp(e, md)
        man = build_targets_manifest(ic)
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(man, fh, indent=1)
        print("wrote %s: %d targets, %d probes" % (out, len(man["targets"]), len(man["probes"])))
        return 0
    print("usage: python -m core.ida_bridge status|summary|pull [timeout]|crosscheck [so] [global-metadata.dat]|manifest [so] [global-metadata.dat] [out]")
    return 2


if __name__ == "__main__":
    sys.exit(_main())
