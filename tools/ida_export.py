# language: Python 3 (IDAPython), file: tools/ida_export.py, target: IDA Pro 9.4 GUI
# Run inside IDA Pro: File -> Script file... (Alt+F7) after auto-analysis finishes.
# *get_qword/get_bytes on an address inside a loaded segment works only after the
#  loader has mapped the file; do not read unmapped VAs (returns 0 / raises).*
# Writes ida/ida_export.json, ida/functions.tsv and ida/ida_export.txt next to the repo root.
import json
import os
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "ida")
os.makedirs(OUT_DIR, exist_ok=True)

import idaapi
import idautils
import idc
import ida_bytes
import ida_funcs
import ida_nalt
import ida_segment
import ida_lines

TARGET_RVAS = {
    "COW.GameFacade::GetLocalPlayerUserID": 0x7800B9C,
    "COW.GameFacade::CurrentLocalPlayerID": 0x780220C,
}
PROBE_ADDRS = [0xA59CF10, 0xAAD4360, 0xAAD4368, 0xAAD4370, 0xAE4D44A, 0xAE4D456]
MANIFEST_PATH = os.path.join(OUT_DIR, "ida_targets.json")


def load_targets():
    """(target_rvas, probe_addrs) for this IDA database.

    If ida/ida_targets.json exists (written by `python -m core.ida_bridge
    manifest [so] [global-metadata.dat]`), use its RVA targets and probe
    VAs; otherwise fall back to the MAX v8a reference defaults (keeps the
    canonical ida_export.json byte-identical when no manifest is present).
    """
    try:
        if os.path.isfile(MANIFEST_PATH):
            with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
                man = json.load(fh)
            targets = {str(k): int(str(v), 0) for k, v in (man.get("targets") or {}).items()}
            probes = [int(str(v), 0) for v in (man.get("probes") or [])]
            if targets or probes:
                print("[ida_export] manifest: %d targets, %d probes (%s)" % (
                    len(targets), len(probes), MANIFEST_PATH))
                return targets, probes
    except Exception as exc:
        print("[ida_export] manifest ignored (%s): %s" % (MANIFEST_PATH, exc))
    return dict(TARGET_RVAS), list(PROBE_ADDRS)


def qword(ea):
    try:
        return ida_bytes.get_qword(ea)
    except Exception:
        return None


def disasm_func(ea, limit=400):
    func = ida_funcs.get_func(ea)
    if func is None:
        return {"error": "no function at 0x%x" % ea}
    start, end = func.start_ea, func.end_ea
    lines = []
    for item in idautils.FuncItems(start):
        try:
            text = ida_lines.tag_remove(idc.GetDisasm(item))
        except Exception:
            text = "?"
        lines.append("0x%x  %s" % (item, text))
        if len(lines) >= limit:
            lines.append("... truncated at %d instructions" % limit)
            break
    xrefs_to = []
    try:
        for x in idautils.XrefsTo(start, 0):
            xrefs_to.append("0x%x %s" % (x.frm, idc.get_name(x.frm) or ""))
            if len(xrefs_to) >= 40:
                break
    except Exception:
        pass
    calls = []
    try:
        for item in idautils.FuncItems(start):
            if idc.print_insn_mnem(item).lower() in ("bl", "blr"):
                ref = idc.get_operand_value(item, 0)
                calls.append({"at": "0x%x" % item, "target": "0x%x" % ref,
                              "name": idc.get_name(ref) or ""})
    except Exception:
        pass
    pc = None
    try:
        import ida_hexrays
        if ida_hexrays.init_hexrays_plugin():
            cfunc = ida_hexrays.decompile(func)
            if cfunc is not None:
                pc = str(cfunc)
    except Exception as exc:
        pc = "decompile unavailable: %s" % exc
    return {
        "start": "0x%x" % start, "end": "0x%x" % end,
        "name": idc.get_name(start) or "", "disasm": lines,
        "calls": calls[:200], "xrefs_to": xrefs_to, "pseudocode": pc,
    }


def main():
    try:
        import ida_auto
        print("[ida_export] waiting for autoanalysis to finish...")
        ida_auto.auto_wait()
    except Exception as exc:
        print("[ida_export] auto_wait skipped: %s" % exc)
    imagebase = ida_nalt.get_imagebase()
    segs = []
    for s in idautils.Segments():
        seg = ida_segment.getseg(s)
        if seg is None:
            continue
        segs.append({
            "name": ida_segment.get_segm_name(seg),
            "start": "0x%x" % seg.start_ea, "end": "0x%x" % seg.end_ea,
            "size": int(seg.end_ea - seg.start_ea),
            "perm": int(seg.perm),
        })
    target_rvas, probe_addrs = load_targets()
    probes = {}
    for va in probe_addrs:
        probes["0x%x" % va] = {
            "qword": None if qword(va) is None else "0x%x" % qword(va),
            "bytes": (ida_bytes.get_bytes(va, 16) or b"").hex(),
        }

    func_count = 0
    tsv_path = os.path.join(OUT_DIR, "functions.tsv")
    with open(tsv_path, "w", encoding="utf-8") as fh:
        fh.write("start\tend\tname\n")
        for ea in idautils.Functions():
            f = ida_funcs.get_func(ea)
            if f is None:
                continue
            func_count += 1
            try:
                fh.write("0x%x\t0x%x\t%s\n" % (f.start_ea, f.end_ea, idc.get_name(f.start_ea) or ""))
            except Exception:
                pass

    targets = {}
    for label, rva in target_rvas.items():
        ea = imagebase + rva
        if ida_funcs.get_func(ea) is None:
            ea = rva
        try:
            targets[label] = disasm_func(ea)
        except Exception as exc:
            targets[label] = {"error": str(exc), "ea": "0x%x" % ea}

    exports = []
    try:
        for i, (ea, name, ordinal) in enumerate(idautils.Entries()):
            exports.append({"ea": "0x%x" % ea, "name": name, "ordinal": ordinal})
            if len(exports) >= 5000:
                break
    except Exception:
        pass

    data = {
        "input_file": ida_nalt.get_input_file_path(),
        "imagebase": "0x%x" % imagebase,
        "function_count": func_count,
        "segments": segs,
        "probe_addrs": probes,
        "targets": targets,
        "exports": exports,
    }
    json_path = os.path.join(OUT_DIR, "ida_export.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)

    txt_path = os.path.join(OUT_DIR, "ida_export.txt")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("input: %s\nimagebase: 0x%x\nfunctions: %d\n" % (
            data["input_file"], imagebase, func_count))
        fh.write("targets: %s\n" % ", ".join(sorted(targets)))
        for label, t in targets.items():
            fh.write("\n== %s ==\n" % label)
            if "error" in t:
                fh.write("  error: %s\n" % t["error"])
                continue
            fh.write("  %s .. %s  %s\n" % (t["start"], t["end"], t["name"]))
            for ln in t["disasm"]:
                fh.write("  " + ln + "\n")

    print("[ida_export] wrote %s" % json_path)
    print("[ida_export] wrote %s" % tsv_path)
    print("[ida_export] wrote %s" % txt_path)
    print("[ida_export] functions=%d targets=%s" % (func_count, list(targets)))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        err = traceback.format_exc()
        print("[ida_export] FAILED:\n" + err)
        with open(os.path.join(OUT_DIR, "ida_export_error.txt"), "w", encoding="utf-8") as fh:
            fh.write(err)
