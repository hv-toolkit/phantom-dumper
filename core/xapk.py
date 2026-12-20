# language: Python 3.11, file: core/xapk.py
# XAPK / APK / APKS / ZIP importer — locates and extracts the IL2CPP pair
#   lib/<abi>/libil2cpp.so                            (every ABI in the bundle)
#   assets/bin/Data/Managed/Metadata/global-metadata.dat
# from a single APK, an XAPK bundle (manifest.json + split APKs) or an .apks
# archive (splits/*.apk). Nested APKs are unpacked to a temp dir one at a time
# and removed in a finally block, so a multi-GB XAPK never sits in RAM.
# *XAPK stores the native libs in config splits (config.arm64_v8a.apk /
#  config.armeabi_v7a.apk) while the metadata stays in base.apk — scanning only
#  the outer archive finds neither. Preferred ABI (arm64-v8a > arm64 >
#  armeabi-v7a > armeabi) lands as <dest>/libil2cpp.so; every ABI extracted
#  also lands as <dest>/<abi>/libil2cpp.so so the GUI ABI selector can swap
#  v_elf between sibling files without re-extracting.*
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import zipfile

METADATA_MAGIC = 0xFAB11BAF
SO_NAME = "libil2cpp.so"
MD_SUFFIX = "assets/bin/data/managed/metadata/global-metadata.dat"
ABI_ORDER = ("arm64-v8a", "arm64", "armeabi-v7a", "armeabi")
ABI_LABELS = {"arm64-v8a": "ARM64 (v8a)", "arm64": "ARM64", "armeabi-v7a": "ARMv7 (v7a)", "armeabi": "ARMv5"}
MAX_NESTED_APKS = 96
CHUNK = 1 << 20
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DEST_ROOT = os.path.join(ROOT, "input", "xapk")


class XapkError(RuntimeError):
    pass


def _copy_member(zf: zipfile.ZipFile, member: str, dst: str):
    """Stream member -> dst; returns (size, sha256 hex, first 64 bytes)."""
    digest = hashlib.sha256()
    size = 0
    head = b""
    with zf.open(member, "r") as src, open(dst, "wb") as out:
        while True:
            chunk = src.read(CHUNK)
            if not chunk:
                break
            if len(head) < 64:
                head += chunk[:64 - len(head)]
            digest.update(chunk)
            size += len(chunk)
            out.write(chunk)
    return size, digest.hexdigest(), head


def _read_manifest(zf: zipfile.ZipFile, names):
    info = {}
    present = None
    for mn in ("manifest.json", "info.json"):
        if mn in names:
            try:
                raw = zf.read(mn)
            except Exception:
                continue
            if len(raw) > (4 << 20):
                continue
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(data, dict):
                info.update(data)
                present = present or mn
    return {
        "package": str(info.get("package_name") or info.get("package") or info.get("pname") or ""),
        "version_name": str(info.get("version_name") or info.get("versionName") or ""),
        "version_code": str(info.get("version_code") or info.get("versionCode") or ""),
        "manifest_file": present,
    }


def _scan_zip(zf: zipfile.ZipFile, idx: int, so_cands: list, md_cands: list):
    for name in zf.namelist():
        low = name.lower()
        if low.startswith("lib/") and low.endswith("/" + SO_NAME):
            parts = low.split("/")
            if len(parts) == 3:
                abi = parts[1]
                prio = ABI_ORDER.index(abi) if abi in ABI_ORDER else len(ABI_ORDER)
                so_cands.append({"prio": prio, "abi": abi, "source": idx, "member": name})
        elif low.endswith(MD_SUFFIX):
            md_cands.append({"source": idx, "member": name})


def _prepare(archive: str, tmpdir: str, note=None):
    try:
        zf = zipfile.ZipFile(archive, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise XapkError("cannot open %s as zip/apk/xapk: %s" % (archive, exc))
    with zf:
        names = zf.namelist()
        manifest = _read_manifest(zf, names)
        apk_members = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
        sources = [{"label": os.path.basename(archive), "path": archive, "outer": True}]
        for i, m in enumerate(apk_members[:MAX_NESTED_APKS]):
            tp = os.path.join(tmpdir, "split_%03d.apk" % i)
            if note:
                note("Reading split %s" % os.path.basename(m))
            _copy_member(zf, m, tp)
            sources.append({"label": m, "path": tp, "outer": False})
    so_cands, md_cands = [], []
    for idx, src in enumerate(sources):
        try:
            with zipfile.ZipFile(src["path"], "r") as z:
                _scan_zip(z, idx, so_cands, md_cands)
        except zipfile.BadZipFile:
            if idx == 0:
                raise XapkError("not a valid zip/apk/xapk archive: %s" % archive)
    return manifest, apk_members, sources, so_cands, md_cands


def _pick(so_cands, md_cands, sources):
    if not so_cands:
        raise XapkError("libil2cpp.so not found (looked under lib/<abi>/ in the archive and %d split APK(s))"
                        % max(0, len(sources) - 1))
    if not md_cands:
        raise XapkError("global-metadata.dat not found (looked for assets/bin/Data/Managed/Metadata/global-metadata.dat)")
    best = min(c["prio"] for c in so_cands)
    so = next(c for c in so_cands if c["prio"] == best)
    base_md = [c for c in md_cands if "base" in sources[c["source"]]["label"].lower()]
    md = (base_md or md_cands)[0]
    return so, md


def _kind_of(archive: str, manifest: dict) -> str:
    ext = os.path.splitext(archive)[1].lower()
    if ext == ".xapk":
        return "XAPK"
    if ext == ".apk":
        return "APK"
    if ext == ".apks":
        return "APKS"
    return "XAPK" if manifest.get("manifest_file") else "ZIP"


def _safe_name(s: str) -> str:
    out = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in s).strip("._")
    return out or "package"


def inspect(archive: str) -> dict:
    """Scan without extracting; returns manifest + candidate lib/metadata rows."""
    if not os.path.isfile(archive):
        raise XapkError("file not found: %s" % archive)
    with tempfile.TemporaryDirectory(prefix="phantom_xapk_") as tmp:
        manifest, apk_members, sources, so_cands, md_cands = _prepare(archive, tmp)
        abis = []
        for c in so_cands:
            if c["abi"] not in abis:
                abis.append(c["abi"])
        return {
            "archive": os.path.abspath(archive), "size": os.path.getsize(archive),
            "kind": _kind_of(archive, manifest), "package": manifest["package"],
            "version_name": manifest["version_name"], "version_code": manifest["version_code"],
            "abis": abis, "splits": list(apk_members),
            "so_candidates": [{"abi": c["abi"], "source": sources[c["source"]]["label"], "member": c["member"]}
                              for c in so_cands],
            "md_candidates": [{"source": sources[c["source"]]["label"], "member": c["member"]} for c in md_cands],
        }


def extract(archive: str, dest_root: str = None, dest_dir: str = None, progress=None) -> dict:
    """Extract the preferred libil2cpp.so + global-metadata.dat pair.

    dest_dir wins over dest_root; otherwise files land in
    <dest_root>/<package>_<version_name>/. Re-running the same bundle
    overwrites that folder; nothing else under dest_root is touched.
    """
    t0 = time.time()

    def note(msg):
        if progress:
            progress(msg)

    if not os.path.isfile(archive):
        raise XapkError("file not found: %s" % archive)
    if dest_root is None:
        dest_root = DEFAULT_DEST_ROOT
    tmpdir = tempfile.mkdtemp(prefix="phantom_xapk_")
    try:
        manifest, apk_members, sources, so_cands, md_cands = _prepare(archive, tmpdir, note)
        so, md = _pick(so_cands, md_cands, sources)
        kind = _kind_of(archive, manifest)
        stem = os.path.splitext(os.path.basename(archive))[0]
        stem = stem.replace("_bundle", "").replace(".xapk", "")
        folder = "%s_%s" % (_safe_name(manifest["package"] or stem),
                             _safe_name(manifest["version_name"] or "unknown"))
        if dest_dir is None:
            dest_dir = os.path.join(dest_root, folder)
        os.makedirs(dest_dir, exist_ok=True)
        so_dst = os.path.join(dest_dir, "libil2cpp.so")
        md_dst = os.path.join(dest_dir, "global-metadata.dat")

        so_src = sources[so["source"]]
        md_src = sources[md["source"]]

        # Every ABI present in the bundle -> <dest>/<abi>/libil2cpp.so.
        abis = []
        abi_paths = {}
        abi_info = {}
        so_size = so_sha = so_head = None
        for c in so_cands:
            if c["abi"] in abis:
                continue
            abis.append(c["abi"])
            src = sources[c["source"]]
            adir = os.path.join(dest_dir, c["abi"])
            os.makedirs(adir, exist_ok=True)
            adst = os.path.join(adir, SO_NAME)
            if note:
                note("Extracting %s :: %s" % (src["label"], c["member"]))
            with zipfile.ZipFile(src["path"], "r") as z:
                a_size, a_sha, a_head = _copy_member(z, c["member"], adst)
            abi_paths[c["abi"]] = adst
            abi_info[c["abi"]] = {"size": a_size, "sha256": a_sha, "head": a_head,
                                  "source": src["label"], "member": c["member"]}
            if c is so or so_size is None and c["abi"] == so["abi"]:
                so_size, so_sha, so_head = a_size, a_sha, a_head
        # Root libil2cpp.so = preferred ABI, byte-identical to <dest>/<abi>/...
        if so["abi"] in abi_paths:
            shutil.copyfile(abi_paths[so["abi"]], so_dst)
        else:
            if note:
                note("Extracting %s :: %s" % (so_src["label"], so["member"]))
            with zipfile.ZipFile(so_src["path"], "r") as z:
                so_size, so_sha, so_head = _copy_member(z, so["member"], so_dst)

        if note:
            note("Extracting %s :: %s" % (md_src["label"], md["member"]))
        with zipfile.ZipFile(md_src["path"], "r") as z:
            md_size, md_sha, md_head = _copy_member(z, md["member"], md_dst)

        warnings = []
        for abi_name, inf in abi_info.items():
            hd = inf["head"]
            if len(hd) < 20 or hd[:4] != b"\x7fELF":
                warnings.append("%s: libil2cpp.so is not an ELF image (head=%s)"
                                % (abi_name, hd[:4].hex()))
                continue
            cls = hd[4]
            machine = struct.unpack_from("<H", hd, 18)[0]
            if abi_name in ("arm64-v8a", "arm64"):
                if cls != 2 or machine not in (183, 40):
                    warnings.append("%s: expected ELF64 AArch64, got ELF%d machine 0x%X"
                                    % (abi_name, 32 if cls == 1 else 64, machine))
            elif abi_name in ("armeabi-v7a", "armeabi"):
                if cls != 1 or machine != 40:
                    warnings.append("%s: expected ELF32 ARM, got ELF%d machine 0x%X"
                                    % (abi_name, 32 if cls == 1 else 64, machine))
            else:
                if cls not in (1, 2) or machine not in (183, 40):
                    warnings.append("%s: unexpected ELF class %d machine 0x%X"
                                    % (abi_name, cls, machine))
        md_ver = None
        if len(md_head) >= 8:
            magic, ver = struct.unpack_from("<Ii", md_head, 0)
            if magic == METADATA_MAGIC and 10 <= ver <= 64:
                md_ver = ver
        if md_ver is None:
            warnings.append("global-metadata.dat header is not a recognized Il2CppMetadata magic/version")

        return {
            "archive": os.path.abspath(archive), "kind": kind,
            "package": manifest["package"], "version_name": manifest["version_name"],
            "version_code": manifest["version_code"],
            "abi": so["abi"], "abis": abis,
            "so_source": so_src["label"], "so_member": so["member"],
            "md_source": md_src["label"], "md_member": md["member"],
            "dest_dir": dest_dir, "so_path": so_dst, "md_path": md_dst,
            "so_size": so_size, "md_size": md_size,
            "so_sha256": so_sha, "md_sha256": md_sha,
            "abi_paths": abi_paths,
            "abi_sizes": {k: v["size"] for k, v in abi_info.items()},
            "abi_sha256": {k: v["sha256"] for k, v in abi_info.items()},
            "abi_sources": {k: {"source": v["source"], "member": v["member"]}
                            for k, v in abi_info.items()},
            "metadata_version": md_ver,
            "split_count": len(apk_members), "splits": list(apk_members),
            "warnings": warnings, "dt": time.time() - t0,
        }
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("info", "extract") or len(args) < 2:
        print("usage: python -m core.xapk info <archive> | extract <archive> [dest_root]")
        return 2
    try:
        if args[0] == "info":
            print(json.dumps(inspect(args[1]), indent=2, ensure_ascii=False))
            return 0
        dest_root = args[2] if len(args) > 2 else None
        res = extract(args[1], dest_root=dest_root, progress=lambda s: print("[*] " + s, flush=True))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except XapkError as exc:
        print("[!] XAPK error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
