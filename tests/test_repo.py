# language: Python 3.11, file: tests/test_repo.py
# Offline unit tests for Phantom Dumper. Only git-tracked files are required:
# the canonical Offsets.hpp template, build_offsets/labels, and synthetic XAPK
# bundles. The large input/ + outputs_* pairs are exercised by app.py --selftest
# and docs/verification.md instead.
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import build_offsets  # noqa: E402
import labels  # noqa: E402
from core import adb, emulator, finders, memdump, xapk  # noqa: E402
from core.il2cpp import Il2Cpp  # noqa: E402
from core.metadata import HDR_FIELDS_V23, SANITY, Metadata  # noqa: E402

TEMPLATE = os.path.join(ROOT, "tools", "templates", "Offsets.hpp")
TEMPLATE_SHA256 = "05906a4a12c28757dc4e23f65bb79f661d64d121043231d3c5806bec4956cc61"
OFFSETS_SHA256 = "5e696b0c8491d4b5a0b0c84b9d66a82f24ad135a28436bc0f008ed3e34d6277f"
ROW_RX = re.compile(
    r"^(\s*constexpr\s+\S+\s+)(.+?)(\s*=\s*)(0x[0-9A-Fa-f]+)(\s*;)(\s*)(//.*)?$"
)


def split_lines(raw: bytes) -> list[str]:
    lines = raw.decode("utf-8").split("\r\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def make_elf64(machine: int = 183) -> bytes:
    buf = bytearray(256)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # little-endian
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<H", buf, 18, machine)
    return bytes(buf)


def make_elf32(machine: int = 40) -> bytes:
    buf = bytearray(120)
    buf[0:4] = b"\x7fELF"
    buf[4] = 1  # ELFCLASS32
    buf[5] = 1
    buf[6] = 1
    struct.pack_into("<H", buf, 18, machine)
    return bytes(buf)


def make_metadata(version: int = 31) -> bytes:
    buf = bytearray(128)
    struct.pack_into("<Ii", buf, 0, xapk.METADATA_MAGIC, version)
    return bytes(buf)


SYS, FOO, MVAL, BAR, IMG, METH, PROP, EVT, PARAM, TPARAM = 0, 7, 11, 19, 23, 29, 36, 41, 45, 51
V23_STRINGS = (b"System\x00Foo\x00m_Value\x00bar\x00image\x00Method\x00prop\x00evt\x00"
               b"Param\x00T\x00")


def make_v23_metadata(compact: bool = True) -> bytes:
    """Tiny but structurally real v23 metadata: one type, method, field,
    parameter, property, event, generic container/parameter, image and
    assembly in either the stock (Perfare) or compact mobile layout."""
    hlen = 8 + 4 * len(HDR_FIELDS_V23)
    buf = bytearray(hlen)
    h = {name: 0 for name in HDR_FIELDS_V23}

    def put(data: bytes) -> tuple[int, int]:
        while len(buf) % 4:
            buf.append(0)
        off = len(buf)
        buf.extend(data)
        return off, len(data)

    if compact:
        td = bytearray(0x50)
        struct.pack_into("<2I", td, 0, FOO, SYS)
        struct.pack_into("<H", td, 50, 0xFFFF)          # genericContainerIndex
        struct.pack_into("<4H", td, 62, 1, 1, 1, 1)     # method/prop/field/event counts
        meth = bytearray(0x2A)
        struct.pack_into("<5I", meth, 0, METH, 0, 0, 0, 0x06000001)
        struct.pack_into("<H", meth, 24, 0xFFFF)
        struct.pack_into("<H", meth, 40, 1)             # parameterCount
        field = bytearray(10)
        struct.pack_into("<IIH", field, 0, MVAL, 0, 0x0401)
        param = bytearray(10)
        struct.pack_into("<IHI", param, 0, BAR, 0x0801, 0)
        prop = bytearray(12)
        struct.pack_into("<IHHI", prop, 0, PROP, 0xFFFF, 0xFFFF, 0x1701)
        event = bytearray(16)
        struct.pack_into("<IIHHHH", event, 0, EVT, 0, 0, 0, 0, 0x1401)
        gc = bytearray(12)
        struct.pack_into("<IIHH", gc, 0, 0, 0, 0, 0)
        gp = bytearray(14)
        struct.pack_into("<IHHHHH", gp, 0, TPARAM, 0, 0, 0, 0, 0)
        image = bytearray(0x28)
        struct.pack_into("<10i", image, 0, IMG, 0, 0, 1, 0, 0, 0, 0, 1, 0)
        assembly = bytearray(132)
        struct.pack_into("<2I", assembly, 0, 0, 0x20000001)
    else:
        td = bytearray(0x68)
        struct.pack_into("<2I", td, 0, FOO, SYS)
        struct.pack_into("<4H", td, 80, 1, 1, 1, 1)     # method/prop/field/event counts
        meth = bytearray(0x38)
        struct.pack_into("<2I", meth, 0, METH, 0)
        struct.pack_into("<I", meth, 20, 0xFFFFFFFF)    # genericContainerIndex
        struct.pack_into("<I", meth, 44, 0x06000001)
        struct.pack_into("<H", meth, 54, 1)             # parameterCount
        field = bytearray(0x10)
        struct.pack_into("<3I", field, 0, MVAL, 0, 0x04000001)
        param = bytearray(0x10)
        struct.pack_into("<4I", param, 0, BAR, 0x08000001, 0, 0)
        prop = bytearray(0x18)
        struct.pack_into("<6I", prop, 0, PROP, 0, 0, 0, 0, 0x17000001)
        event = bytearray(0x1C)
        struct.pack_into("<7I", event, 0, EVT, 0, 0, 0, 0, 0, 0x14000001)
        gc = bytearray(0x10)
        struct.pack_into("<4i", gc, 0, 0, 0, 0, 0)
        gp = bytearray(0x10)
        struct.pack_into("<IihhHH", gp, 0, 0, TPARAM, 0, 0, 0, 0)
        image = bytearray(0x28)
        struct.pack_into("<10i", image, 0, IMG, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        assembly = bytearray(0x44)
        struct.pack_into("<I", assembly, 0, 0)
        struct.pack_into("<I", assembly, 0x10, IMG)

    h["stringOffset"], h["stringSize"] = put(V23_STRINGS)
    for key, data in (("events", event), ("properties", prop), ("methods", meth),
                      ("parameters", param), ("fields", field),
                      ("genericParameters", gp), ("genericContainers", gc),
                      ("typeDefinitions", td), ("images", image),
                      ("assemblies", assembly)):
        h[key + "Offset"], h[key + "Size"] = put(bytes(data))
    struct.pack_into("<Ii", buf, 0, SANITY, 23)
    struct.pack_into("<%di" % len(HDR_FIELDS_V23), buf, 8,
                     *[h[name] for name in HDR_FIELDS_V23])
    return bytes(buf)


def write_synthetic_xapk(path: str) -> tuple[bytes, bytes, bytes]:
    elf64 = make_elf64()
    elf32 = make_elf32()
    md = make_metadata(31)
    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", md)
    cfg_buf = io.BytesIO()
    with zipfile.ZipFile(cfg_buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("lib/arm64-v8a/libil2cpp.so", elf64)
        z.writestr("lib/armeabi-v7a/libil2cpp.so", elf32)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({
            "package_name": "com.dts.freefiremax",
            "version_name": "2.135.1",
            "version_code": "2135101",
            "split_apks": [
                {"file": "base.apk", "id": "base"},
                {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"},
            ],
        }))
        z.writestr("base.apk", base_buf.getvalue())
        z.writestr("config.arm64_v8a.apk", cfg_buf.getvalue())
    return elf64, elf32, md


class TemplateAndOffsetsTests(unittest.TestCase):
    def test_template_is_locked(self):
        with open(TEMPLATE, "rb") as fh:
            raw = fh.read()
        self.assertEqual(len(raw), 47736)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), TEMPLATE_SHA256)
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "template must be BOM-free")
        self.assertEqual(raw.count(b"\r\n"), 482)
        self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"), "every LF must be CRLF")
        self.assertEqual(raw.count(b"\r"), raw.count(b"\r\n"), "every CR must be CRLF")
        lines = split_lines(raw)
        self.assertEqual(len(lines), 482)
        self.assertTrue(lines[0].startswith("// Auto-generated by "))
        self.assertTrue(lines[1].startswith("// Source: "))

    def test_template_has_401_unique_labels(self):
        ls = labels.load(TEMPLATE)
        self.assertEqual(len(ls), 401)
        self.assertEqual(len({x["line"] for x in ls}), 401)
        self.assertEqual(len({x["name"] for x in ls}), 401)

    def test_offsets_build_matches_locked_sha256(self):
        data, width_changes, changed_ident = build_offsets.rewrite()
        self.assertEqual(len(data), 47811)
        self.assertEqual(hashlib.sha256(data).hexdigest(), OFFSETS_SHA256)
        self.assertEqual(data.count(b"\r\n"), 482)
        self.assertEqual(data.count(b"\n"), 482)
        self.assertEqual(changed_ident, 3)
        self.assertEqual(len(width_changes), 51)
        lines = split_lines(data)
        self.assertEqual(lines[0], build_offsets.HEADER_LINES[0])
        self.assertEqual(lines[1], build_offsets.HEADER_LINES[1])
        self.assertIn(b"uintptr_t", data)
        self.assertNotIn(b"unitptr_t", data)
        self.assertNotIn(b"Camera Up", data)
        self.assertNotIn(b"Camera Right", data)
        self.assertNotIn(b"Steph", data)
        self.assertNotIn(b"Il2CppDumpOut", data)

    def test_offsets_rows_hold_semantics(self):
        with open(TEMPLATE, "rb") as fh:
            template = split_lines(fh.read())
        with open(TEMPLATE, "rb") as fh:
            built = split_lines(build_offsets.rewrite()[0])
        ls = labels.load(TEMPLATE)
        self.assertEqual(len(template), len(built))
        rows = 0
        for idx, meta in enumerate(ls):
            li = meta["line"]
            t_row = ROW_RX.match(template[li])
            b_row = ROW_RX.match(built[li])
            self.assertIsNotNone(t_row, "template row %d" % (li + 1))
            self.assertIsNotNone(b_row, "built row %d" % (li + 1))
            rows += 1
            want_name = t_row.group(2)
            if idx == 120:
                want_name = want_name.replace("Camera Up", "Camera_Up")
            elif idx == 121:
                want_name = want_name.replace("Camera Right", "Camera_Right")
            self.assertEqual(b_row.group(2), want_name, "identifier on line %d" % (li + 1))
            self.assertEqual(t_row.group(7), b_row.group(7), "comment text on line %d" % (li + 1))
            self.assertEqual(template[li].find("//"), built[li].find("//"),
                             "comment column on line %d" % (li + 1))
            want = build_offsets.NEW_OFFSETS.get(idx, int(t_row.group(4), 16))
            self.assertEqual(int(b_row.group(4), 16), want, "value for label %d" % idx)
        self.assertEqual(rows, 401)
        self.assertEqual(build_offsets.NEW_OFFSETS[2], 0xAAD4360)
        self.assertEqual(build_offsets.NEW_OFFSETS[4], 0x90)
        self.assertEqual(build_offsets.NEW_OFFSETS[400], 0x2A0)

    def test_build_writes_same_bytes_to_disk(self):
        with tempfile.TemporaryDirectory(prefix="phantom_test_") as tmp:
            dst = os.path.join(tmp, "nested", "Offsets.hpp")
            path, digest = build_offsets.build(out_path=dst, verbose=False)
            self.assertEqual(path, dst)
            self.assertEqual(digest, OFFSETS_SHA256)
            with open(dst, "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), OFFSETS_SHA256)


class OffsetsGenericTests(unittest.TestCase):
    def test_ident_and_comment_helpers(self):
        self.assertEqual(build_offsets._ident("Camera Up"), "Camera_Up")
        self.assertEqual(build_offsets._ident("a-b c"), "a_b_c")
        self.assertEqual(build_offsets._ident("123"), "_123")
        self.assertEqual(build_offsets._ident("class"), "class_")
        self.assertEqual(build_offsets._ident(""), "x")
        self.assertEqual(build_offsets._comment("  a   b\n c "), "a b c")
        self.assertEqual(build_offsets._comment(None), "?")

    def test_is_reference_target_gate(self):
        ref = types.SimpleNamespace(cr=0xA2BAD60, mr=0xA4397F0, ps=8,
                                    md=types.SimpleNamespace(type_defs=[None] * 45107))
        self.assertTrue(build_offsets.is_reference_target(ref))
        for cr, mr, ps, n in ((0, 0xA4397F0, 8, 45107), (0xA2BAD60, 0, 8, 45107),
                              (0xA2BAD60, 0xA4397F0, 4, 45107),
                              (0xA2BAD60, 0xA4397F0, 8, 45106)):
            bad = types.SimpleNamespace(cr=cr, mr=mr, ps=ps,
                                        md=types.SimpleNamespace(type_defs=[None] * n))
            self.assertFalse(build_offsets.is_reference_target(bad))

    @staticmethod
    def _fake_ic(version=23, raw=(0x90, 0x98), layout=(0x10, 0x18)):
        raw = list(raw) if raw is not None else None
        layout = list(layout) if layout is not None else None

        def tinfo(ty):
            return (0, 0)

        L = types.SimpleNamespace(raw_field_offsets=lambda ti: raw,
                                  field_offsets=lambda ti, ctx=None: layout,
                                  tinfo=tinfo)
        return types.SimpleNamespace(
            md=types.SimpleNamespace(version=version,
                                     type_defs=[{"field_count": 2, "fieldStart": 0}],
                                     fields=[{"typeIndex": 0, "nameIndex": 0},
                                             {"typeIndex": 0, "nameIndex": 1}],
                                     string=lambda i: ""),
            L=L, is_valuetype=lambda ti: False, is_enum=lambda ti: False,
            is_generic_def=lambda ti: False, default_ctx=lambda ti: None, ps=8)

    def test_field_offsets_precedence_by_version(self):
        v29 = self._fake_ic(version=29)
        self.assertEqual(Il2Cpp.field_offsets_ex(v29, 0), ([0x10, 0x18], "layout"))
        v23 = self._fake_ic(version=23)
        self.assertEqual(Il2Cpp.field_offsets_ex(v23, 0), ([0x90, 0x98], "fieldOffsets"))
        v23_zero = self._fake_ic(version=23, raw=(0, 0), layout=None)
        self.assertEqual(Il2Cpp.field_offsets_ex(v23_zero, 0), ([0, 0], "fieldOffsets"))

        def tinfo(ty):
            return (0, 0)

        stride_ic = self._fake_ic(version=23, raw=None, layout=None)
        stride_ic.L = types.SimpleNamespace(
            raw_field_offsets=lambda ti: None, field_offsets=lambda ti, ctx=None: None,
            tinfo=tinfo, _class_base=lambda ti, ctx: 0, header=16,
            shape_from_raw=lambda data, bits, ctx: (8, 8))
        self.assertEqual(Il2Cpp.field_offsets_ex(stride_ic, 0), ([16, 24], "stride"))

    def test_generic_build_from_resolved_layout(self):
        class FakeIC:
            ps = 8
            cr = 0x111
            mr = 0x222

            def __init__(self):
                self.md = types.SimpleNamespace(
                    version=23,
                    type_defs=[{"field_count": 2, "fieldStart": 0},
                               {"field_count": 1, "fieldStart": 2}],
                    fields=[{"nameIndex": 0, "typeIndex": 0},
                            {"nameIndex": 1, "typeIndex": 1},
                            {"nameIndex": 2, "typeIndex": 2}],
                    string=lambda i: ["m_A", "m_B", "m_C"][i],
                    type_name=lambda ti: ["Game.Player", "Game.Empty"][ti])
                self.L = types.SimpleNamespace(
                    ptr_ty=0x333, type_count=2, field_offsets_ptr=0x444,
                    tinfo=lambda ty: (0, 0x10 if ty == 1 else 0x40 if ty == 2 else 0))
                self.e = types.SimpleNamespace(path="libunity.so")

            def field_offsets_ex(self, ti):
                return ([0x10, 0x20], "fieldOffsets") if ti == 0 else ([0], "stride")

            def is_enum(self, ti):
                return False

            def is_valuetype(self, ti):
                return False

            def is_interface(self, ti):
                return False

            def name_of(self, data, bits):
                return "System.Int32"

        ic = FakeIC()
        with tempfile.TemporaryDirectory(prefix="phantom_gen_") as tmp:
            dst = os.path.join(tmp, "Offsets.hpp")
            path, digest = build_offsets.build_for(ic, dst, label="Test Target", verbose=False)
            self.assertEqual(path, dst)
            with open(dst, "rb") as fh:
                raw = fh.read()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"))
            text = raw.decode("utf-8")
            lines = text.split("\r\n")
            self.assertEqual(lines[0], "// Auto-generated by Phantom Dumper - Test Target")
            self.assertEqual(lines[1], "// Source: Phantom Dumper Native IL2CPP Dumper (libunity.so + global-metadata v23)")
            self.assertIn("class Offsets {", text)
            self.assertIn("CodeRegistration = 0x111;", text)
            self.assertIn("MetadataRegistration = 0x222;", text)
            self.assertIn("TypesTable = 0x333;", text)
            self.assertIn("TypeCount = 0x2;", text)
            self.assertIn("FieldOffsetsTable = 0x444;", text)
            self.assertIn("not derived: no InitBase chain found in this image", text)
            self.assertIn("    // Game.Player (class)", text)
            self.assertIn("Game_Player_m_A = 0x10;  // System.Int32 (instance)", text)
            self.assertIn("Game_Player_m_B = 0x20;  // System.Int32 (static)", text)
            self.assertNotIn("Game_Empty", text)
            self.assertNotIn("m_C", text)
            self.assertTrue(text.endswith("};\r\n"))

    def test_generic_build_value_type_offsets_struct_relative(self):
        class FakeIC:
            ps = 8
            cr = 0x111
            mr = 0x222

            def __init__(self):
                self.md = types.SimpleNamespace(
                    version=29,
                    type_defs=[{"field_count": 3, "fieldStart": 0},
                               {"field_count": 1, "fieldStart": 3},
                               {"field_count": 1, "fieldStart": 4}],
                    fields=[{"nameIndex": 0, "typeIndex": 0},
                            {"nameIndex": 1, "typeIndex": 0},
                            {"nameIndex": 2, "typeIndex": 1},
                            {"nameIndex": 3, "typeIndex": 0},
                            {"nameIndex": 4, "typeIndex": 0}],
                    string=lambda i: ["m_X", "m_Y", "s_Zero", "value__", "m_A"][i],
                    type_name=lambda ti: ["Game.Vec3", "Game.Kind", "Game.Player"][ti])
                self.L = types.SimpleNamespace(
                    ptr_ty=0x333, type_count=3, field_offsets_ptr=0x444, header=16,
                    tinfo=lambda ty: (0, 0x10 if ty == 1 else 0))
                self.e = types.SimpleNamespace(path="libil2cpp.so")

            def field_offsets_ex(self, ti):
                return ([0x10, 0x14, 0x8] if ti == 0 else [0x10]), "layout"

            def is_enum(self, ti):
                return ti == 1

            def is_valuetype(self, ti):
                return ti in (0, 1)

            def is_interface(self, ti):
                return False

            def name_of(self, data, bits):
                return "System.Int32"

        ic = FakeIC()
        with tempfile.TemporaryDirectory(prefix="phantom_gen_") as tmp:
            dst = os.path.join(tmp, "Offsets.hpp")
            build_offsets.build_for(ic, dst, label="VT Test", verbose=False)
            with open(dst, "rb") as fh:
                text = fh.read().decode("utf-8")
            self.assertIn("// Conventions:", text)
            self.assertIn("    // Game.Vec3 (struct)", text)
            self.assertIn("Game_Vec3_m_X = 0x0;  // System.Int32 (instance)", text)
            self.assertIn("Game_Vec3_m_Y = 0x4;  // System.Int32 (instance)", text)
            self.assertIn("Game_Vec3_s_Zero = 0x8;  // System.Int32 (static)", text)
            self.assertIn("    // Game.Kind (enum)", text)
            self.assertIn("Game_Kind_value = 0x0;  // System.Int32 (instance)", text)
            self.assertIn("    // Game.Player (class)", text)
            self.assertIn("Game_Player_m_A = 0x10;  // System.Int32 (instance)", text)

    def test_build_targets_manifest(self):
        fake = types.SimpleNamespace(cr=0x111, mr=0x222, e=object())

        def resolve(ic, q):
            if q == "COW.GameFacade::GetLocalPlayerUserID":
                return {"rva": 0x1234, "type": "COW.GameFacade",
                        "name": "GetLocalPlayerUserID"}
            if q == "COW.GameFacade::CurrentLocalPlayerID":
                return {"rva": 0x5678, "type": "COW.GameFacade",
                        "name": "CurrentLocalPlayerID"}
            return None

        with mock.patch.object(finders, "resolve_method", side_effect=resolve), \
                mock.patch.object(finders, "derive_initbase",
                                  return_value={"ok": True, "initbase": 0x5000,
                                                "slot": 0x6000, "rva": 0x1234}):
            from core import ida_bridge
            man = ida_bridge.build_targets_manifest(fake)
        self.assertEqual(man["targets"], {
            "COW.GameFacade::GetLocalPlayerUserID": 0x1234,
            "COW.GameFacade::CurrentLocalPlayerID": 0x5678,
        })
        self.assertEqual(man["probes"], [0x111, 0x222, 0x5000, 0x5008, 0x5010, 0x6000])


    def test_build_for_reference_target_uses_generic_build(self):
        fake_ic = types.SimpleNamespace(name="max-ref")
        seen = {}

        def fake_generic(ic, out_path, label=None, verbose=True):
            seen.update({"ic": ic, "out": out_path, "label": label, "verbose": verbose})
            return out_path, "generic-digest"

        with mock.patch.object(build_offsets, "is_reference_target", return_value=True), \
             mock.patch.object(build_offsets, "generic_build", side_effect=fake_generic), \
             mock.patch.object(build_offsets, "build", side_effect=AssertionError("template branch used")):
            path, digest = build_offsets.build_for(fake_ic, "x.hpp", verbose=False)
        self.assertEqual((path, digest), ("x.hpp", "generic-digest"))
        self.assertIs(seen["ic"], fake_ic)
        self.assertEqual(seen["label"], build_offsets.REFERENCE_LABEL)
        self.assertFalse(seen["verbose"])

        with mock.patch.object(build_offsets, "is_reference_target", return_value=True), \
             mock.patch.object(build_offsets, "generic_build", side_effect=fake_generic):
            build_offsets.build_for(fake_ic, "y.hpp", label="Custom Target", verbose=False)
        self.assertEqual(seen["label"], "Custom Target")


class MetadataV23Tests(unittest.TestCase):
    def _check(self, compact: bool, profile: str, ranges: list[tuple[int, int]],
               tokens: tuple[int, int]):
        blob = make_v23_metadata(compact=compact)
        with tempfile.TemporaryDirectory(prefix="phantom_v23_") as tmp:
            path = os.path.join(tmp, "global-metadata.dat")
            with open(path, "wb") as fh:
                fh.write(blob)
            md = Metadata(path)
            try:
                self.assertEqual(md.version, 23)
                self.assertTrue(md.v23)
                self.assertEqual(md.v23_profile, profile)
                self.assertEqual(len(md.type_defs), 1)
                self.assertEqual(md.type_name(0), "System.Foo")
                self.assertEqual(md.string(md.type_defs[0]["nameIndex"]), "Foo")
                self.assertEqual(md.string(md.type_defs[0]["namespaceIndex"]), "System")
                self.assertEqual(len(md.methods), 1)
                self.assertEqual(md.string(md.methods[0]["nameIndex"]), "Method")
                self.assertEqual(md.methods[0]["token"], 0x06000001)
                self.assertEqual(md.methods[0]["parameterCount"], 1)
                self.assertEqual(len(md.fields), 1)
                self.assertEqual(md.string(md.fields[0]["nameIndex"]), "m_Value")
                self.assertEqual(md.fields[0]["token"], tokens[0])
                self.assertEqual(md.string(md.params[0]["nameIndex"]), "bar")
                self.assertEqual(md.string(md.properties[0]["nameIndex"]), "prop")
                self.assertEqual(md.string(md.events[0]["nameIndex"]), "evt")
                self.assertEqual(md.string(md.images[0]["nameIndex"]), "image")
                self.assertEqual(md.assemblies[0]["imageIndex"], 0)
                self.assertEqual(len(md.generic_containers), 1)
                self.assertEqual(len(md.generic_parameters), 1)
                self.assertEqual(md.string(md.generic_parameters[0]["nameIndex"]), "T")
                self.assertEqual(md.image_type_ranges(md.images[0]), ranges)
                self.assertEqual(list(md.image_type_indices(md.images[0])),
                                 [0, 0] if compact else [0])
                notes = md.validate()
                self.assertFalse(any("WARN" in n for n in notes), notes)
            finally:
                md.close()

    def test_stock_profile_parses(self):
        self._check(False, "stock", [(0, 1)], (0x04000001, 0x17000001))

    def test_compact_profile_parses(self):
        self._check(True, "compact", [(0, 1), (0, 1)], (0x0401, 0x1701))


class AobTests(unittest.TestCase):
    def test_parse_aob_wildcards(self):
        rx, n = finders.parse_aob("7F 45 ?C 4? ??")
        self.assertEqual(n, 5)
        self.assertTrue(rx.match(b"\x7f\x45\x4c\x46\x00"))
        self.assertFalse(rx.match(b"\x7f\x45\x4d\x46\x00"))
        self.assertFalse(rx.match(b"\x7f\x45\x4c\xc6\x00"))
        self.assertIsNone(rx.match(b"\x7f\x45\x4c\x46"))

    def test_parse_aob_rejects_garbage(self):
        for bad in ("", "   ", "GG", "123", "7F 45 ZZ"):
            with self.assertRaises(ValueError):
                finders.parse_aob(bad)

    def test_aob_scan_uses_offsets_and_display_va(self):
        fake = types.SimpleNamespace(
            data=b"\x00\x11\x7fELF\x22\x7fELF\x33",
            segments=[],
            load_bias=0,
            offset_to_vaddr=lambda off: off,
        )
        hits = finders.aob_scan(fake, "7F 45 4C 46", scope="all", limit=10, va_base=0x1000)
        self.assertEqual([h["offset"] for h in hits], [2, 7])
        self.assertEqual(hits[0]["rva"], 2)
        self.assertEqual(hits[0]["va"], 0x1002)
        self.assertEqual(hits[0]["bytes"], "7F454C46")


class DepsTests(unittest.TestCase):
    def test_ensure_auto_installs_missing_module(self):
        from core import deps
        fake = types.SimpleNamespace(__name__="phantom_fake_dep")
        run = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""))
        before = deps.install_events()
        with mock.patch.object(deps.importlib, "import_module",
                               side_effect=[ImportError("missing"), ImportError("missing"), fake]), \
             mock.patch.object(deps, "_run", run):
            got = deps.ensure("phantom_fake_dep", "phantom-fake-dep==1.0")
        if "phantom-fake-dep==1.0" not in before:
            deps._installed.remove("phantom-fake-dep==1.0")
        self.assertIs(got, fake)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:4], [sys.executable, "-m", "pip", "install"])
        self.assertIn("phantom-fake-dep==1.0", cmd)

    def test_ensure_surfaces_pip_failure(self):
        from core import deps
        run = mock.Mock(return_value=types.SimpleNamespace(
            returncode=1, stdout="", stderr="ERROR: offline"))
        with mock.patch.object(deps.importlib, "import_module",
                               side_effect=ImportError("missing")), \
             mock.patch.object(deps, "_run", run):
            with self.assertRaises(RuntimeError) as ctx:
                deps.ensure("phantom_missing_dep", "phantom-missing==9")
        self.assertIn("pip install phantom-missing==9 failed", str(ctx.exception))
        self.assertEqual(run.call_count, 1)


class XapkTests(unittest.TestCase):
    def test_extract_synthetic_dual_abi_bundle(self):
        with tempfile.TemporaryDirectory(prefix="phantom_xapk_test_") as tmp:
            archive = os.path.join(tmp, "com.dts.freefiremax.xapk")
            elf64, elf32, md = write_synthetic_xapk(archive)
            dest_root = os.path.join(tmp, "out")
            res = xapk.extract(archive, dest_root=dest_root)

            self.assertEqual(res["kind"].upper(), "XAPK")
            self.assertEqual(res["package"], "com.dts.freefiremax")
            self.assertEqual(res["version_name"], "2.135.1")
            self.assertEqual(res["version_code"], "2135101")
            self.assertEqual(res["abi"], "arm64-v8a")
            self.assertEqual(set(res["abis"]), {"arm64-v8a", "armeabi-v7a"})
            self.assertEqual(res["warnings"], [])
            self.assertEqual(res["metadata_version"], 31)
            self.assertIn("config.arm64_v8a.apk", res["so_source"])
            self.assertEqual(res["so_member"], "lib/arm64-v8a/libil2cpp.so")
            self.assertIn("base.apk", res["md_source"])
            self.assertEqual(res["dest_dir"],
                             os.path.join(dest_root, "com.dts.freefiremax_2.135.1"))

            so_path = os.path.join(res["dest_dir"], "libil2cpp.so")
            md_path = os.path.join(res["dest_dir"], "global-metadata.dat")
            v8 = os.path.join(res["dest_dir"], "arm64-v8a", "libil2cpp.so")
            v7 = os.path.join(res["dest_dir"], "armeabi-v7a", "libil2cpp.so")
            for path, want in ((so_path, elf64), (v8, elf64), (v7, elf32), (md_path, md)):
                self.assertTrue(os.path.isfile(path), path)
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(), want, path)
            self.assertEqual(res["so_size"], len(elf64))
            self.assertEqual(res["md_size"], len(md))
            self.assertEqual(res["so_sha256"], hashlib.sha256(elf64).hexdigest())
            self.assertEqual(res["md_sha256"], hashlib.sha256(md).hexdigest())
            self.assertEqual(res["abi_sha256"]["arm64-v8a"], res["so_sha256"])
            self.assertEqual(res["abi_sha256"]["armeabi-v7a"], hashlib.sha256(elf32).hexdigest())

    def test_extract_rejects_broken_archive(self):
        with tempfile.TemporaryDirectory(prefix="phantom_xapk_bad_") as tmp:
            bad = os.path.join(tmp, "broken.xapk")
            with open(bad, "wb") as fh:
                fh.write(b"not a zip archive")
            with self.assertRaises(xapk.XapkError):
                xapk.extract(bad, dest_root=os.path.join(tmp, "out"))


class EmulatorTests(unittest.TestCase):
    SERIAL = "127.0.0.1:5555"

    def _device(self, serial=None, state="device", model="LDPlayer_9"):
        return {"serial": serial or self.SERIAL, "state": state, "details": {},
                "model": model, "device": "", "product": "", "transport_id": "1"}

    def _fake_session(self, mem="default", root="su", running=True):
        if isinstance(mem, str):
            mem = emulator._fake_process_memory()
        fake = emulator._FakeAdb(mem=mem, root=root, running=running)
        fake.device_list = [self._device()]
        return fake, emulator.EmulatorSession.attach(serial=self.SERIAL, adb=fake)

    def _plain_apk(self, tmp, package="com.test.game", version_name="1.2.3", code=45):
        path = os.path.join(tmp, "plain.apk")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("AndroidManifest.xml",
                        emulator._make_axml(package, version_name, code))
        return path

    # ---------------------------------------------------------------- module selftest
    def test_emulator_selftest_passes(self):
        self.assertEqual(emulator._selftest(verbose=False), 0)

    # ---------------------------------------------------------------- endpoints / discovery
    def test_endpoint_table_is_deduped_and_ordered(self):
        cands = emulator.endpoint_candidates()
        eps = [c["endpoint"] for c in cands]
        self.assertEqual(len(eps), 32)
        self.assertEqual(len(set(eps)), 32)
        self.assertEqual(cands[0], {"endpoint": "127.0.0.1:5555", "profile": "LDPlayer",
                                    "host": "127.0.0.1", "port": 5555})
        self.assertEqual({c["profile"] for c in cands},
                         {"LDPlayer", "BlueStacks", "MuMu", "Nox", "MEmu",
                          "Genymotion", "Waydroid"})
        # overlapping ports belong to the first profile that claims them
        self.assertEqual(emulator.profile_for_endpoint("127.0.0.1:5565"), "LDPlayer")
        self.assertEqual(emulator.profile_for_endpoint("127.0.0.1:5575"), "BlueStacks")
        self.assertEqual(emulator.profile_for_endpoint("127.0.0.1:16384"), "MuMu")
        self.assertEqual(emulator.profile_for_endpoint("127.0.0.1:62025"), "Nox")
        self.assertEqual(emulator.profile_for_endpoint("127.0.0.1:21513"), "MEmu")
        self.assertEqual(emulator.profile_for_endpoint("emulator-5554"), "Android AVD")
        self.assertEqual(emulator.profile_for_endpoint("192.168.240.112:5555"), "Waydroid")

    def test_parse_devices_describe_and_format(self):
        text = ("* daemon not running; starting now at tcp:5037\n"
                "* daemon started successfully\n"
                "List of devices attached\n"
                "127.0.0.1:5555         device product:LDPlayer model:LDPlayer_9 device:x transport_id:1\n"
                "emulator-5554          offline\n"
                "127.0.0.1:7555         unauthorized transport_id:2\n"
                "\n")
        devs = adb.parse_devices(text)
        self.assertEqual([d["serial"] for d in devs],
                         ["127.0.0.1:5555", "emulator-5554", "127.0.0.1:7555"])
        d0 = emulator.describe_device(devs[0])
        self.assertEqual(d0["profile"], "LDPlayer")
        self.assertEqual(d0["model"], "LDPlayer_9")
        self.assertIsNone(d0["state_hint"])
        d1 = emulator.describe_device(devs[1])
        self.assertEqual(d1["profile"], "Android AVD")
        self.assertIn("booting", d1["state_hint"])
        d2 = emulator.describe_device(devs[2])
        self.assertEqual(d2["profile"], "MuMu")
        self.assertIn("USB debugging", d2["state_hint"])
        self.assertEqual(emulator.format_device(d0),
                         "127.0.0.1:5555 · LDPlayer · device · LDPlayer_9")
        self.assertEqual(emulator.format_device(devs[1]),
                         "emulator-5554 · Android AVD · offline")

    def test_discover_probes_tcp_and_connects(self):
        fake = emulator._FakeAdb(mem=None)
        fake.device_list = [self._device()]
        fake.connectable = {"127.0.0.1:5557", "127.0.0.1:62001"}
        open_ports = {("127.0.0.1", 5555), ("127.0.0.1", 5557), ("127.0.0.1", 62001)}
        probed = []

        def tcp(host, port):
            probed.append((host, port))
            return (host, port) in open_ports

        devs = emulator.discover(fake, probe_tcp=True, tcp_check=tcp)
        self.assertEqual([d["serial"] for d in devs],
                         ["127.0.0.1:5555", "127.0.0.1:5557", "127.0.0.1:62001"])
        self.assertEqual([d["profile"] for d in devs], ["LDPlayer", "LDPlayer", "Nox"])
        self.assertEqual(len(probed), 31)      # 32 endpoints minus the already-listed 5555
        self.assertEqual(len(emulator.discover(fake, probe_tcp=False)), 3)

    def test_attach_error_codes(self):
        fake = emulator._FakeAdb(mem=None)
        fake.device_list = []
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.EmulatorSession.attach(serial=None, adb=fake)
        self.assertEqual(ctx.exception.code, "no_device")
        self.assertIn("emulator", ctx.exception.hint.lower())
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.EmulatorSession.attach(serial=self.SERIAL, adb=fake)
        self.assertEqual(ctx.exception.code, "device_not_found")
        fake.device_list = [self._device("emulator-5554", state="offline", model="")]
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.EmulatorSession.attach(serial=None, adb=fake)
        self.assertEqual(ctx.exception.code, "device_offline")
        self.assertIn("booting", ctx.exception.hint)

    def test_root_modes_and_denial(self):
        _, sess_su = self._fake_session(root="su")
        self.assertEqual(sess_su.ensure_root(), "su")
        _, sess_adb = self._fake_session(root="adb")
        self.assertEqual(sess_adb.ensure_root(), "adb")
        fake, sess_none = self._fake_session(root="none")
        with self.assertRaises(emulator.EmulatorError) as ctx:
            sess_none.ensure_root()
        self.assertEqual(ctx.exception.code, "root_denied")
        self.assertIn("installed", ctx.exception.hint.lower())

    def test_find_adb_missing_has_hint(self):
        with self.assertRaises(adb.AdbError) as ctx:
            adb.find_adb("Z:\\no\\such\\dir\\adb.exe")
        self.assertEqual(ctx.exception.code, "adb_missing")
        self.assertTrue(ctx.exception.hint)
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "adb.exe")
            with open(exe, "wb") as fh:
                fh.write(b"MZ")
            self.assertEqual(adb.find_adb(exe), os.path.abspath(exe))

    # ---------------------------------------------------------------- maps / props
    def test_maps_modules_and_regions(self):
        txt = ("71000000-71020000 r--p 00000000 fd:01 123 /data/app/~~x/com.a-1/base.apk\n"
               "e0000000-e0120000 r-xp 00000000 fd:01 124 /data/app/~~x/com.a-1/lib/arm/libil2cpp.so (deleted)\n"
               "e0120000-e0140000 rw-p 00120000 fd:01 124 /data/app/~~x/com.a-1/lib/arm/libil2cpp.so (deleted)\n"
               "70000000-70010000 r-xp 00000000 fd:00 10 /system/lib/libc.so\n"
               "80000000-80100000 rw-p 00000000 00:00 0 [heap]\n"
               "90000000-90111000 rw-p 00000000 00:00 0 [anon:dalvik-main]\n"
               "a0000000-a0001000 ---p 00000000 00:00 0 \n")
        rows = emulator.parse_maps(txt)
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[1]["start"], 0xE0000000)
        self.assertEqual(rows[1]["size"], 0x120000)
        mods = emulator.maps_to_modules(rows)
        self.assertEqual([m["name"] for m in mods], ["libc.so", "libil2cpp.so"])
        il2 = mods[1]
        self.assertEqual(il2["path"], "/data/app/~~x/com.a-1/lib/arm/libil2cpp.so")
        self.assertEqual(il2["base"], 0xE0000000)
        self.assertEqual(il2["size"], 0x140000)
        regs = emulator.maps_to_regions(rows)
        self.assertEqual([r["base"] for r in regs], [0x71000000, 0x80000000, 0x90000000])
        self.assertEqual(regs[1]["path"], "")
        self.assertEqual(regs[2]["path"], "")

    def test_props_abis_and_native_bridge(self):
        props = emulator.parse_getprop(
            "[ro.product.cpu.abi]: [x86_64]\n"
            "[ro.product.cpu.abilist]: [x86_64,arm64-v8a,armeabi-v7a,armeabi]\n"
            "[ro.dalvik.vm.native.bridge]: [libndk_translation.so]\n"
            "[ro.sf.lcd_density]: [320]\n")
        self.assertEqual(props["ro.sf.lcd_density"], "320")
        self.assertEqual(emulator.device_abis(props),
                         ["x86_64", "arm64-v8a", "armeabi-v7a", "armeabi"])
        self.assertTrue(emulator.has_native_bridge(props))
        self.assertFalse(emulator.has_native_bridge({"ro.dalvik.vm.native.bridge": "0"}))
        self.assertFalse(emulator.has_native_bridge({}))

    # ---------------------------------------------------------------- splits
    def test_classify_split_variants(self):
        cases = {
            "base": "base", "base.apk": "base", "config.base": "base",
            "config.arm64_v8a": "abi", "config.x86": "abi",
            "split_config.armeabi_v7a": "abi", "base-arm64_v8a": "abi",
            "base-arm64_v8a.apk": "abi", "config.xhdpi": "density",
            "base-hdpi": "density", "config.anydpi": "density",
            "config.xxhdpi": "density", "config.420dpi": "density",
            "config.en": "other", "config.zh": "other", "feature_pack": "other",
        }
        for sid, want in cases.items():
            self.assertEqual(emulator.classify_split(sid), want, sid)

    def test_select_splits_density_and_fallbacks(self):
        splits = [{"file": "config.xxhdpi.apk", "id": "config.xxhdpi"},
                  {"file": "config.mdpi.apk", "id": "config.mdpi"},
                  {"file": "config.hdpi.apk", "id": "config.hdpi"},
                  {"file": "config.nodpi.apk", "id": "config.nodpi"},
                  {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"},
                  {"file": "config.zh.apk", "id": "config.zh"},
                  {"file": "base.apk", "id": "base"}]
        ids = [s["id"] for s in emulator.select_splits(splits, ["arm64-v8a"], density=420)]
        self.assertEqual(ids, ["base", "config.zh", "config.arm64_v8a",
                               "config.nodpi", "config.xxhdpi"])
        # no density reported -> target 320 -> hdpi (240) is nearer than xxhdpi (480)
        ids = [s["id"] for s in emulator.select_splits(splits, ["arm64-v8a"], density=None)]
        self.assertEqual(ids, ["base", "config.zh", "config.arm64_v8a",
                               "config.nodpi", "config.hdpi"])
        # ARM-only bundle on an x86 emulator: only a native bridge makes it installable
        arm_splits = [s for s in splits if s["id"] in ("base", "config.arm64_v8a")]
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.select_splits(arm_splits, ["x86_64"], native_bridge=False)
        self.assertEqual(ctx.exception.code, "no_matching_abi")
        self.assertIn("ARM translation", ctx.exception.hint)
        ids = [s["id"] for s in emulator.select_splits(arm_splits, ["x86_64"], native_bridge=True)]
        self.assertEqual(ids, ["base", "config.arm64_v8a"])

    # ---------------------------------------------------------------- AXML / bundle manifests
    def test_axml_manifest_and_apk_package(self):
        axml = emulator._make_axml("com.test.game", "1.2.3", 45)
        info = emulator.parse_axml_manifest(axml)
        self.assertEqual(info, {"package": "com.test.game", "version_name": "1.2.3",
                                "version_code": "45", "split": "", "min_sdk": ""})
        txt = (b'<?xml version="1.0"?><manifest package="com.plain.app" '
               b'versionName="9.9" versionCode="909"/>')
        info2 = emulator.parse_axml_manifest(txt)
        self.assertEqual((info2["package"], info2["version_name"], info2["version_code"]),
                         ("com.plain.app", "9.9", "909"))
        with tempfile.TemporaryDirectory() as tmp:
            apk = os.path.join(tmp, "x.apk")
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)
            self.assertEqual(emulator.apk_package(apk)["package"], "com.test.game")
            bad = os.path.join(tmp, "bad.apk")
            with open(bad, "wb") as fh:
                fh.write(b"nope")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.apk_package(bad)
            self.assertEqual(ctx.exception.code, "bad_apk")
            empty = os.path.join(tmp, "empty.apk")
            with zipfile.ZipFile(empty, "w") as zf:
                zf.writestr("readme.txt", "x")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.apk_package(empty)
            self.assertEqual(ctx.exception.code, "bad_apk")

    def test_read_bundle_manifest_kinds(self):
        with tempfile.TemporaryDirectory() as tmp:
            xapk_path = emulator._make_fake_xapk(os.path.join(tmp, "g.xapk"))
            man = emulator.read_bundle_manifest(xapk_path)
            self.assertEqual((man["kind"], man["package"], man["version_name"],
                              man["version_code"], man["manifest_file"]),
                             ("XAPK", "com.test.game", "1.2.3", "45", "manifest.json"))
            self.assertEqual([s["id"] for s in man["splits"]],
                             ["base", "config.arm64_v8a", "config.armeabi_v7a", "config.xhdpi"])
            apkm = os.path.join(tmp, "g.apkm")
            with zipfile.ZipFile(apkm, "w") as zf:
                zf.writestr("info.json", json.dumps({
                    "pname": "com.test.apkm", "versionName": "7.0", "versionCode": "70",
                    "splits": [{"file": "base.apk"},
                               {"file": "split_config.arm64_v8a.apk"}]}))
                zf.writestr("base.apk", b"PK")
            m2 = emulator.read_bundle_manifest(apkm)
            self.assertEqual((m2["kind"], m2["package"], m2["version_name"],
                              m2["manifest_file"]),
                             ("APKM", "com.test.apkm", "7.0", "info.json"))
            self.assertEqual([s["id"] for s in m2["splits"]],
                             ["base", "split_config.arm64_v8a"])
            apks = os.path.join(tmp, "g.apks")
            with zipfile.ZipFile(apks, "w") as zf:
                zf.writestr("splits/base-master.apk", b"PK")
                zf.writestr("splits/base-arm64_v8a.apk", b"PK")
                zf.writestr("toc.pb", b"\x00")
            m3 = emulator.read_bundle_manifest(apks)
            self.assertEqual(m3["kind"], "APKS")
            self.assertEqual([s["id"] for s in m3["splits"]], ["base", "base-arm64_v8a"])
            nomf = os.path.join(tmp, "nomanifest.xapk")
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as b:
                b.writestr("AndroidManifest.xml",
                           emulator._make_axml("com.nomf.app", "3.1", 31))
            with zipfile.ZipFile(nomf, "w") as zf:
                zf.writestr("base.apk", buf.getvalue())
                zf.writestr("config.arm64_v8a.apk", b"PK")
            m4 = emulator.read_bundle_manifest(nomf)
            self.assertEqual((m4["kind"], m4["package"], m4["version_name"],
                              m4["version_code"], m4["manifest_file"]),
                             ("XAPK", "com.nomf.app", "3.1", "31", None))
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.read_bundle_manifest(os.path.join(tmp, "missing.xapk"))
            self.assertEqual(ctx.exception.code, "bundle_missing")
            broken = os.path.join(tmp, "broken.xapk")
            with open(broken, "wb") as fh:
                fh.write(b"not a zip")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.read_bundle_manifest(broken)
            self.assertEqual(ctx.exception.code, "bad_bundle")

    # ---------------------------------------------------------------- install / launch
    def test_install_bundle_selects_splits_and_launches(self):
        with tempfile.TemporaryDirectory() as tmp:
            xapk_path = emulator._make_fake_xapk(os.path.join(tmp, "g.xapk"))
            fake, sess = self._fake_session(mem=None)
            res = emulator.install_bundle(sess, xapk_path)
            self.assertTrue(res["ok"])
            self.assertEqual(res["package"], "com.test.game")
            self.assertEqual(res["kind"], "XAPK")
            self.assertEqual([s["id"] for s in res["splits"]],
                             ["base", "config.arm64_v8a", "config.armeabi_v7a", "config.xhdpi"])
            self.assertEqual(len(res["files"]), 4)
            self.assertEqual(fake.installs[-1]["flags"], ["-r", "-d"])
            lr = emulator.launch_app(sess, "com.test.game")
            self.assertTrue(lr["ok"])
            self.assertEqual(fake.launched, ["com.test.game"])
            lr2 = emulator.launch_app(sess, "com.test.game", activity=".MainActivity")
            self.assertTrue(lr2["ok"])
            self.assertEqual(fake.launched[-1], "com.test.game")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.launch_app(sess, "com.missing.app")
            self.assertEqual(ctx.exception.code, "launch_failed")
            self.assertTrue(ctx.exception.hint)
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.launch_app(sess, "  ")
            self.assertEqual(ctx.exception.code, "no_package")

    def test_install_retries_test_only_with_t_and_surfaces_failures(self):
        class RetryAdb(emulator._FakeAdb):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.attempts = 0

            def _do_install(self, files, flags):
                self.attempts += 1
                self.fail_install = "INSTALL_FAILED_TEST_ONLY" if self.attempts == 1 else None
                return super()._do_install(files, flags)

        with tempfile.TemporaryDirectory() as tmp:
            plain = self._plain_apk(tmp)
            fake = RetryAdb(mem=None)
            fake.device_list = [self._device()]
            sess = emulator.EmulatorSession.attach(serial=self.SERIAL, adb=fake)
            res = emulator.install_bundle(sess, plain)
            self.assertTrue(res["ok"])
            self.assertEqual(res["kind"], "APK")
            self.assertEqual(fake.attempts, 2)
            self.assertEqual(fake.installs[0]["flags"], ["-r", "-d"])
            self.assertEqual(fake.installs[1]["flags"], ["-r", "-d", "-t"])

            fake2 = emulator._FakeAdb(mem=None)
            fake2.device_list = [self._device()]
            fake2.fail_install = "INSTALL_FAILED_INSUFFICIENT_STORAGE"
            sess2 = emulator.EmulatorSession.attach(serial=self.SERIAL, adb=fake2)
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.install_bundle(sess2, plain)
            self.assertEqual(ctx.exception.code, "INSTALL_FAILED_INSUFFICIENT_STORAGE")
            self.assertIn("storage", ctx.exception.hint.lower())

            fake3, sess3 = self._fake_session(mem=None)
            fake3.props["ro.dalvik.vm.native.bridge"] = ""
            fake3.props["ro.product.cpu.abilist"] = "x86_64"
            fake3.props["ro.product.cpu.abi"] = "x86_64"
            xapk_path = emulator._make_fake_xapk(os.path.join(tmp, "g.xapk"))
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.install_bundle(sess3, xapk_path)
            self.assertEqual(ctx.exception.code, "no_matching_abi")
            self.assertEqual(fake3.installs, [])

    # ---------------------------------------------------------------- runtime dump
    def test_runtime_dump_memory_elf32_and_installed_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake, sess = self._fake_session()
            res = emulator.dump_runtime(sess, package="com.test.game",
                                        outdir=os.path.join(tmp, "mem"), mode="memory")
            self.assertEqual(res["mode"], "memory")
            self.assertEqual(res["root"], "su")
            self.assertEqual(res["pid"], fake.pid)
            self.assertEqual(res["soname"], "libil2cpp.so")
            self.assertEqual(res["base"], 0xE0000000)
            self.assertEqual(res["elf_class"], 32)
            self.assertEqual(os.path.basename(res["elf_path"]),
                             "libil2cpp_(0xE0000000).so")
            with open(res["elf_path"], "rb") as fh:
                so = fh.read()
            self.assertEqual(len(so), 0x120000)
            self.assertEqual(so[:4], b"\x7fELF")
            self.assertEqual(so[4], 1)
            self.assertEqual(struct.unpack_from("<H", so, 0x12)[0], 40)
            self.assertEqual(struct.unpack_from("<I", so, 0x20)[0], 0)   # e_shoff dropped
            phdr = struct.unpack_from("<IIIIIIII", so, 52)
            self.assertEqual((phdr[0], phdr[1], phdr[2], phdr[4], phdr[5]),
                             (1, 0, 0, 0x120000, 0x120000))
            self.assertEqual(os.path.basename(res["md_path"]),
                             "global-metadata_v29_(0xE0000000).dat")
            with open(res["md_path"], "rb") as fh:
                self.assertEqual(fh.read(), emulator._make_metadata(29))
            self.assertEqual(res["metadata"]["version"], 29)

            # auto -> installed fallback when /proc is unreadable (no root)
            xapk_path = emulator._make_fake_xapk(os.path.join(tmp, "g.xapk"))
            emulator.install_bundle(sess, xapk_path)
            fake2, sess2 = self._fake_session(mem=None)
            fake2.installed = fake.installed
            res2 = emulator.dump_runtime(sess2, package="com.test.game",
                                         outdir=os.path.join(tmp, "inst"), mode="auto")
            self.assertEqual(res2["mode"], "installed")
            self.assertEqual(res2["package"], "com.test.game")
            self.assertEqual(len(res2["split_paths"]), 4)
            with open(res2["elf_path"], "rb") as fh:
                so2 = fh.read()
            self.assertEqual((so2[:4], so2[4]), (b"\x7fELF", 2))     # arm64-v8a preferred
            with open(res2["md_path"], "rb") as fh:
                self.assertEqual(fh.read(), emulator._make_metadata(29))
            self.assertEqual(res2["metadata"]["version"], 29)
            self.assertEqual(res2["warnings"], [])

            # memory-only mode must not silently fall back
            with self.assertRaises(emulator.EmulatorError):
                emulator.dump_runtime(sess2, package="com.test.game",
                                      outdir=os.path.join(tmp, "m2"), mode="memory")

    def test_runtime_dump_error_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, sess = self._fake_session(mem=None)
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.dump_runtime(sess, package="com.test.game", outdir=tmp, mode="bogus")
            self.assertEqual(ctx.exception.code, "bad_mode")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.dump_runtime(sess, package="com.not.installed", outdir=tmp,
                                      mode="installed")
            self.assertEqual(ctx.exception.code, "not_installed")
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.dump_runtime(sess, package="", outdir=tmp, mode="installed")
            self.assertEqual(ctx.exception.code, "no_package")
            fake_idle, sess_idle = self._fake_session(mem=None, running=False)
            with self.assertRaises(emulator.EmulatorError) as ctx:
                emulator.dump_runtime(sess_idle, package="com.test.game", outdir=tmp,
                                      mode="memory")
            self.assertEqual(ctx.exception.code, "not_running")

    # ---------------------------------------------------------------- host launcher
    def test_emulator_programs_detects_sdk_avd_and_find_picks(self):
        with tempfile.TemporaryDirectory() as tmp:
            avd_home = os.path.join(tmp, "avd")
            os.makedirs(avd_home)
            with open(os.path.join(avd_home, "Test_AVD.ini"), "w", encoding="utf-8") as fh:
                fh.write("avd.ini.encoding=UTF-8\npath=%s\n" % os.path.join(tmp, "Test_AVD.avd"))
            sdk = os.path.join(tmp, "sdk")
            emu_dir = os.path.join(sdk, "emulator")
            os.makedirs(emu_dir)
            exe_name = "emulator.exe" if os.name == "nt" else "emulator"
            exe_path = os.path.join(emu_dir, exe_name)
            with open(exe_path, "wb") as fh:
                fh.write(b"MZ")
            env = {"ANDROID_AVD_HOME": avd_home, "ANDROID_HOME": sdk, "ANDROID_SDK_ROOT": sdk}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(emulator, "_memu_vms", return_value=[]):
                progs = emulator.emulator_programs()
            avd = [p for p in progs if p["name"] == "Test_AVD"]
            self.assertTrue(avd, "fake AVD not detected: %r" % [p["name"] for p in progs])
            self.assertEqual(avd[0]["profile"], "Android AVD")
            self.assertEqual(avd[0]["args"], ["-avd", "Test_AVD"])
            self.assertEqual(os.path.normcase(avd[0]["path"]), os.path.normcase(exe_path))
            self.assertEqual(len({(p["path"], tuple(p["args"])) for p in progs}), len(progs))
        cands = [
            {"profile": "BlueStacks", "name": "BlueStacks 5", "path": r"C:\e\HD-Player.exe", "args": []},
            {"profile": "LDPlayer", "name": "LDPlayer 9", "path": r"C:\e\dnplayer.exe", "args": []},
            {"profile": "Android AVD", "name": "Pixel_7", "path": r"C:\e\emulator.exe",
             "args": ["-avd", "Pixel_7"]},
        ]
        self.assertEqual(emulator.find_emulator("LDPlayer", cands)["name"], "LDPlayer 9")
        self.assertEqual(emulator.find_emulator("ldplayer", cands)["name"], "LDPlayer 9")
        self.assertEqual(emulator.find_emulator("AVD", cands)["name"], "Pixel_7")
        self.assertEqual(emulator.find_emulator(None, cands)["name"], "BlueStacks 5")
        self.assertIsNone(emulator.find_emulator("Nox", cands))
        self.assertIsNone(emulator.find_emulator("LDPlayer", []))
        self.assertIn("LDPlayer", emulator.format_program(cands[1]))

    def test_start_emulator_spawns_and_waits(self):
        fake = emulator._FakeAdb(mem=None)
        cands = [
            {"profile": "LDPlayer", "name": "LDPlayer 9", "path": r"C:\e\dnplayer.exe", "args": []},
            {"profile": "Android AVD", "name": "Pixel_7", "path": r"C:\e\emulator.exe",
             "args": ["-avd", "Pixel_7"]},
        ]
        clock = {"t": 50.0}
        spawned = []

        class LiveProc:
            pid = 4242

            def poll(self):
                return None

        def spawn(cmd, cwd=None):
            spawned.append((cmd, cwd))
            return LiveProc()

        def tick(dt):
            clock["t"] += dt

        polls = {"n": 0}

        def lister(cli):
            polls["n"] += 1
            if polls["n"] < 3:
                return []
            return [emulator.describe_device(self._device())]

        res = emulator.start_emulator(profile="LDPlayer", adb=fake, candidates=cands,
                                      spawn=spawn, list_fn=lister, sleep_fn=tick,
                                      clock_fn=lambda: clock["t"], wait_timeout=30, poll=2,
                                      log=lambda *a: None)
        self.assertTrue(res["ok"])
        self.assertEqual(res["serial"], self.SERIAL)
        self.assertEqual(res["pid"], 4242)
        self.assertEqual(res["profile"], "LDPlayer")
        self.assertEqual(spawned[0][0], [cands[0]["path"]])
        self.assertEqual(spawned[0][1], os.path.dirname(cands[0]["path"]) or None)
        self.assertEqual(res["seconds"], 4.0)
        self.assertEqual(polls["n"], 3)

        # AVD candidate carries its -avd argument
        spawned.clear()
        res2 = emulator.start_emulator(
            profile="AVD", adb=fake, candidates=cands, spawn=spawn,
            list_fn=lambda c: [emulator.describe_device(self._device("emulator-5554"))],
            sleep_fn=tick, clock_fn=lambda: clock["t"], log=lambda *a: None)
        self.assertEqual(spawned[0][0], [cands[1]["path"], "-avd", "Pixel_7"])
        self.assertEqual(res2["serial"], "emulator-5554")

        # explicit exe + extra args override the detected candidate
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "my_emu.exe")
            with open(exe, "wb") as fh:
                fh.write(b"MZ")
            spawned.clear()
            res3 = emulator.start_emulator(
                exe=exe, args=["--fast"], adb=fake, candidates=cands, spawn=spawn,
                list_fn=lambda c: [emulator.describe_device(self._device())],
                sleep_fn=tick, clock_fn=lambda: clock["t"], log=lambda *a: None)
            self.assertEqual(spawned[0][0], [os.path.abspath(exe), "--fast"])
            self.assertEqual(res3["profile"], "Custom")

    def test_start_emulator_errors_and_attach_auto_start(self):
        fake = emulator._FakeAdb(mem=None)
        cands = [{"profile": "LDPlayer", "name": "LDPlayer 9", "path": r"C:\e\dnplayer.exe",
                  "args": []}]
        clock = {"t": 0.0}

        def tick(dt):
            clock["t"] += dt

        class LiveProc:
            pid = 1

            def poll(self):
                return None

        class DeadProc:
            pid = 2

            def poll(self):
                return 3

        kw = dict(adb=fake, candidates=cands, list_fn=lambda c: [], sleep_fn=tick,
                  clock_fn=lambda: clock["t"], log=lambda *a: None)

        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.start_emulator(profile="Nox", spawn=lambda c, cwd=None: LiveProc(), **kw)
        self.assertEqual(ctx.exception.code, "emulator_not_installed")
        self.assertIn("Nox", str(ctx.exception))
        self.assertIn("LDPlayer", str(ctx.exception))
        self.assertTrue(ctx.exception.hint)

        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.start_emulator(exe=os.path.join(ROOT, "no_such_emulator.exe"),
                                    spawn=lambda c, cwd=None: LiveProc(), **kw)
        self.assertEqual(ctx.exception.code, "emulator_not_installed")
        self.assertTrue(ctx.exception.hint)

        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.start_emulator(profile="LDPlayer", spawn=lambda c, cwd=None: DeadProc(),
                                    wait_timeout=30, **kw)
        self.assertEqual(ctx.exception.code, "emulator_start_failed")

        clock["t"] = 0.0
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.start_emulator(profile="LDPlayer", spawn=lambda c, cwd=None: LiveProc(),
                                    wait_timeout=5, poll=2, **kw)
        self.assertEqual(ctx.exception.code, "emulator_timeout")
        self.assertGreaterEqual(clock["t"], 5)

        # ensure_device(auto_start=False) -> None; attach(auto_start=False) keeps no_device
        self.assertIsNone(emulator.ensure_device(fake, auto_start=False, list_fn=lambda c: []))
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.EmulatorSession.attach(adb=fake)
        self.assertEqual(ctx.exception.code, "no_device")

        # attach(auto_start=True): booted launcher -> attached
        serial = self.SERIAL

        class BootAdb(emulator._FakeAdb):
            def __init__(self):
                emulator._FakeAdb.__init__(self, mem=None)
                self.booted = False

            def devices(self, timeout=20):
                if not self.booted:
                    return []
                return [{"serial": serial, "state": "device", "details": {},
                         "model": "LDPlayer_9", "device": "", "product": "", "transport_id": "1"}]

        boot = BootAdb()

        def spawn_boot(cmd, cwd=None):
            boot.booted = True
            return LiveProc()

        clock3 = {"t": 0.0}

        def tick3(dt):
            clock3["t"] += dt

        hooks = {"candidates": cands, "spawn": spawn_boot,
                 "list_fn": lambda c: [emulator.describe_device(d) for d in c.devices()],
                 "sleep_fn": tick3, "clock_fn": lambda: clock3["t"]}
        sess = emulator.EmulatorSession.attach(serial=self.SERIAL, adb=boot, auto_start=True,
                                               start_hooks=hooks, log=lambda *a: None)
        self.assertTrue(boot.booted)
        self.assertEqual(sess.serial, self.SERIAL)
        self.assertEqual(sess.profile(), "LDPlayer")

        # attach(auto_start=True) with nothing installed: hint logged, regular no_device
        logs = []
        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.EmulatorSession.attach(adb=emulator._FakeAdb(mem=None), log=logs.append,
                                            auto_start=True,
                                            start_hooks={"candidates": [], "list_fn": lambda c: [],
                                                         "sleep_fn": lambda dt: None})
        self.assertEqual(ctx.exception.code, "no_device")
        self.assertTrue(any("no installed emulator" in ln for ln in logs))

    def test_memu_memuc_candidates_and_handoff_wait(self):
        # memuc listvms parsing (injected runner — no real memuc.exe)
        vms = emulator._memu_vms("memuc.exe",
                                 run_fn=lambda cmd: "0,Test_VM,0,0,0\n1,Second_VM,1,0,99\n")
        self.assertEqual(vms, ["Test_VM", "Second_VM"])
        self.assertEqual(emulator._memu_vms("memuc.exe", run_fn=lambda cmd: "garbage\n"), [])
        fake_run = types.SimpleNamespace(stdout="0,MEmu,0,0,0\n", returncode=0)
        with mock.patch.object(emulator.subprocess, "run", return_value=fake_run) as run_m:
            self.assertEqual(emulator._memu_vms("memuc.exe"), ["MEmu"])
            self.assertEqual(run_m.call_args[0][0], ["memuc.exe", "listvms"])
        with mock.patch.object(emulator.subprocess, "run", side_effect=OSError("nope")):
            self.assertEqual(emulator._memu_vms("memuc.exe"), [])

        # emulator_programs prefers memuc.exe start -n <vm> (handoff) over MEmu.exe
        with tempfile.TemporaryDirectory() as tmp:
            memu_dir = os.path.join(tmp, "Program Files", "Microvirt", "MEmu")
            os.makedirs(memu_dir)
            memuc = os.path.join(memu_dir, "memuc.exe")
            memu_exe = os.path.join(memu_dir, "MEmu.exe")
            for p in (memuc, memu_exe):
                with open(p, "wb") as fh:
                    fh.write(b"MZ")
            env = {"ProgramFiles": os.path.join(tmp, "Program Files"),
                   "ProgramFiles(x86)": os.path.join(tmp, "Program Files (x86)"),
                   "LOCALAPPDATA": os.path.join(tmp, "LocalAppData"),
                   "ANDROID_AVD_HOME": os.path.join(tmp, "no_avd"),
                   "ANDROID_HOME": os.path.join(tmp, "no_sdk"),
                   "ANDROID_SDK_ROOT": os.path.join(tmp, "no_sdk")}

            def only_fake(memuc_path, run_fn=None):
                return ["Test_VM", "Second_VM"] if os.path.normcase(memuc_path) == os.path.normcase(memuc) else []

            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(emulator, "_memu_vms", side_effect=only_fake):
                progs = emulator.emulator_programs()
            memu = [p for p in progs if p["profile"] == "MEmu" and
                    os.path.normcase(p["path"]) == os.path.normcase(memuc)]
            self.assertEqual(len(memu), 2)
            self.assertEqual(memu[0]["args"], ["start", "-n", "Test_VM"])
            self.assertEqual(memu[1]["args"], ["start", "-n", "Second_VM"])
            self.assertTrue(all(p.get("handoff") for p in memu))
            self.assertEqual(memu[0]["name"], "MEmu Play (Test_VM)")

            # no VM list -> fall back to the GUI launcher (no handoff flag)
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(emulator, "_memu_vms", return_value=[]):
                progs2 = emulator.emulator_programs()
            memu2 = [p for p in progs2 if p["profile"] == "MEmu" and
                     os.path.normcase(p["path"]) == os.path.normcase(memu_exe)]
            self.assertEqual(len(memu2), 1)
            self.assertNotIn("handoff", memu2[0])

        # handoff launcher: exits 0 immediately, VM boots (offline -> online) past EXIT_GRACE
        fake = emulator._FakeAdb(mem=None)
        handoff_cands = [{"profile": "MEmu", "name": "MEmu Play", "path": r"C:\e\memuc.exe",
                          "args": ["start", "-n", "MEmu"], "handoff": True}]

        class HandoffProc:
            pid = 5151

            def poll(self):
                return 0

        clock = {"t": 0.0}

        def tick(dt):
            clock["t"] += dt

        steps = {"n": 0}

        def lister(cli):
            steps["n"] += 1
            if steps["n"] <= 4:
                return []
            if steps["n"] == 5:
                return [{"serial": "127.0.0.1:21503", "state": "offline", "profile": "MEmu"}]
            return [{"serial": "127.0.0.1:21503", "state": "device", "profile": "MEmu"}]

        res = emulator.start_emulator(profile="MEmu", adb=fake, candidates=handoff_cands,
                                      spawn=lambda cmd, cwd=None: HandoffProc(), list_fn=lister,
                                      sleep_fn=tick, clock_fn=lambda: clock["t"],
                                      wait_timeout=30, poll=2, log=lambda *a: None)
        self.assertTrue(res["ok"])
        self.assertEqual(res["serial"], "127.0.0.1:21503")
        self.assertEqual(clock["t"], 10.0)
        self.assertGreater(clock["t"], emulator.EXIT_GRACE)

        # non-handoff launcher exits with no device -> start_failed only after the grace
        clock2 = {"t": 0.0}

        def tick2(dt):
            clock2["t"] += dt

        class DeadProc:
            pid = 7

            def poll(self):
                return 1

        with self.assertRaises(emulator.EmulatorError) as ctx:
            emulator.start_emulator(profile="LDPlayer", adb=fake,
                                    candidates=[{"profile": "LDPlayer", "name": "LDPlayer 9",
                                                 "path": r"C:\e\dnplayer.exe", "args": []}],
                                    spawn=lambda cmd, cwd=None: DeadProc(),
                                    list_fn=lambda c: [], sleep_fn=tick2,
                                    clock_fn=lambda: clock2["t"], wait_timeout=30, poll=2,
                                    log=lambda *a: None)
        self.assertEqual(ctx.exception.code, "emulator_start_failed")
        self.assertGreaterEqual(clock2["t"], emulator.EXIT_GRACE)
        self.assertLess(clock2["t"], 30.0)

        # non-handoff launcher exits but its device is visible (offline) -> keeps waiting
        clock3 = {"t": 0.0}

        def tick3(dt):
            clock3["t"] += dt

        seq = {"n": 0}

        def lister3(cli):
            seq["n"] += 1
            if seq["n"] <= 6:
                return [{"serial": "127.0.0.1:5555", "state": "offline", "profile": "LDPlayer"}]
            return [{"serial": "127.0.0.1:5555", "state": "device", "profile": "LDPlayer"}]

        res3 = emulator.start_emulator(profile="LDPlayer", adb=fake,
                                       candidates=[{"profile": "LDPlayer", "name": "LDPlayer 9",
                                                    "path": r"C:\e\dnplayer.exe", "args": []}],
                                       spawn=lambda cmd, cwd=None: DeadProc(), list_fn=lister3,
                                       sleep_fn=tick3, clock_fn=lambda: clock3["t"],
                                       wait_timeout=30, poll=2, log=lambda *a: None)
        self.assertTrue(res3["ok"])
        self.assertEqual(res3["serial"], "127.0.0.1:5555")
        self.assertGreater(clock3["t"], emulator.EXIT_GRACE)

    # ---------------------------------------------------------------- memdump ELF32
    def test_memdump_reads_elf32_header_and_soname(self):
        class FakeMem:
            def __init__(self, regions):
                self._regs = regions

            def modules(self):
                return []

            def regions(self):
                return [{"base": b, "size": len(d), "perms": "r-xp", "path": p}
                        for b, d, p in self._regs]

            def read(self, addr, size):
                for b, d, _p in self._regs:
                    if b <= addr < b + len(d):
                        off = addr - b
                        return d[off:off + size]
                return b""

        elf = emulator._make_elf32(soname="libil2cpp.so")
        mem = FakeMem([(0x10000000, b"\x00" * 0x1000, ""),
                       (0x20000000, elf, "/data/app/x/lib/arm/libil2cpp.so")])
        info = memdump.read_elf_info(mem, 0x20000000)
        self.assertEqual((info["class"], info["ptr_size"], info["machine"]),
                         (32, 4, 40))
        self.assertEqual(info["span"], 0x120000)
        self.assertIsNone(memdump.read_elf64_info(mem, 0x20000000))
        self.assertEqual(memdump.elf_soname(mem, 0x20000000, info), "libil2cpp.so")
        img = memdump.find_elf_image(mem)
        self.assertEqual((img["base"], img["class"], img["soname"], img["machine"]),
                         (0x20000000, 32, "libil2cpp.so", 40))
        self.assertTrue(memdump.is_elf(elf[:64]))
        self.assertFalse(memdump.is_elf64(elf[:64]))

    # ---------------------------------------------------------------- memdump hardening
    def test_metadata_header_lenient_and_magic_patch(self):
        md = bytearray(emulator._make_metadata(31))
        struct.pack_into("<I", md, 0, 0)
        hdr = bytes(md[:memdump.MD_HDR_LEN])
        self.assertIsNone(memdump.parse_metadata_header(hdr))
        self.assertEqual(memdump.parse_metadata_header(hdr, allow_zero_magic=True),
                         (31, 0x110100))
        pad = ((len(md) + 0xFFF) & ~0xFFF) - len(md)
        blob = bytes(md) + b"\x00" * pad

        class Mem:
            def regions(self):
                return [{"base": 0x50000000, "size": len(blob), "perms": "rw-s",
                         "path": "/dev/zero"}]

            def read(self, addr, size):
                off = addr - 0x50000000
                return blob[off:off + size]

            def read_filled(self, addr, size):
                raw = self.read(addr, size)
                return raw + b"\x00" * (size - len(raw)), max(0, size - len(raw))

        mem = Mem()
        hits = memdump.scan_metadata_starts(mem)
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["addr"], hits[0]["version"], hits[0]["size"],
                          hits[0]["magic_zero"]), (0x50000000, 31, 0x110100, True))
        self.assertEqual(memdump.scan_metadata_starts(mem, expected_size=0x110100)[0]["addr"],
                         0x50000000)
        self.assertEqual(memdump.scan_metadata_starts(mem, expected_size=123), [])
        with tempfile.TemporaryDirectory(prefix="phantom_md_patch_") as tmp:
            out = os.path.join(tmp, "global-metadata.dat")
            res = memdump.dump_metadata(mem, 0x50000000, 0x110100, 31, out)
            self.assertTrue(res["magic_patched"])
            with open(out, "rb") as fh:
                raw = fh.read()
            self.assertEqual(raw, emulator._make_metadata(31))
            self.assertEqual(res["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(memdump.so_name(0x1234), "libil2cpp_(0x1234).so")
        self.assertEqual(memdump.so_name(0x1234, "libunity.so"), "libunity_(0x1234).so")

    def test_find_elf_image_rejects_duplicate_mmap(self):
        elf = bytearray(emulator._make_elf64(span=0x120000))
        struct.pack_into("<H", elf, 56, 3)
        struct.pack_into("<IIQQQQQQ", elf, 176, 1, 6, 0x100000, 0x100000,
                         0x100000, 0x1000, 0x20000, 0x1000)
        so = "/data/app/x/lib/arm64/libil2cpp.so"

        class Mem:
            def modules(self):
                return [{"name": "libil2cpp.so", "base": 0x80000000, "size": 0x120000}]

            def maps(self):
                return [
                    {"start": 0x80000000, "end": 0x80120000, "perms": "r--p", "offset": 0,
                     "path": so},
                    {"start": 0xE0000000, "end": 0xE0100000, "perms": "r-xp", "offset": 0,
                     "path": so},
                    {"start": 0xE0100000, "end": 0xE0120000, "perms": "rw-p", "offset": 0,
                     "path": so},
                ]

            def regions(self):
                return [{"base": 0x80000000, "size": 0x120000, "perms": "r--p", "path": ""}]

            def read(self, addr, size):
                if 0x80000000 <= addr < 0x80000000 + len(elf):
                    off = addr - 0x80000000
                    return bytes(elf[off:off + size])
                if 0xE0000000 <= addr < 0xE0100000:
                    off = addr - 0xE0000000
                    return bytes(elf[off:off + size])
                return b""

        img = memdump.find_elf_image(Mem())
        self.assertEqual(img["base"], 0xE0000000)
        self.assertEqual(img["soname"], "libil2cpp.so")

    def test_bulk_read_fast_path_and_fallback(self):
        mem = emulator._fake_process_memory()
        fake = emulator._FakeAdb(mem=mem, root="adb")
        amem = emulator.AdbProcessMemory(fake, "127.0.0.1:5555", fake.pid, root_mode="adb")
        skip = 0xE0000000 // amem.PAGE
        npages = 256  # 1 MB -> bulk threshold
        got = amem._read_pages(skip, npages)
        want = mem.read_pages(amem.PAGE, skip, npages)
        self.assertEqual(got, want)
        self.assertEqual((fake.bulk_reads, fake.direct_reads), (1, 0))
        self.assertEqual(fake._remote_files, {})
        fake.fail_bulk = True
        got2 = amem._read_pages(skip, npages)
        self.assertEqual(got2, want)
        self.assertEqual(fake.bulk_reads, 1)
        self.assertGreaterEqual(fake.direct_reads, 1)
        fake3 = emulator._FakeAdb(mem=mem, root="adb")
        amem3 = emulator.AdbProcessMemory(fake3, "127.0.0.1:5555", fake3.pid, root_mode="adb")
        got3 = amem3._read_pages(skip, 16)
        self.assertEqual(got3, mem.read_pages(amem3.PAGE, skip, 16))
        self.assertEqual((fake3.bulk_reads, fake3.direct_reads), (0, 1))


class RepoHygieneTests(unittest.TestCase):
    def test_source_files_have_no_machine_specific_roots(self):
        roots = ["C:" + "\\Users\\", "Downloads" + "\\dumps", "91827"]
        files = [os.path.join(ROOT, "app.py")]
        for sub in ("core", "tools"):
            for base, _dirs, names in os.walk(os.path.join(ROOT, sub)):
                for name in names:
                    if name.endswith(".py"):
                        files.append(os.path.join(base, name))
        self.assertGreater(len(files), 10)
        for path in files:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            for needle in roots:
                self.assertNotIn(needle, text, "%s contains %r" % (os.path.relpath(path, ROOT), needle))

    def test_settings_example_is_relative_and_complete(self):
        path = os.path.join(ROOT, "settings.example.json")
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        expected = {
            "elf_path", "md_path", "out_dir", "va_base", "cr", "mr",
            "initbase_rva", "static_class", "initbase", "cr3", "process_hints",
            "ida_export", "xapk_path", "adb_path", "emulator_exe", "emulator_serial",
            "emulator_package", "mode", "abi",
        }
        self.assertEqual(set(data.keys()), expected)
        for key in ("elf_path", "md_path", "out_dir", "ida_export"):
            self.assertFalse(os.path.isabs(data[key]), key)
        self.assertEqual(data["mode"], "Universal IL2CPP (auto)")
        self.assertEqual(data["abi"], "Auto")
        for key in ("adb_path", "emulator_exe", "emulator_serial", "emulator_package"):
            self.assertEqual(data[key], "", key)

    def test_default_settings_match_example(self):
        import app as app_mod
        with open(os.path.join(ROOT, "settings.example.json"), "r", encoding="utf-8") as fh:
            example = json.load(fh)
        self.assertEqual(set(app_mod.DEFAULT_SETTINGS.keys()), set(example.keys()))
        self.assertIn("adb_path", app_mod.SETTING_PATH_KEYS)
        self.assertIn("emulator_exe", app_mod.SETTING_PATH_KEYS)
        self.assertIn("Emulator", app_mod.TAB_NAMES)
        self.assertEqual(app_mod.TAB_NAMES[-1], "Auto Dump")
        self.assertEqual(len(app_mod.TAB_NAMES), 11)

    def test_run_bat_is_repo_relative(self):
        with open(os.path.join(ROOT, "run.bat"), "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn('cd /d "%~dp0"', text)
        self.assertIn("python app.py %*", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
