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
from core import finders, xapk  # noqa: E402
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
            "ida_export", "xapk_path", "mode", "abi",
        }
        self.assertEqual(set(data.keys()), expected)
        for key in ("elf_path", "md_path", "out_dir", "ida_export"):
            self.assertFalse(os.path.isabs(data[key]), key)
        self.assertEqual(data["mode"], "Universal IL2CPP (auto)")
        self.assertEqual(data["abi"], "Auto")

    def test_run_bat_is_repo_relative(self):
        with open(os.path.join(ROOT, "run.bat"), "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn('cd /d "%~dp0"', text)
        self.assertIn("python app.py %*", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
