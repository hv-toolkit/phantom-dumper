# language: Python 3.12, file: core/metadata.py
# global-metadata.dat parser for IL2CPP metadata v23–v31 (Unity 2018.4 – 2022.3).
# *Record strides are NOT hardcoded per-table from a single build: v31 widened
#  Il2CppMethodDefinition to 0x28 (token at +0x1C) while v29/v30 kept 0x20. The
#  parser derives the method stride by testing token monotonicity, so one dumper
#  reads both generations. Typedef stride is derived the same way (0x58 vs 0x5C).
#  v23 ships in two shapes — stock (Perfare layout, 0x68 typedef / 0x38 method)
#  and the compact mobile variant (0x50 typedef / 0x2A method, 10-byte fields and
#  parameters, dual image type ranges). Both are scored against the header's own
#  table sizes and the typedef count sums, so a decoy stride cannot win.*
from __future__ import annotations

import mmap
import os
import struct

from .ace import decode_ace_metadata, is_ace_metadata

SANITY = 0xFAB11BAF
NONE_INDEX = 0xFFFFFFFF


class MetadataError(Exception):
    pass


# v23 header: slots 0..39 match v29–v31 (through typeDefinitionsSize); the last
# 24 slots are the pre-v24 tables (Perfare Il2CppGlobalMetadataHeader, Max=24).
HDR_FIELDS_V23 = """stringLiteralOffset stringLiteralSize stringLiteralDataOffset stringLiteralDataSize
stringOffset stringSize eventsOffset eventsSize propertiesOffset propertiesSize methodsOffset methodsSize
parameterDefaultValuesOffset parameterDefaultValuesSize fieldDefaultValuesOffset fieldDefaultValuesSize
fieldAndParameterDefaultValueDataOffset fieldAndParameterDefaultValueDataSize fieldMarshaledSizesOffset
fieldMarshaledSizesSize parametersOffset parametersSize fieldsOffset fieldsSize genericParametersOffset
genericParametersSize genericParameterConstraintsOffset genericParameterConstraintsSize
genericContainersOffset genericContainersSize nestedTypesOffset nestedTypesSize interfacesOffset interfacesSize
vtableMethodsOffset vtableMethodsSize interfaceOffsetsOffset interfaceOffsetsSize typeDefinitionsOffset
typeDefinitionsSize rgctxEntriesOffset rgctxEntriesCount imagesOffset imagesSize assembliesOffset assembliesSize
metadataUsageListsOffset metadataUsageListsCount metadataUsagePairsOffset metadataUsagePairsCount
fieldRefsOffset fieldRefsSize referencedAssembliesOffset referencedAssembliesSize
attributesInfoOffset attributesInfoCount attributeTypesOffset attributeTypesCount
unresolvedVirtualCallParameterTypesOffset unresolvedVirtualCallParameterTypesSize
unresolvedVirtualCallParameterRangesOffset unresolvedVirtualCallParameterRangesSize
windowsRuntimeTypeNamesOffset windowsRuntimeTypeNamesSize""".split()

# v23 slot names -> canonical names the rest of the engine reads.
_V23_HDR_ALIAS = {
    "attributesInfoOffset": "attributeDataOffset",
    "attributesInfoCount": "attributeDataSize",
    "attributeTypesOffset": "attributeDataRangeOffset",
    "attributeTypesCount": "attributeDataRangeSize",
}

# Record profiles. "stock" is the Perfare layout (Unity 2018.4–2019.1 v23/v24);
# "compact" is the shrunken mobile variant (CODM-style: 0x50 typedef, 0x2A
# method, 10-byte field/parameter, 12-byte property, 16-byte event, dual image
# ranges, 132-byte assembly).
_V23_STOCK = {
    "name": "stock", "td": 0x68, "method": 0x38, "field": 0x10, "param": 0x10,
    "prop": 0x18, "event": 0x1C, "image": 0x28, "assembly": 0x44,
    "gc": 0x10, "gp": 0x10,
}
_V23_COMPACT = {
    "name": "compact", "td": 0x50, "method": 0x2A, "field": 10, "param": 10,
    "prop": 12, "event": 16, "image": 0x28, "assembly": 132,
    "gc": 12, "gp": 14,
}
_V23_PROFILES = (_V23_STOCK, _V23_COMPACT)


class Metadata:
    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "rb")
        self.version = 0
        self.v23 = False
        self.v23_profile = ""
        self.prof = None
        self.layout_notes = []
        head = self._f.read(8)
        self._f.seek(0)
        if is_ace_metadata(head):
            try:
                self.data = decode_ace_metadata(self._f.read())
            except Exception as e:
                self._f.close()
                raise MetadataError(f"ACE metadata decode failed: {e}")
            self.layout_notes.append("ACE metadata decoded in memory (XOR-0x66 + AES-128-CBC)")
        else:
            self.data = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        self._parse()

    # ------------------------------------------------------------------ header
    HDR_FIELDS = """stringLiteralOffset stringLiteralSize stringLiteralDataOffset stringLiteralDataSize
stringOffset stringSize eventsOffset eventsSize propertiesOffset propertiesSize methodsOffset methodsSize
parameterDefaultValuesOffset parameterDefaultValuesSize fieldDefaultValuesOffset fieldDefaultValuesSize
fieldAndParameterDefaultValueDataOffset fieldAndParameterDefaultValueDataSize fieldMarshaledSizesOffset
fieldMarshaledSizesSize parametersOffset parametersSize fieldsOffset fieldsSize genericParametersOffset
genericParametersSize genericParameterConstraintsOffset genericParameterConstraintsSize
genericContainersOffset genericContainersSize nestedTypesOffset nestedTypesSize interfacesOffset interfacesSize
vtableMethodsOffset vtableMethodsSize interfaceOffsetsOffset interfaceOffsetsSize typeDefinitionsOffset
typeDefinitionsSize imagesOffset imagesSize assembliesOffset assembliesSize fieldRefsOffset fieldRefsSize
referencedAssembliesOffset referencedAssembliesSize attributeDataOffset attributeDataSize
attributeDataRangeOffset attributeDataRangeSize unresolvedVirtualCallOffset unresolvedVirtualCallSize
unresolvedVirtualCallParameterTypesOffset unresolvedVirtualCallParameterTypesSize
unresolvedVirtualCallParameterRangesOffset unresolvedVirtualCallParameterRangesSize
windowsRuntimeTypeNamesOffset windowsRuntimeTypeNamesSize windowsRuntimeStringsOffset
windowsRuntimeStringsSize exportedTypeDefinitionsOffset exportedTypeDefinitionsSize""".split()

    def _parse(self):
        d = self.data
        if len(d) < 8:
            raise MetadataError("metadata file too small")
        sanity, version = struct.unpack_from("<Ii", d, 0)
        if sanity & 0xFFFFFFFF != SANITY:
            raise MetadataError(f"bad metadata sanity 0x{sanity & 0xFFFFFFFF:08X} "
                                f"(expected 0x{SANITY:08X} — file is encrypted or wrong file)")
        self.version = version
        if version <= 28:
            self._parse_v23(version)
            return
        if version > 31:
            self.layout_notes.append(f"metadata v{version}: tuned for v29-31, best-effort parse")
        self.h = {}
        n = len(self.HDR_FIELDS)
        vals = struct.unpack_from(f"<{n}i", d, 8)
        self.h = dict(zip(self.HDR_FIELDS, vals))
        self._detect_strides()
        self._load()

    # ------------------------------------------------------------------ v23
    def _parse_v23(self, version: int):
        d = self.data
        if version < 23:
            self.layout_notes.append(f"metadata v{version}: pre-v23 layout, parsed best-effort")
        n = len(HDR_FIELDS_V23)
        vals = struct.unpack_from(f"<{n}i", d, 8)
        raw = dict(zip(HDR_FIELDS_V23, vals))
        self.h = {_V23_HDR_ALIAS.get(k, k): v for k, v in raw.items()}
        self.v23 = True
        scored = []
        for prof in _V23_PROFILES:
            tds = self._v23_type_defs(prof)
            scored.append((self._v23_score(prof, tds), prof, tds))
        scored.sort(key=lambda x: x[0], reverse=True)
        score, prof, tds = scored[0]
        if score < 14:
            raise MetadataError(
                f"could not locate v{version} metadata record layout "
                f"(best score {score}: {prof['name']})")
        self.prof = prof
        self.v23_profile = prof["name"]
        self.type_def_count = len(tds)
        self.type_defs = tds
        self.method_count = self.h["methodsSize"] // prof["method"]
        self._load_v23()
        self.layout_notes.append(
            f"v{version} {prof['name']} layout: typedef stride 0x{prof['td']:X} "
            f"({self.type_def_count} types), method stride 0x{prof['method']:X} "
            f"({self.method_count} methods)")

    def _v23_type_defs(self, prof):
        d, h, S = self.data, self.h, prof["td"]
        n = h["typeDefinitionsSize"] // S
        base = h["typeDefinitionsOffset"]
        out = []
        if prof["name"] == "stock":
            for i in range(n):
                v = struct.unpack_from("<20I8H2I", d, base + i * S)
                out.append({
                    "nameIndex": v[0], "namespaceIndex": v[1],
                    "byvalTypeIndex": v[3], "byrefTypeIndex": v[4],
                    "declaringTypeIndex": v[5], "parentIndex": v[6],
                    "elementTypeIndex": v[7], "genericContainerIndex": v[10],
                    "flags": v[11], "fieldStart": v[12], "methodStart": v[13],
                    "eventStart": v[14], "propertyStart": v[15],
                    "nestedTypesStart": v[16], "interfacesStart": v[17],
                    "vtableStart": v[18], "interfaceOffsetsStart": v[19],
                    "method_count": v[20], "property_count": v[21],
                    "field_count": v[22], "event_count": v[23],
                    "nested_type_count": v[24], "vtable_count": v[25],
                    "interfaces_count": v[26], "interface_offsets_count": v[27],
                    "bitfield": v[28], "token": v[29],
                })
        else:
            for i in range(n):
                v = struct.unpack_from("<11I18H", d, base + i * S)
                t = v[11:]
                gci = t[3]
                if gci == 0xFFFF:
                    gci = NONE_INDEX
                out.append({
                    "nameIndex": v[0], "namespaceIndex": v[1],
                    "byvalTypeIndex": v[2], "byrefTypeIndex": v[3],
                    "declaringTypeIndex": v[4], "parentIndex": v[5],
                    "elementTypeIndex": v[6], "genericContainerIndex": gci,
                    "flags": v[7], "fieldStart": v[8], "methodStart": v[9],
                    "vtableStart": v[10],
                    "eventStart": t[4], "propertyStart": t[5],
                    "nestedTypesStart": t[6], "interfacesStart": t[7],
                    "interfaceOffsetsStart": t[8],
                    "method_count": t[9], "property_count": t[10],
                    "field_count": t[11], "event_count": t[12],
                    "nested_type_count": t[13], "vtable_count": t[14],
                    "interfaces_count": t[15], "interface_offsets_count": t[16],
                    "bitfield": t[17], "token": 0x02000000 | (i + 1),
                })
        return out

    def _v23_param_sum(self, prof):
        d, h = self.data, self.h
        n = h["methodsSize"] // prof["method"]
        if n <= 0:
            return -1
        fmt = "<12I4H" if prof["name"] == "stock" else "<5I11H"
        base = h["methodsOffset"]
        end = base + n * prof["method"]
        mv = memoryview(d)[base:end]
        try:
            tot = 0
            for rec in struct.iter_unpack(fmt, mv):
                tot += rec[15]
            return tot
        finally:
            mv.release()

    def _v23_score(self, prof, tds):
        h = self.h
        score = 0
        for hk, pk in (("typeDefinitionsSize", "td"), ("methodsSize", "method"),
                       ("fieldsSize", "field"), ("parametersSize", "param"),
                       ("propertiesSize", "prop"), ("eventsSize", "event"),
                       ("genericContainersSize", "gc"), ("genericParametersSize", "gp"),
                       ("imagesSize", "image"), ("assembliesSize", "assembly")):
            sz = h.get(hk, 0)
            if sz and sz % prof[pk] == 0:
                score += 1
        n = len(tds)
        if n:
            step = max(1, n // 256)
            good = tot = 0
            for i in range(0, n, step):
                t = tds[i]
                tot += 1
                if 0 <= t["nameIndex"] < h["stringSize"] and 0 <= t["namespaceIndex"] < h["stringSize"]:
                    good += 1
            if tot and good / tot >= 0.98:
                score += 3
        if sum(t["method_count"] for t in tds) == h["methodsSize"] // prof["method"]:
            score += 5
        if sum(t["field_count"] for t in tds) == h["fieldsSize"] // prof["field"]:
            score += 5
        if sum(t["property_count"] for t in tds) == h["propertiesSize"] // prof["prop"]:
            score += 3
        if sum(t["event_count"] for t in tds) == h["eventsSize"] // prof["event"]:
            score += 3
        if self._v23_param_sum(prof) == h["parametersSize"] // prof["param"]:
            score += 5
        # method.declaringType must equal the owning typedef on sampled types
        mo = h["methodsOffset"]
        nm = h["methodsSize"] // prof["method"]
        ok = tot = 0
        for ti in range(0, n, max(1, n // 64)):
            t = tds[ti]
            mc = t["method_count"]
            if not mc or mc > 0x4000 or t["methodStart"] + mc > nm:
                continue
            for k in (0, mc - 1):
                o = mo + (t["methodStart"] + k) * prof["method"]
                if prof["name"] == "stock":
                    dt = struct.unpack_from("<I", self.data, o + 4)[0]
                else:
                    dt = struct.unpack_from("<H", self.data, o + 0x14)[0]
                tot += 1
                if dt == ti:
                    ok += 1
        if tot and ok / tot >= 0.98:
            score += 3
        return score

    def _load_v23(self):
        p = self.prof
        h = self.h
        self.image_count = h["imagesSize"] // p["image"]
        self.string_cache = {}
        self.methods = self._methods_v23()
        self.fields = self._fields_v23()
        self.params = self._params_v23()
        self.images = self._images_v23()
        self.assemblies = self._assemblies_v23()
        self.properties = self._properties_v23()
        self.events = self._events_v23()
        self.generic_containers = self._generic_containers_v23()
        self.generic_parameters = self._generic_parameters_v23()

    def _methods_v23(self):
        d, h, p = self.data, self.h, self.prof
        n = self.method_count
        base = h["methodsOffset"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                v = struct.unpack_from("<12I4H", d, base + i * 0x38)
                mi = v[6]
                out.append({
                    "nameIndex": v[0], "declaringType": v[1], "returnType": v[2],
                    "parameterStart": v[3], "genericContainerIndex": v[5],
                    "methodIndex": NONE_INDEX if mi < 0 else mi,
                    "token": v[11], "flags": v[12], "iflags": v[13],
                    "slot": v[14], "parameterCount": v[15],
                    "returnParameterToken": 0,
                })
        else:
            for i in range(n):
                v = struct.unpack_from("<5I11H", d, base + i * 0x2A)
                gci = v[7]
                out.append({
                    "nameIndex": v[0], "methodIndex": v[1], "returnType": v[2],
                    "parameterStart": v[3], "token": v[4], "declaringType": v[5],
                    "genericContainerIndex": NONE_INDEX if gci == 0xFFFF else gci,
                    "flags": v[12], "iflags": v[13], "slot": v[14],
                    "parameterCount": v[15], "returnParameterToken": 0,
                })
        return out

    def _fields_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["fieldsOffset"]
        n = h["fieldsSize"] // p["field"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                nameIndex, typeIndex, token = struct.unpack_from("<3I", d, base + i * 0x10)
                out.append({"nameIndex": nameIndex, "typeIndex": typeIndex, "token": token})
        else:
            for i in range(n):
                nameIndex, typeIndex, token = struct.unpack_from("<IIH", d, base + i * 10)
                out.append({"nameIndex": nameIndex, "typeIndex": typeIndex, "token": token})
        return out

    def _params_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["parametersOffset"]
        n = h["parametersSize"] // p["param"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                nameIndex, token, _ca, typeIndex = struct.unpack_from("<4I", d, base + i * 0x10)
                out.append({"nameIndex": nameIndex, "token": token, "typeIndex": typeIndex})
        else:
            for i in range(n):
                nameIndex, token, typeIndex = struct.unpack_from("<IHI", d, base + i * 10)
                out.append({"nameIndex": nameIndex, "token": token, "typeIndex": typeIndex})
        return out

    def _images_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["imagesOffset"]
        n = h["imagesSize"] // 0x28
        out = []
        for i in range(n):
            r = struct.unpack_from("<10i", d, base + i * 0x28)
            im = {
                "nameIndex": r[0], "assemblyIndex": r[1], "typeStart": r[2],
                "typeCount": r[3], "entryPointIndex": r[6], "token": r[7],
                "customAttributeStart": r[8], "customAttributeCount": r[9],
                "typeStart2": -1, "typeCount2": 0,
            }
            if p["name"] == "compact":
                # compact images carry a second [typeStart, typeCount) range at
                # slots 7/8; the two ranges partition the typedef table.
                im["typeStart2"] = r[7]
                im["typeCount2"] = r[8]
            out.append(im)
        return out

    def _assemblies_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["assembliesOffset"]
        n = h["assembliesSize"] // p["assembly"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                v = struct.unpack_from("<15IQ", d, base + i * 0x44)
                out.append({
                    "imageIndex": v[0], "token": 0x20000000 | (i + 1),
                    "referencedAssemblyStart": v[2], "referencedAssemblyCount": v[3],
                    "nameIndex": v[4], "cultureIndex": v[5],
                    "publicKeyIndex": v[7], "hash_alg": v[8], "hash_len": v[9],
                    "flags": v[10], "major": v[11], "minor": v[12],
                    "build": v[13], "revision": v[14],
                    "public_key_token": v[15],
                })
        else:
            for i in range(n):
                imageIndex, token = struct.unpack_from("<2I", d, base + i * 132)
                pkt = struct.unpack_from("<Q", d, base + i * 132 + 0x7C)[0]
                out.append({
                    "imageIndex": imageIndex, "token": token,
                    "referencedAssemblyStart": -1, "referencedAssemblyCount": 0,
                    "nameIndex": -1, "cultureIndex": -1, "publicKeyIndex": -1,
                    "hash_alg": 0, "hash_len": 0, "flags": 0,
                    "major": 0, "minor": 0, "build": 0, "revision": 0,
                    "public_key_token": pkt,
                })
        return out

    def _properties_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["propertiesOffset"]
        n = h["propertiesSize"] // p["prop"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                nameIndex, get, set_, attrs, _ca, token = struct.unpack_from("<6I", d, base + i * 0x18)
                out.append({"nameIndex": nameIndex, "get": get, "set": set_,
                            "attrs": attrs, "token": token})
        else:
            for i in range(n):
                nameIndex, get, set_, token = struct.unpack_from("<IHHI", d, base + i * 12)
                out.append({"nameIndex": nameIndex,
                            "get": -1 if get == 0xFFFF else get,
                            "set": -1 if set_ == 0xFFFF else set_,
                            "attrs": 0, "token": token})
        return out

    def _events_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["eventsOffset"]
        n = h["eventsSize"] // p["event"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                nameIndex, typeIndex, add, remove, raise_, _ca, token = struct.unpack_from("<7I", d, base + i * 0x1C)
                out.append({"nameIndex": nameIndex, "typeIndex": typeIndex, "add": add,
                            "remove": remove, "raise": raise_, "token": token})
        else:
            for i in range(n):
                nameIndex, typeIndex, add, remove, raise_, token = struct.unpack_from("<IIHHHH", d, base + i * 16)
                out.append({"nameIndex": nameIndex, "typeIndex": typeIndex,
                            "add": add, "remove": remove, "raise": raise_, "token": token})
        return out

    def _generic_containers_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["genericContainersOffset"]
        n = h["genericContainersSize"] // p["gc"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                ownerIndex, type_argc, is_method, gpstart = struct.unpack_from("<4i", d, base + i * 0x10)
                out.append({"ownerIndex": ownerIndex, "type_argc": type_argc,
                            "is_method": bool(is_method), "genericParameterStart": gpstart})
        else:
            for i in range(n):
                ownerIndex, gpstart, type_argc, is_method = struct.unpack_from("<IIHH", d, base + i * 12)
                out.append({"ownerIndex": ownerIndex, "type_argc": type_argc,
                            "is_method": bool(is_method), "genericParameterStart": gpstart})
        return out

    def _generic_parameters_v23(self):
        d, h, p = self.data, self.h, self.prof
        base = h["genericParametersOffset"]
        n = h["genericParametersSize"] // p["gp"]
        out = []
        if p["name"] == "stock":
            for i in range(n):
                owner, name_idx, cstart, ccount, num, flags = struct.unpack_from("<IihhHH", d, base + i * 0x10)
                out.append({"ownerIndex": owner, "nameIndex": name_idx,
                            "constraintsStart": cstart, "constraintsCount": ccount,
                            "num": num, "flags": flags})
        else:
            for i in range(n):
                name_idx, owner, flags, ccount, num, cstart = struct.unpack_from("<IHHHHH", d, base + i * 14)
                out.append({"ownerIndex": owner, "nameIndex": name_idx,
                            "constraintsStart": cstart, "constraintsCount": ccount,
                            "num": num, "flags": flags})
        return out

    # ------------------------------------------------------------------ strides (v29–v31)
    def _detect_strides(self):
        d, h = self.data, self.h
        # ---- method record stride: find token (0x06xxxxxx sequential) offset ----
        best = None
        for stride, tok_off in ((0x28, 0x1C), (0x20, 0x18), (0x24, 0x1C)):
            if h["methodsSize"] % stride:
                continue
            n = min(4000, h["methodsSize"] // stride)
            hits = 0
            prev = None
            for i in range(n):
                w = struct.unpack_from("<I", d, h["methodsOffset"] + i * stride + tok_off)[0]
                if (w >> 24) == 0x06:
                    hits += 1
                if prev is not None and w == ((prev + 1) & 0xFFFFFFFF) or w == 0x06000001:
                    hits += 1
                prev = w
            score = hits / max(1, n)
            if best is None or score > best[0]:
                best = (score, stride, tok_off)
        if best is None or best[0] < 0.5:
            raise MetadataError("could not locate method definition layout")
        _, self.method_stride, self.method_tok_off = best
        self.method_count = h["methodsSize"] // self.method_stride

        # ---- typename stride 0x58 (v29+) vs 0x5C (v24-27) ----
        best_td = None
        for stride in (0x58, 0x5C, 0x54):
            if h["typeDefinitionsSize"] % stride:
                continue
            n = min(2000, h["typeDefinitionsSize"] // stride)
            good = 0
            for i in range(n):
                nameIndex, nsIndex = struct.unpack_from("<ii", d, h["typeDefinitionsOffset"] + i * stride)
                if 0 <= nameIndex < h["stringSize"] and 0 <= nsIndex < h["stringSize"]:
                    good += 1
            score = good / max(1, n)
            if best_td is None or score > best_td[0]:
                best_td = (score, stride)
        if best_td is None or best_td[0] < 0.9:
            raise MetadataError("could not locate type definition layout")
        _, self.td_stride = best_td
        self.type_def_count = h["typeDefinitionsSize"] // self.td_stride
        self.layout_notes.append(
            f"v{self.version}: typedef stride 0x{self.td_stride:X} ({self.type_def_count} types), "
            f"method stride 0x{self.method_stride:X} ({self.method_count} methods)")
        self.has_return_param_token = self.method_stride >= 0x28 and self.version >= 31

    def _load(self):
        d, h = self.data, self.h
        self.image_count = h["imagesSize"] // 0x28
        self.string_cache = {}
        self.methods = self._methods()
        self.type_defs = self._type_defs()
        self.fields = self._fields()
        self.params = self._params()
        self.images = self._images()
        self.assemblies = self._assemblies()
        self.properties = self._properties()
        self.events = self._events()
        self.generic_containers = self._generic_containers()
        self.generic_parameters = self._generic_parameters()

    # ------------------------------------------------------------------ strings
    def string(self, idx: int) -> str:
        if idx < 0 or idx >= self.h["stringSize"]:
            return ""
        got = self.string_cache.get(idx)
        if got is not None:
            return got
        a = self.h["stringOffset"] + idx
        e = self.data.find(b"\x00", a, a + 4096)
        if e < 0:
            e = min(a + 4096, len(self.data))
        s = self.data[a:e].decode("utf-8", "replace")
        self.string_cache[idx] = s
        return s

    # ------------------------------------------------------------------ tables
    def _type_defs(self):
        d, h, S = self.data, self.h, self.td_stride
        out = []
        for i in range(self.type_def_count):
            o = h["typeDefinitionsOffset"] + i * S
            if S == 0x58:
                (nameIndex, namespaceIndex, byvalTypeIndex, declaringTypeIndex, parentIndex,
                 elementTypeIndex, genericContainerIndex, flags, fieldStart, methodStart, eventStart,
                 propertyStart, nestedTypesStart, interfacesStart, vtableStart, interfaceOffsetsStart,
                 method_count, property_count, field_count, event_count, nested_type_count,
                 vtable_count, interfaces_count, interface_offsets_count, bitfield, token) = \
                    struct.unpack_from("<16I8H2I", d, o)
            else:  # 0x5C v24-27 layout with byrefTypeIndex
                (nameIndex, namespaceIndex, byvalTypeIndex, byrefTypeIndex, declaringTypeIndex, parentIndex,
                 elementTypeIndex, genericContainerIndex, flags, fieldStart, methodStart, eventStart,
                 propertyStart, nestedTypesStart, interfacesStart, vtableStart, interfaceOffsetsStart,
                 method_count, property_count, field_count, event_count, nested_type_count,
                 vtable_count, interfaces_count, interface_offsets_count, bitfield, token) = \
                    struct.unpack_from("<17I8H2I", d, o)
            out.append({
                "nameIndex": nameIndex, "namespaceIndex": namespaceIndex,
                "byvalTypeIndex": byvalTypeIndex, "declaringTypeIndex": declaringTypeIndex,
                "parentIndex": parentIndex, "elementTypeIndex": elementTypeIndex,
                "genericContainerIndex": genericContainerIndex, "flags": flags,
                "fieldStart": fieldStart, "methodStart": methodStart, "eventStart": eventStart,
                "propertyStart": propertyStart, "nestedTypesStart": nestedTypesStart,
                "interfacesStart": interfacesStart, "vtableStart": vtableStart,
                "interfaceOffsetsStart": interfaceOffsetsStart,
                "method_count": method_count, "property_count": property_count,
                "field_count": field_count, "event_count": event_count,
                "nested_type_count": nested_type_count, "vtable_count": vtable_count,
                "interfaces_count": interfaces_count,
                "interface_offsets_count": interface_offsets_count,
                "bitfield": bitfield, "token": token,
            })
        return out

    def _methods(self):
        d, h = self.data, self.h
        S, n = self.method_stride, self.method_count
        out = []
        for i in range(n):
            o = h["methodsOffset"] + i * S
            if S == 0x28:
                (nameIndex, declaringType, returnType, returnParameterToken, parameterStart,
                 genericContainerIndex, _f6, token, _f8) = struct.unpack_from("<9I", d, o)
                tail = struct.unpack_from("<I", d, o + 0x24)[0]
                flags = _f8 & 0xFFFF
                iflags = _f8 >> 16
            else:  # 0x20 legacy layout
                (nameIndex, declaringType, returnType, parameterStart, genericContainerIndex,
                 token, flags, iflags, slot, paramCount) = struct.unpack_from("<6I4H", d, o)
                tail = (paramCount << 16) | slot
                _f6 = _f8 = 0xFFFFFFFF
                returnParameterToken = 0xFFFFFFFF
            slot = tail & 0xFFFF
            paramCount = tail >> 16
            out.append({
                "nameIndex": nameIndex, "declaringType": declaringType, "returnType": returnType,
                "returnParameterToken": returnParameterToken if S == 0x28 else 0,
                "parameterStart": parameterStart, "genericContainerIndex": genericContainerIndex,
                "token": token, "slot": slot, "parameterCount": paramCount,
                "flags": flags, "iflags": iflags,
            })
        return out

    def _fields(self):
        d, h = self.data, self.h
        n = h["fieldsSize"] // 0x0C
        out = []
        for i in range(n):
            o = h["fieldsOffset"] + i * 0x0C
            nameIndex, typeIndex, token = struct.unpack_from("<3I", d, o)
            out.append({"nameIndex": nameIndex, "typeIndex": typeIndex, "token": token})
        return out

    def _params(self):
        d, h = self.data, self.h
        n = h["parametersSize"] // 0x0C
        out = []
        for i in range(n):
            o = h["parametersOffset"] + i * 0x0C
            nameIndex, token, typeIndex = struct.unpack_from("<3I", d, o)
            out.append({"nameIndex": nameIndex, "token": token, "typeIndex": typeIndex})
        return out

    def _images(self):
        d, h = self.data, self.h
        n = h["imagesSize"] // 0x28
        out = []
        for i in range(n):
            o = h["imagesOffset"] + i * 0x28
            (nameIndex, assemblyIndex, typeStart, typeCount, exportedTypeStart, exportedTypeCount,
             entryPointIndex, token, customAttributeStart, customAttributeCount) = \
                struct.unpack_from("<10i", d, o)
            out.append({
                "nameIndex": nameIndex, "assemblyIndex": assemblyIndex, "typeStart": typeStart,
                "typeCount": typeCount, "entryPointIndex": entryPointIndex, "token": token,
                "customAttributeStart": customAttributeStart,
                "customAttributeCount": customAttributeCount,
                "typeStart2": -1, "typeCount2": 0,
            })
        return out

    def _assemblies(self):
        d, h = self.data, self.h
        n = h["assembliesSize"] // 0x40
        out = []
        for i in range(n):
            o = h["assembliesOffset"] + i * 0x40
            imageIndex, token, refStart, refCount, nameIdx, cultureIdx, publicKeyIdx, hashAlg, \
                hashLen, flags, major, minor, build, revision = struct.unpack_from("<4I4I6I", d, o)
            out.append({
                "imageIndex": imageIndex, "token": token, "referencedAssemblyStart": refStart,
                "referencedAssemblyCount": refCount, "nameIndex": nameIdx,
                "cultureIndex": cultureIdx, "publicKeyIndex": publicKeyIdx,
                "hash_alg": hashAlg, "hash_len": hashLen, "flags": flags,
                "major": major, "minor": minor, "build": build, "revision": revision,
            })
        return out

    def _properties(self):
        d, h = self.data, self.h
        n = h["propertiesSize"] // 0x14
        out = []
        for i in range(n):
            o = h["propertiesOffset"] + i * 0x14
            nameIndex, get, set_, attrs, token = struct.unpack_from("<5i", d, o)
            out.append({"nameIndex": nameIndex, "get": get, "set": set_, "attrs": attrs, "token": token})
        return out

    def _events(self):
        d, h = self.data, self.h
        n = h["eventsSize"] // 0x18
        out = []
        for i in range(n):
            o = h["eventsOffset"] + i * 0x18
            nameIndex, typeIndex, add, remove, raise_, token = struct.unpack_from("<6i", d, o)
            out.append({"nameIndex": nameIndex, "typeIndex": typeIndex, "add": add,
                        "remove": remove, "raise": raise_, "token": token})
        return out

    def _generic_containers(self):
        d, h = self.data, self.h
        n = h["genericContainersSize"] // 0x10
        out = []
        for i in range(n):
            o = h["genericContainersOffset"] + i * 0x10
            ownerIndex, type_argc, is_method, genericParameterStart = struct.unpack_from("<4i", d, o)
            out.append({"ownerIndex": ownerIndex, "type_argc": type_argc,
                        "is_method": bool(is_method), "genericParameterStart": genericParameterStart})
        return out

    def _generic_parameters(self):
        # v29–v31: 16-byte record. ownerIndex here is the generic container index
        # (verified: containers[p.ownerIndex] spans param index i and p.num == i - start).
        d, h = self.data, self.h
        n = h["genericParametersSize"] // 0x10
        out = []
        for i in range(n):
            o = h["genericParametersOffset"] + i * 0x10
            owner, name_idx, cstart, ccount, num, flags = struct.unpack_from("<IihhHH", d, o)
            out.append({"ownerIndex": owner, "nameIndex": name_idx,
                        "constraintsStart": cstart, "constraintsCount": ccount,
                        "num": num, "flags": flags})
        return out

    # ------------------------------------------------------------------ helpers
    def type_name(self, idx: int) -> str:
        td = self.type_defs[idx]
        name = self.string(td["nameIndex"])
        ns = self.string(td["namespaceIndex"])
        return f"{ns}.{name}" if ns else name

    def image_name(self, idx: int) -> str:
        if 0 <= idx < len(self.images):
            return self.string(self.images[idx]["nameIndex"])
        return ""

    def image_type_ranges(self, im: dict):
        """[(typeStart, typeCount), ...] for an image. v29–v31 and stock v23 have
        one range; the compact v23 image carries a second range that continues
        the same assembly's types."""
        out = [(im["typeStart"], im["typeCount"])]
        if im.get("typeStart2", -1) >= 0 and im.get("typeCount2", 0):
            out.append((im["typeStart2"], im["typeCount2"]))
        return out

    def image_type_indices(self, im: dict):
        """Yield every typedef index owned by an image (all its ranges)."""
        n = len(self.type_defs)
        for ts, tc in self.image_type_ranges(im):
            for t in range(max(0, ts), min(n, ts + tc)):
                yield t

    def string_literals(self):
        d, h = self.data, self.h
        n = h["stringLiteralSize"] // 8
        out = []
        for i in range(n):
            length, dataIndex = struct.unpack_from("<II", d, h["stringLiteralOffset"] + i * 8)
            a = h["stringLiteralDataOffset"] + dataIndex
            out.append((length, d[a:a + length]))
        return out

    def validate(self) -> list[str]:
        notes = list(self.layout_notes)
        tot_m = sum(t["method_count"] for t in self.type_defs)
        tot_f = sum(t["field_count"] for t in self.type_defs)
        tot_p = sum(t["property_count"] for t in self.type_defs)
        tot_e = sum(t["event_count"] for t in self.type_defs)
        notes.append(f"sum(type.method_count)={tot_m} (method table {self.method_count})")
        notes.append(f"sum(type.field_count)={tot_f} (field table {len(self.fields)})")
        notes.append(f"sum(type.property_count)={tot_p} (property table {len(self.properties)})")
        notes.append(f"sum(type.event_count)={tot_e} (event table {len(self.events)})")
        notes.append(f"images={len(self.images)} assemblies={len(self.assemblies)}")
        if tot_m != self.method_count:
            notes.append("WARN: method_count sum mismatch — layout may be off")
        if tot_f != len(self.fields):
            notes.append("WARN: field_count sum mismatch — layout may be off")
        if tot_p != len(self.properties):
            notes.append("WARN: property_count sum mismatch — layout may be off")
        if tot_e != len(self.events):
            notes.append("WARN: event_count sum mismatch — layout may be off")
        return notes

    def close(self):
        try:
            self.data.close()
        except Exception:
            pass
        try:
            self._f.close()
        except Exception:
            pass
