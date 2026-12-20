# language: Python 3.12, file: core/metadata.py
# global-metadata.dat parser for IL2CPP metadata v29–v31 (Unity 2021.2 – 2022.3).
# *Record strides are NOT hardcoded per-table from a single build: v31 widened
#  Il2CppMethodDefinition to 0x28 (token at +0x1C) while v29/v30 kept 0x20. The
#  parser derives the method stride by testing token monotonicity, so one dumper
#  reads both generations. Typedef stride is derived the same way (0x58 vs 0x5C).*
from __future__ import annotations

import mmap
import os
import struct

from .ace import decode_ace_metadata, is_ace_metadata

SANITY = 0xFAB11BAF


class MetadataError(Exception):
    pass


class Metadata:
    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "rb")
        self.version = 0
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
        if version < 29 or version > 31:
            self.layout_notes.append(f"metadata v{version}: tuned for v29-31, best-effort parse")
        self.h = {}
        n = len(self.HDR_FIELDS)
        vals = struct.unpack_from(f"<{n}i", d, 8)
        self.h = dict(zip(self.HDR_FIELDS, vals))
        self._detect_strides()
        self._load()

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
        notes.append(f"sum(type.method_count)={tot_m} (method table {self.method_count})")
        notes.append(f"sum(type.field_count)={tot_f} (field table {len(self.fields)})")
        notes.append(f"images={len(self.images)} assemblies={len(self.assemblies)}")
        if tot_m != self.method_count:
            notes.append("WARN: method_count sum mismatch — layout may be off")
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
