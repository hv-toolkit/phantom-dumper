# Architecture

Phantom Dumper is a single pure-Python engine with three front ends: the
10-tab tkinter GUI (`app.py`), the CLI tools in `tools/`, and the module entry
points `python -m core.xapk` / `core.memdump` / `core.ida_bridge`. Every front
end resolves the repository root from its own `__file__`; nothing depends on a
machine-specific path.

## Design principles

1. **Pointer-size generic.** Every structure walk, method-pointer table stride
   and field-offset computation takes `elf.ptr_size` (8 on `arm64-v8a`, 4 on
   `armeabi-v7a`) from the ELF header rather than assuming 64-bit.
2. **Bias-aware addressing.** `core.elf.Elf` computes `load_bias` from relative
   relocations, so raw files (bias 0), dumped images and ASLR-relocated live
   mappings share one reader. `vaddr_to_offset`, `contains_vaddr` and
   `is_exec_vaddr` are all bias-aware and PT_LOAD-overlap aware.
3. **Discover, don't hardcode.** `core.finders.find_registrations()` locates
   `Il2CppCodeRegistration` and `Il2CppMetadataRegistration` per binary and
   validates candidate tables by decoding metadata through them. The values in
   `settings.json` (`cr`, `mr`, …) are display/probe anchors and can be edited
   per target.
4. **Reconstruct layouts from metadata.** When registration tables contain
   decoys, `core.layout` rebuilds instance sizes and field offsets from the
   typed metadata tables (`fieldOffsets`, `typeDefinitionsSizes`, layout flags).
5. **Outputs are contracts.** The reference output set and the canonical
   `Offsets.hpp` template are hash-locked and verified structurally, byte-level
   and via unit tests.

## Module map

| Module | Responsibility | Key entry points |
|--------|----------------|------------------|
| `core/elf.py` | Unified ELF32/ELF64 reader: program headers, sections, dynamic table, RELA/REL relocations, symbol tables, bias detection, VA↔offset mapping, exec/segment queries | `Elf(path)`, `Elf64`, `Elf32`, `find_elf_images(blob)` |
| `core/metadata.py` | `global-metadata.dat` v29–v31 header and table parsing; derives the v31 method stride (`0x28`) from token monotonicity; resolves type/method/field names | `Metadata(path)`, `validate()`, `type_name(i)`, `method_name(i)` |
| `core/ace.py` | ACE metadata decoder for marker `0x12724394`: XOR-0x66 stripes, AES-128-CBC `0x800`-byte chunks on `[0x1000, 0x5000)`, header normalized to v29 | `is_ace_metadata(raw)`, `decode_ace_metadata(raw)` |
| `core/layout.py` | Pointer-size-generic layout engine: instance sizes, field offsets, static offsets, parent chain, value-type classification | `Layout`, `align_up`, `NONE_INDEX` |
| `core/il2cpp.py` | Runtime view: CR → `codeGenModules` → module tables → method pointers; type/field/method naming; caches per loaded target | `Il2Cpp(elf, md)` |
| `core/finders.py` | Everything the GUI tabs call: AOB compile/scan, InitBase capstone walk, pointer-generic CR/MR discovery, method lookup, entity search, knock scan, class layout | `parse_aob`, `aob_scan`, `find_registrations`, `find_code_registration`, `find_metadata_registration` |
| `core/dumpers.py` | Output generators: `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h`, metadata/ELF copies, `write_all_static()` | `write_all_static(ic, outdir, va_base)` |
| `core/xapk.py` | XAPK / APK / APKS / ZIP importer: manifest parsing, split scanning, dual-ABI extraction, per-ABI validation | `inspect(archive)`, `extract(archive, dest_root=None, dest_dir=None)` |
| `core/memdump.py` | Windows live-process dumper (`ReadProcessMemory`, module + VMA ELF64 scan, metadata-header scan, flat image patch) plus `FileMemory` replay and selftest | `python -m core.memdump processes\|dump\|selftest` |
| `core/ida_bridge.py` | Optional IDA bridge: loads `ida/ida_export.json`, compares probe qwords/bytes and target RVAs, checks InitBase chain tokens, subprocess MCP pull | `python -m core.ida_bridge status\|summary\|pull\|crosscheck` |
| `tools/build_offsets.py` | Rewrites the canonical template into `Offsets.hpp` with `NEW_OFFSETS` (392 entries), fixed identifiers and the Phantom header | `rewrite()`, `build(out_path)` |
| `tools/labels.py` | Parses the 401 `constexpr` rows of the canonical template (line, type, name, value, comment, section) | `load(path)` |

## Data flows

### Static pipeline

```mermaid
flowchart TD
    SO["input/libil2cpp.so"] --> ELF["core.elf.Elf<br/>ELF class, machine, ptr_size, bias, segments"]
    MD["input/global-metadata.dat"] --> ACE{"ACE marker<br/>0x12724394?"}
    ACE -- yes --> DEC["core.ace.decode_ace_metadata<br/>XOR-0x66 + AES-128-CBC → v29 header"]
    ACE -- no --> MDP["core.metadata.Metadata<br/>v29–v31 tables"]
    DEC --> MDP
    ELF --> F["core.finders.find_registrations<br/>CR + MR discovery & validation"]
    MDP --> F
    F --> IC["core.il2cpp.Il2Cpp<br/>modules, method pointers, names"]
    MDP --> LAY["core.layout.Layout<br/>sizes + field offsets"]
    ELF --> LAY
    LAY --> IC
    IC --> D1["dump.cs"]
    IC --> D2["script.json"]
    IC --> D3["stringliteral.json"]
    IC --> D4["il2cpp.h"]
    IC --> D5["tools/build_offsets.py → Offsets.hpp<br/>(MAX 2.135.1 v8a reference only)"]
```

### XAPK import

```mermaid
flowchart LR
    A["bundle.xapk / .apk / .apks / .zip"] --> IN["core.xapk.inspect<br/>manifest.json / info.json, split list"]
    IN --> TMP["nested *.apk splits materialized one at a time<br/>(temp dir removed in finally)"]
    TMP --> SO["lib/&lt;abi&gt;/libil2cpp.so<br/>every ABI extracted"]
    TMP --> MD["assets/bin/Data/Managed/Metadata/global-metadata.dat<br/>(prefer split containing 'base')"]
    SO --> VAL["validate ELF class/machine per ABI<br/>+ metadata magic 0xFAB11BAF/version"]
    MD --> VAL
    VAL --> OUT["input/xapk/&lt;package&gt;_&lt;version&gt;/<br/>libil2cpp.so · &lt;abi&gt;/libil2cpp.so · global-metadata.dat"]
```

### Live memory capture (`core.memdump`)

```mermaid
flowchart LR
    PID["pid"] --> MOD["enumerate modules"]
    MOD --> IMG["ELF64 image detection"]
    PID --> VMA["1 MiB-step VMA scan"]
    VMA --> IMG
    IMG --> META["scan for metadata header af 1b b1 fa"]
    META --> SO["libil2cpp_(0xBASE).so<br/>flat patched: p_offset = p_vaddr,<br/>p_filesz = p_memsz, SHT zeroed"]
    META --> MD["global-metadata_vVER_(0xBASE).dat"]
    SO --> RE["reload through core.elf<br/>(load_bias auto-detected)"]
```

### IDA bridge

```mermaid
flowchart LR
    IDA["IDA Pro 9.x<br/>tools/ida_export.py (IDAPython)"] --> EXP["ida/ida_export.json<br/>ida/functions.tsv<br/>ida/ida_export.txt"]
    EXP --> BR["core.ida_bridge"]
    BR --> XC["crosscheck<br/>probe qwords/bytes · target RVAs · InitBase tokens"]
    BR --> PU["pull (MCP)<br/>tools/ida_http.py → local ida-mcp /mcp"]
```

## Engine internals

### ELF layer (`core/elf.py`)

- Reads class/endianness/machine, derives `ptr_size` (4 or 8) and `abi_name`.
- Parses program headers, section headers, dynamic table, RELA/REL relocations.
- Auto-detects `load_bias` from relative relocation slots (flat memory dumps
  report the bias; raw input files report 0 and return link-time VAs).
- Segment overlap is handled for binaries like Free Fire 1.135.1 v7a where
  PT_LOAD file offsets overlap.

### Metadata layer (`core/metadata.py`, `core/ace.py`)

- Header + string/table layout for v29–v31, including v31 runtime metadata.
- The v31 method stride (`0x28`) is derived at load time by token monotonicity
  instead of being assumed.
- ACE-protected metadata (marker `0x12724394`) is decoded in memory: XOR-0x66
  stripes plus AES-128-CBC on `[0x1000, 0x5000)` in `0x800`-byte chunks; header
  normalized to v29. Requires `cryptography` or `pycryptodome`.
- `validate()` reports magic (`0xFAB11BAF`), version, counts and layout sanity.

### Layout reconstruction (`core/layout.py`)

- Rebuilds instance sizes and field offsets from metadata when registration
  tables are decoy-filled.
- Pointer-size generic: 8-byte fields on v8a, 4-byte on v7a; parent-type chain
  walking; value-type classification (`System.Int32`, `UnityEngine.Vector3`,
  `UnityEngine.Color32`, `System.Collections.Generic.List`1`, …).
- Exemplar: `COW.MatchGame` class layout is `(632, 628)` with `m_Match @ 0x90`
  on v8a and `(364, 364)` with `m_Match @ 0x50` on v7a (74 fields each).

### Runtime view (`core.il2cpp.py`)

- Walks `Il2CppCodeRegistration` → `codeGenModules` → per-module name, count and
  method-pointer table. Struct strides follow `elf.ptr_size` (v8a module
  `{name@0, count@8, methodPointers@0x10}`, v7a `{name@0, count@4,
  methodPointers@8}`).
- Exposes type/field/method naming (`Type::Method`), method pointers, live
  method counts and class layouts used by the dumpers and the GUI tabs.
- Self-loops on the loaded ELF/metadata; caches cleared when the Settings tab
  saves or the ABI selector swaps the active ELF.

### Finders (`core.finders`)

- **AOB**: `parse_aob()` compiles hex byte tokens with `??` whole-byte and
  nibble (`A?`, `?F`) wildcards; `aob_scan()` scans the file image and reports
  offset, RVA, VA (optional `va_base`), file bytes.
- **InitBase walk**: Capstone decodes an init function (MAX v8a:
  `COW.GameFacade::GetLocalPlayerUserID` @ `0x7800B9C`), follows the GOT slot to
  the InitBase global, dereferences to the `Il2CppClass*`, applies the
  StaticClass offset (`+0xB8`) and finds field loads (`+0x58`), skipping the
  class init flag (`+0xE0`).
- **Registration discovery**: pointer-generic CR/MR candidate scan validated by
  actually decoding the type table through the candidate MR and resolving module
  names through the candidate CR. Handles MAX v8a (`codeGenModulesCount` @
  `+0x78`), FFN v8a and FFN v7a layouts.
- **Search**: entity lookup by class/method/field substring, knock keyword
  scan, class layout for both ABIs.

### Dumpers (`core/dumpers.py`)

`write_all_static(ic, outdir, va_base)` emits:

| File | Format |
|------|--------|
| `dump.cs` | UTF-8 BOM, CRLF; per-class `// Image`, `// Dll :`, `// Namespace:` banners; fields and methods with `// RVA: … Offset: … VA: …` headers |
| `script.json` | UTF-8 BOM, CRLF; `ScriptMethod` entries `{Address, Name, Signature, TypeSignature}` |
| `stringliteral.json` | UTF-8 BOM, CRLF; `{value, length, dataIndex}` list |
| `il2cpp.h` | 522 B canonical header (BOM + CRLF, hash `812b8485…c0d0`) |
| metadata / ELF copies | `global-metadata_v<ver>_(0x<VA_BASE>).dat`, `libil2cpp_(0x<VA_BASE>).so` |

`Offsets.hpp` is intentionally not written here; it is built by
`tools/build_offsets.py` only when the loaded target matches the MAX 2.135.1
v8a reference (CR `0xA2BAD60`, MR `0xA4397F0`, 45,107 type defs, 64-bit).

## The Offsets.hpp builder

`tools/templates/Offsets.hpp` is the canonical 47,736 B template (482 CRLF
lines, 401 labels). `tools/build_offsets.py` rewrites it line-by-line:

- `NEW_OFFSETS`: label index → MAX v8a field offset, 392 entries.
- 390 values changed; 51 rows change column width (the comment column rejoins
  at column 83 as each value's width changes).
- 3 invalid C++ identifiers repaired: `unitptr_t` → `uintptr_t`,
  `Camera Up` → `Camera_Up`, `Camera Right` → `Camera_Right`.
- Header lines 1–2 replaced with the Phantom Dumper credit; comments and
  whitespace from line 3 on are preserved.
- Output is written with CRLF only, no BOM, 47,811 B, SHA-256
  `5e696b0c8491d4b5a0b0c84b9d66a82f24ad135a28436bc0f008ed3e34d6277f`.
- `tools/verify_offsets.py` re-derives every line and asserts the locked bytes;
  `tests/test_repo.py` runs the same build in memory and checks row semantics.

## GUI threading model

- One engine instance, cached by target path; all worker actions run under a
  single worker lock so no two tabs mutate the engine at once.
- Worker results are marshalled back to the tkinter main loop through a queue;
  the Pipeline Console is the append-only log surface.
- `app.py --selftest` drives the real `App` class: builds every tab, exercises
  workers and the synthetic XAPK import, then restores `settings.json`
  byte-for-byte.

## Extension points

- **New target build:** import the XAPK or point `elf_path` / `md_path` at the
  pair, press **Full Auto Pipeline**. Auto-discovery handles registrations; if
  the build needs explicit anchors, set `cr`, `mr`, `va_base`, `initbase_rva`,
  `static_class`, `initbase` in the Settings tab.
- **New metadata version:** extend `core.metadata` table parsing; keep the
  name-resolution API identical so layout/il2cpp/dumpers need no changes.
- **New registration layout:** teach `core.finders.find_registrations()` the
  count/pointer slot offsets and validation; the runtime view consumes only the
  resolved coordinates.
- **New output format:** add a writer in `core/dumpers.py` and call it from
  `write_all_static`; keep `il2cpp.h` and copies untouched.
- **New live-capture target:** `core/memdump.py` is ELF64/AArch64-oriented; add
  per-ABI image detection next to `find_elf_images`.
