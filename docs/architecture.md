# Architecture

Phantom Dumper is a single pure-Python engine with three front ends: the
11-tab tkinter GUI (`app.py`), the CLI tools in `tools/`, and the module entry
points `python -m core.xapk` / `core.memdump` / `core.emulator` /
`core.ida_bridge`. Every front end resolves the repository root from its own
`__file__`; nothing depends on a machine-specific path.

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
5. **Outputs are contracts.** The reference output set (including the full
   generic `Offsets.hpp`) is hash-locked and verified structurally and via unit
   tests; the canonical 401-label template stays a locked legacy fixture.

## Module map

| Module | Responsibility | Key entry points |
|--------|----------------|------------------|
| `core/elf.py` | Unified ELF32/ELF64 reader: program headers, sections, dynamic table, RELA/REL relocations, symbol tables, bias detection, VA↔offset mapping, exec/segment queries | `Elf(path)`, `Elf64`, `Elf32`, `find_elf_images(blob)` |
| `core/metadata.py` | `global-metadata.dat` v23–v31 header and table parsing; auto-scores v23 stock vs compact profiles; derives table strides (v31 method `0x28`, v23 typedef/method) from token monotonicity and header sizes; resolves type/method/field names | `Metadata(path)`, `validate()`, `type_name(i)`, `method_name(i)` |
| `core/ace.py` | ACE metadata decoder for marker `0x12724394`: XOR-0x66 stripes, AES-128-CBC `0x800`-byte chunks on `[0x1000, 0x5000)`, header normalized to v29 | `is_ace_metadata(raw)`, `decode_ace_metadata(raw)` |
| `core/deps.py` | Runtime dependency bootstrap: imports or pip-installs `capstone==5.0.7` and one AES backend (`cryptography`/`pycryptodome`); raises `RuntimeError` when pip is unavailable | `ensure(module, spec)`, `bootstrap()`, `install_events()` |
| `core/layout.py` | Pointer-size-generic layout engine: instance sizes, field offsets, static offsets, parent chain, value-type classification | `Layout`, `align_up`, `NONE_INDEX` |
| `core/il2cpp.py` | Runtime view: CR → `codeGenModules` → module tables → method pointers; type/field/method naming; caches per loaded target | `Il2Cpp(elf, md)` |
| `core/finders.py` | Everything the GUI tabs call: AOB compile/scan, InitBase capstone walk, pointer-generic CR/MR discovery, method lookup, entity search, knock scan, class layout | `parse_aob`, `aob_scan`, `find_registrations`, `find_code_registration`, `find_metadata_registration` |
| `core/dumpers.py` | Output generators: `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h`, metadata/ELF copies, `write_all_static()` | `write_all_static(ic, outdir, va_base)` |
| `core/xapk.py` | XAPK / APK / APKS / ZIP importer: manifest parsing, split scanning, dual-ABI extraction, per-ABI validation | `inspect(archive)`, `extract(archive, dest_root=None, dest_dir=None)` |
| `core/memdump.py` | Live-process dumper (`ReadProcessMemory`, module + VMA ELF32/ELF64 image scan with writable-PT_LOAD verification rejecting duplicate `r--p` mmaps, lenient zero-magic metadata header probe + patch, flat image patch, CODM/libunity sonames) plus `FileMemory` replay and selftest | `python -m core.memdump processes\|dump\|selftest` |
| `core/adb.py` | ADB client wrapper: binary discovery (PATH, `ADB_PATH`, SDK, emulator folders), `devices -l` parsing, connect probes, `shell` / `exec-out` / `pull` / `install` / `install-multiple`, `INSTALL_FAILED_*` hints, structured `AdbError` | `Adb(path)`, `find_adb`, `adb_candidates`, `parse_devices`, `parse_install_output` |
| `core/emulator.py` | Emulator attach / install / runtime dump: profiles + 32 endpoint discovery, host launcher detection + auto-start (`emulator_programs`, `find_emulator`, `start_emulator`, `ensure_device`), AXML + bundle manifests, ABI/density split selection, `AdbProcessMemory` (direct `dd` + gzip bulk-read fast path, metadata fd scan), `EmulatorSession`, `install_bundle`, `launch_app`, `dump_runtime`, selftest, CLI | `python -m core.emulator programs\|doctor\|start\|devices\|info\|install\|launch\|dump\|selftest` |
| `core/ida_bridge.py` | Optional IDA bridge: loads `ida/ida_export.json`, compares probe qwords/bytes and target RVAs, checks InitBase chain tokens, subprocess MCP pull | `python -m core.ida_bridge status\|summary\|pull\|crosscheck` |
| `tools/build_offsets.py` | Builds the full generic metadata-driven `Offsets.hpp` for every target, MAX reference pair included (BASE constants, InitBase chain when derived, per-type field constants); legacy `rewrite()`/`build()` keep the canonical 401-label template rewrite for unit tests | `rewrite()`, `build(out_path)`, `generic_build(ic, out_path, label)`, `build_for(ic, out_path)` |
| `tools/labels.py` | Parses the 401 `constexpr` rows of the canonical template (line, type, name, value, comment, section) | `load(path)` |
| `tools/derive_runtime.py` | Runtime offset derivation: structural IL2CPP pair drives `runtime_offsets` + `static_cross_check`; offline static pair, live ADB image/metadata dump + readiness gates, or `ReplayMem` saved-dump replay; compares against `runtime_*/runtime_offsets.json` | `python tools/derive_runtime.py --target {ffmax,ffn,codm,all} [--offline / --pid PID / --reuse-dump]` |

## Data flows

### Static pipeline

```mermaid
flowchart TD
    SO["input/libil2cpp.so"] --> ELF["core.elf.Elf<br/>ELF class, machine, ptr_size, bias, segments"]
    MD["input/global-metadata.dat"] --> ACE{"ACE marker<br/>0x12724394?"}
    ACE -- yes --> DEC["core.ace.decode_ace_metadata<br/>XOR-0x66 + AES-128-CBC → v29 header"]
    ACE -- no --> MDP["core.metadata.Metadata<br/>v23–v31 tables"]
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
    IC --> D5["tools/build_offsets.py → Offsets.hpp<br/>(full generic field-offset header · every target)"]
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

### Emulator auto-start, install & runtime dump (`core.emulator`)

```mermaid
flowchart TD
    A["python -m core.emulator ...<br/>GUI Emulator tab / attach(auto_start=True)"] --> D["discover<br/>adb devices -l + TCP pre-check 32 endpoints → adb connect"]
    D --> ON{"online device?"}
    ON -- yes --> ATT["EmulatorSession.attach"]
    ON -- no --> ED{"ensure_device<br/>auto_start?"}
    ED -- no --> ERR["structured error<br/>no_device / device_not_found / device_offline"]
    ED -- yes --> PROG["emulator_programs / find_emulator<br/>LDPlayer · BlueStacks · MuMu · Nox · MEmu (memuc.exe start -n vm) ·<br/>Genymotion · Android AVD · Waydroid · explicit exe"]
    PROG -- none / exe missing --> NI["emulator_not_installed<br/>hint logged → regular no_device"]
    PROG --> SP["_spawn detached launcher"]
    SP --> WAIT["wait_for_device: poll adb devices +<br/>profile TCP probes until --boot-wait<br/>(hand-off launchers ignore exit; 8 s grace otherwise)"]
    WAIT -- exit + no device after grace --> SF["emulator_start_failed"]
    WAIT -- timeout --> TO["emulator_timeout"]
    WAIT -- online --> ATT
    ATT --> INS["install_bundle<br/>manifest → base + ABI/density splits →<br/>adb install-multiple [-r -d] (-t retry)"]
    INS --> LAU["launch_app<br/>monkey / am start"]
    LAU --> DUMP{"dump_runtime<br/>mode auto | memory | installed"}
    DUMP -- memory --> MEM["root: /proc/pid/maps +<br/>exec-out dd /proc/pid/mem →<br/>flat ELF32/ELF64 + metadata"]
    DUMP -- installed --> INST["pm path → pull splits →<br/>core.xapk.extract (no root)"]
    DUMP -- auto --> MEM
    MEM -- root/memory fails --> INST
    MEM --> PIPE["optional --pipeline:<br/>tools/gen_static.py → dump.cs · script.json ·<br/>stringliteral.json · il2cpp.h · Offsets.hpp"]
    INST --> PIPE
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

### Runtime derivation (`tools/derive_runtime.py`)

```mermaid
flowchart LR
    ST["static pair<br/>libil2cpp.so / libunity.so + metadata"] --> D
    LIVE["ADB attach (`AdbProcessMemory`)<br/>maps + /proc/pid/mem"] --> DUMP["outputs_runtime/slug/dumps/<br/>flat image + patched metadata + maps/heap pages"] --> D
    LIVE -. "--pull-static" .-> ST2["dumps/static/ ELF<br/>(pulled from maps)"] --> D
    DUMP --> RE["--reuse-dump ReplayMem"] --> D
    D["derive_classic / derive_codm<br/>core.finders + core.il2cpp"] --> OUT["runtime_derived.json<br/>RUNTIME_OFFSETS.md"]
    REF["runtime_*/runtime_offsets.json"] --> CC["cross_check"] --> OUT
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

- Header + string/table layout for v23–v31, including v31 runtime metadata.
- v23 is parsed in either the stock (Perfare, `0x68` typedef / `0x38` method)
  or compact mobile (`0x50` / `0x2A`, 10 B field/parameter records, dual image
  type ranges) profile; both are scored against the header's own table sizes
  and the typedef count sums, so a decoy stride cannot win.
- v23 carries per-type sizes and field offsets in the MR `sizes` /
  `fieldOffsets` tables; those rows, like the `types` slots, are zone-encoded
  (block1 / pos / mixed — mixed words row-shuffled and XOR `0x9E9E9E9E`, pos
  plain, decided per 32-bit word) and are decoded and validated against the
  metadata (0 rows skipped on CODM). v29–v31 carry layout metadata
  reconstructed by `core.layout`.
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
  `+0x78`), FFN v8a, FFN v7a and CODM v23 (`libunity.so`) layouts. New targets
  need no hardcoded coordinates; explicit anchors in `settings.json` remain
  optional display/probe overrides.
- **InitBase derivation**: `derive_initbase(elf, rva)` walks the AArch64 init
  function's GOT slot → InitBase → deref → StaticClass → field offset; used by
  the InitBase Finder, the manifest builder and the generic `Offsets.hpp`
  builder (emits `0x0` + note when the chain does not resolve, e.g. ARM32).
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

`Offsets.hpp` is not written by `write_all_static()`; every pipeline calls
`tools/build_offsets.build_for(ic, out_path, label)`, which always emits the
full generic metadata-driven header — BASE constants, InitBase chain when
derived, one constant per resolved non-literal field offset grouped per type —
for every target, the MAX 2.135.1 v8a reference pair (CR `0xA2BAD60`, MR
`0xA4397F0`, 45,107 type defs, 64-bit) included.

## The Offsets.hpp builder

`tools/templates/Offsets.hpp` is the canonical 47,736 B template (482 CRLF
lines, 401 labels). It stays in the repo as a locked legacy unit-test fixture;
`tools/build_offsets.py` keeps the line-by-line `rewrite()`/`build()` path for
it:

- `NEW_OFFSETS`: label index → MAX v8a field offset, 392 entries.
- 390 values changed; 51 rows change column width (the comment column rejoins
  at column 83 as each value's width changes).
- 3 invalid C++ identifiers repaired: `unitptr_t` → `uintptr_t`,
  `Camera Up` → `Camera_Up`, `Camera Right` → `Camera_Right`.
- Header lines 1–2 replaced with the Phantom Dumper credit; comments and
  whitespace from line 3 on are preserved.
- Legacy output is written with CRLF only, no BOM, 47,811 B, SHA-256
  `5e696b0c8491d4b5a0b0c84b9d66a82f24ad135a28436bc0f008ed3e34d6277f`.
- `tests/test_repo.py` runs the legacy rewrite in memory and checks row
  semantics.

`build_for()` always calls `generic_build()`, the MAX 2.135.1 v8a reference
pair included (when `label is None` on the reference target it fills in
`REFERENCE_LABEL = 'Free Fire MAX 2.135.1 (v8a / 64-bit)'`):

- Header lines: `// Auto-generated by Phantom Dumper - <label>` and
  `// Source: Phantom Dumper Native IL2CPP Dumper (<so basename> + global-metadata v<N>)`,
  then the 5-line `// Conventions:` block (class fields = object-pointer offset
  incl. header; struct/enum fields = value-type start; static fields = static
  storage block; `Il2Cpp`/`UnityCpp` = runtime ASLR bases), then `#pragma once`,
  `#include <cstdint>`, `class Offsets { public:`.
- `BASE` block: `Il2Cpp`, `UnityCpp` (runtime `0x0`), `CodeRegistration`,
  `MetadataRegistration`, `TypesTable`, `TypeCount`, `FieldOffsetsTable`, then
  the InitBase chain — `InitBase`, `InitBaseGOT`, `StaticClass`, `InitField`,
  `InitFlag` when the instruction walk resolves (MAX v8a, FFN v8a/v7a), or
  `InitBase`, `InitBaseGOT`, `InitHelper`, `InitDescriptorClass`,
  `StaticClass`, `InitField`, `InitTail`, `UsageDest`, `MetadataUsagesTable`,
  `MetadataUsageSlots` when the v23 metadataUsages descriptor chain resolves
  (CODM); `0x0` with a not-derived comment only when nothing resolves.
- Per type (every field-bearing type whose layout resolves; literal-only
  blocks emit nothing): `// <Type> (<kind>)` followed by one
  `static constexpr uintptr_t <Type>_<Field> = 0x...;  // <fieldtype> (instance|static)`
  per field; literal fields are skipped; colliding identifiers get `_2`, `_3`, …
  Struct/enum instance fields are emitted struct-relative (the metadata value
  carries the Il2CppObject header, `0x10` on 64-bit / `0x8` on 32-bit, which
  is subtracted), so `UnityEngine_Vector3_x = 0x0`, `y = 0x4`, `z = 0x8` and
  enum `_value = 0x0`; class fields keep the header included and statics stay
  static-block-relative.
- Written CRLF, UTF-8, no BOM, no `?` tokens; `label` participates in line 1,
  so pick a stable label per target when reproducing hashes (see
  `docs/verification.md`).
- MAX 2.135.1 v8a result (default `REFERENCE_LABEL`): 40,714 type blocks,
  264,978 field constants + 12 BASE constants, 346,433 CRLF lines,
  30,422,272 B, SHA-256
  `4b27d143aded6612820d530a2c9f6d73a952267bcdf7264d19da6c57b656e3cd`.
- `tools/verify_offsets.py` checks the default `outputs_v8a/Offsets.hpp`
  structurally and against its locked size/counts/SHA-256, and validates any
  other generated generic header when given a path.

## GUI threading model

- One engine instance, cached by target path; all worker actions run under a
  single worker lock so no two tabs mutate the engine at once.
- Worker results are marshalled back to the tkinter main loop through a queue;
  the Pipeline Console is the append-only log surface.
- `app.py --selftest` drives the real `App` class: builds every tab, exercises
  workers, the synthetic XAPK import and the Emulator tab error paths, then
  restores `settings.json` byte-for-byte. Emulator selftests and unit tests run
  against in-memory ADB/process doubles (`_FakeAdb`, `_FakeProcMemory`) and
  injected `spawn`/`list_fn`/`clock_fn` hooks, so no emulator or adb binary is
  required; the live host path is `python -m core.emulator programs` /
  `doctor` / `start` and the GUI buttons.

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
- **New emulator profile / launcher:** add the endpoints + prop markers to
  `PROFILES` in `core/emulator.py` and the install-path candidates to
  `emulator_programs()`; attach, install and runtime dump need no changes.
- **New live-capture target:** `core/memdump.py` covers ELF32 and ELF64 ARM /
  x86 images; add per-ABI image detection next to `find_elf_images`.
