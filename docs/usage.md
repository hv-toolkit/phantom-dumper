# Usage guide

## Install

1. Install Python 3.11 or newer (3.11.9 is the tested baseline). On Windows, the
   python.org installer includes tkinter; on Linux install the `python3-tk`
   package if your distribution splits it out.
2. From the repository root:

```powershell
python -m pip install -r requirements.txt    # capstone==5.0.7
```

3. Optional — only for ACE-protected `global-metadata.dat` (marker
   `0x12724394`):

```powershell
python -m pip install cryptography           # or: pip install pycryptodome
```

## Launch

```powershell
python app.py
```

or run `run.bat` (it changes to its own directory first, so the working
directory does not matter).

The window opens on the **Auto Dump** tab. The header shows the `P` monogram,
`Phantom Dumper` wordmark, profile dropdown (`Universal IL2CPP (auto)` /
`Custom ELF pair`), ABI dropdown (`Auto` / `v8a 64-bit` / `v7a 32-bit`),
`● Attached` chip, `CR3: 0x9FFA9000 | IL2CPP: 0xA80AC000` readout and
`Detach`.

## Supplying target files

Phantom Dumper needs two files per target:

| File | Where it comes from |
|------|---------------------|
| `libil2cpp.so` (ELF64 `arm64-v8a` or ELF32 `armeabi-v7a`) | Extracted from an APK/XAPK via **Import XAPK**, or placed manually at a path you choose |
| `global-metadata.dat` | Same bundle (`assets/bin/Data/Managed/Metadata/global-metadata.dat`); plain v29–v31 or ACE-protected (auto-decoded in memory) |

The repository defaults (`settings.example.json`) point at
`input/libil2cpp.so` and `input/global-metadata.dat`. Those folders are
gitignored; place your own copies there to reproduce the reference output, or
use **Settings** / **Import XAPK** to point anywhere.

## GUI tour

### Auto Dump (default tab)

- **XAPK / APK row** — bundle path, `Browse…`, `Import XAPK`.
- **OUTPUT FOLDER row** — destination for the pipeline, `Browse…`.
- **Status cards** — `LIBIL2CPP.SO` (base), `.SO SIZE`, `METADATA`
  (`✓ Dumped`), `STATUS` (`✓ Pipeline Complete`).
- **Buttons** — `1. Dump .so`, `2. Dump Metadata`, `3. Generate dump.cs`, and
  the purple `⚡ Full Auto Pipeline`.
- **Pipeline Console** — tagged log: `--- Step n/3 … ---` headers, `Wrote …`
  lines, `[*]` notices and errors.

### AOB Dumper

Enter a byte pattern such as `7F 45 4C 46` or `FF 25 ?? ?8 00`. Wildcards:
`??` (any byte), `A?` / `?F` (nibble). Choose scope `all` or `exec`. Results
list file offset, RVA, VA (with the configured `va_base`), and matched bytes;
`Export` writes the entries.

### Match Dump

Default class `COW.MatchGame`. The upper pane lists fields with rebuilt
offsets; the lower pane lists methods with modifiers, return type, parameters
and `RVA / VA / file offset`. `Export` writes `<class>.layout.txt`. Pointer-size
generic — v8a `m_Match @ 0x90`, v7a `m_Match @ 0x50`.

### Knock Dump

Keyword scan (default `knock`) over class fields (real layout offsets, enum
fields optional) and live methods.

### Code Finder

Substring search over classes, methods (`Type::Method` aware) and fields with a
kind filter; export the result list.

### InitBase Finder

Capstone walk of an init function. Default RVA `0x7800B9C`
(`COW.GameFacade::GetLocalPlayerUserID` on MAX v8a): GOT slot → InitBase global
→ deref → `Il2CppClass*` → StaticClass offset (`+0xB8`) → field offset
(`+0x58`). AArch64-oriented; requires `capstone`.

### Offset Dumper

Builds the canonical `Offsets.hpp` from `tools/templates/Offsets.hpp` with the
MAX 2.135.1 v8a offsets and prints the build summary plus SHA-256. Same work as
`python tools/build_offsets.py`.

### Entities

Filter metadata type definitions, select a row, inspect the full rebuilt class
layout in the lower pane, export the list.

### Settings

Edit and save every key in `settings.json` (see [Settings reference](#settings-reference)).
Saving clears the engine cache so the next action reloads the new pair.

### VM Finder

Pointer-generic `Il2CppCodeRegistration` / `Il2CppMetadataRegistration` scan,
module table dump, method-pointer statistics, and the IDA export controls:
**IDA Export Status**, **IDA Cross-check**, **Pull IDA Export (MCP)**.

## XAPK import

```powershell
python -m core.xapk info    path\to\bundle.xapk
python -m core.xapk extract path\to\bundle.xapk [dest_root]
```

Defaults to `input/xapk/<package>_<version_name>/`. The extractor:

- scans the outer archive and nested `*.apk` splits (up to 96, one temp file at
  a time, cleaned in `finally`);
- extracts **every** `lib/<abi>/libil2cpp.so` present to `<dest>/<abi>/libil2cpp.so`
  and copies the preferred ABI (`arm64-v8a` > `arm64` > `armeabi-v7a` >
  `armeabi`) to `<dest>/libil2cpp.so`;
- extracts `assets/bin/Data/Managed/Metadata/global-metadata.dat`, preferring
  the split whose name contains `base`;
- streams SHA-256 per file and validates ELF class/machine per ABI and metadata
  magic/version (warnings are logged, not fatal).

In the GUI, `Import XAPK` does the same on the worker lock and then applies the
result: with `Auto` ABI the preferred `.so` is loaded; with `v8a 64-bit` /
`v7a 32-bit` the matching sibling under `<dest>` is selected (if missing, the
current ELF stays and a warning is logged).

## ABI selector

| Selection | Behaviour |
|-----------|-----------|
| `Auto` | Engine reads ELF class/machine from the loaded ELF header and keeps the current path |
| `v8a 64-bit` | Switch to `<dest>/arm64-v8a/libil2cpp.so` or `<dest>/arm64/libil2cpp.so` beside the current ELF, if present |
| `v7a 32-bit` | Switch to `<dest>/armeabi-v7a/libil2cpp.so` or `<dest>/armeabi/libil2cpp.so` beside the current ELF, if present |

Switching clears the engine cache and logs the auto-detected ABI, bitness,
pointer size, CR/MR and bias. The selection persists as `abi` in
`settings.json`.

## Auto Dump pipeline

1. **Dump .so** — copy the ELF to `<out>/libil2cpp_(0x<VA_BASE>).so`.
2. **Dump Metadata** — copy the metadata to
   `<out>/global-metadata_v<ver>_(0x<VA_BASE>).dat`.
3. **Generate dump.cs** — write `dump.cs`, `script.json`, `stringliteral.json`,
   `il2cpp.h` (plus `Offsets.hpp` only on the MAX 2.135.1 v8a reference build).
4. **⚡ Full Auto Pipeline** — runs 1 → 2 → 3 in one locked worker.

## Live attach (`core.memdump`)

```powershell
python -m core.memdump processes
python -m core.memdump dump <pid> <outdir>
python -m core.memdump selftest
```

- `processes` lists candidate emulator/game processes filtered by the
  `process_hints` setting (`HD-Player.exe`, `LdVBoxHeadless.exe`,
  `dnplayer.exe`, `Nox.exe`, `NemuHeadless.exe`, `MEmuHeadless.exe`,
  `BlueStacks`, `HD-Player`, `Free Fire`, `FreeFire`).
- `dump` attaches with `ReadProcessMemory`, finds the ELF64 image, scans for
  the metadata header (`af 1b b1 fa`), writes a flat patched
  `libil2cpp_(0xBASE).so` plus `global-metadata_v<ver>_(0xBASE).dat`.
- `selftest` replays the same path against a `FileMemory` mapping of the MAX
  input pair and asserts byte-identity, `load_bias`, `GetLocalPlayerUserID`
  RVA, live method counts, `m_Match @ 0x90` and `dump.cs` counts.

This path is Windows + ELF64/AArch64-oriented.

## IDA Pro workflow

1. Open `libil2cpp.so` in IDA Pro 9.x and let auto-analysis finish.
2. **File → Script file…** → `tools/ida_export.py`. It writes
   `ida/ida_export.json`, `ida/functions.tsv` and `ida/ida_export.txt` under
   the repo root.
3. Back in the GUI: **VM Finder → IDA Cross-check** (or
   `python -m core.ida_bridge crosscheck`).

Cross-check rules: probe qwords and bytes at the MAX v8a probe addresses
(`0xA59CF10`, `0xAAD4360/368/370`, `0xAE4D44A/456`), target RVAs
(`0x7800B9C`, `0x780220C`) and InitBase chain tokens in the target
disassembly. IDA's un-relocated zero slots are reported `ida_zero`; `0xFF` fill
in the NOBITS tail is `ida_uninit` — neither is a hard mismatch.

`python -m core.ida_bridge pull [timeout]` re-runs the export through a local
`ida-mcp` server (`http://127.0.0.1:8737/mcp`, override with `IDA_MCP_URL`).

## Settings reference

`settings.json` lives next to `app.py` and is gitignored;
`settings.example.json` is the tracked portable template. Filesystem-valued
keys (`elf_path`, `md_path`, `out_dir`, `ida_export`, `xapk_path`) may be
relative to the repo root and are resolved on load.

| Key | Example / default | Notes |
|-----|-------------------|-------|
| `elf_path` | `input/libil2cpp.so` | Target ELF |
| `md_path` | `input/global-metadata.dat` | Metadata path |
| `out_dir` | `outputs_v8a` | Auto Dump output directory |
| `va_base` | `0xA80AC000` | Display VA base; added to RVAs in outputs |
| `cr` | `0xA2BAD60` | CodeRegistration RVA anchor (MAX v8a) |
| `mr` | `0xA4397F0` | MetadataRegistration RVA anchor (MAX v8a) |
| `initbase_rva` | `0x7800B9C` | InitBase init-function RVA (MAX v8a) |
| `static_class` | `0xB8` | `Il2CppClass.static_fields` offset |
| `initbase` | `0xAAD4360` | InitBase global RVA (MAX v8a) |
| `cr3` | `0x9FFA9000` | Header display value |
| `process_hints` | `HD-Player.exe, …` | Attach candidates |
| `ida_export` | `ida/ida_export.json` | IDA export file |
| `xapk_path` | `""` | Last imported bundle |
| `mode` | `Universal IL2CPP (auto)` | `Universal IL2CPP (auto)` / `Custom ELF pair` |
| `abi` | `Auto` | `Auto` / `v8a 64-bit` / `v7a 32-bit` |

Hex fields accept `0x…` or bare hex. Unknown `mode` falls back to
`Universal IL2CPP (auto)`; unknown `abi` falls back to `Auto`.

## CLI reference

| Command | What it does |
|---------|--------------|
| `python tools/gen_static.py [outdir]` | Full static pipeline on `input/` (default `outputs_v8a`) |
| `python tools/build_offsets.py` | Rewrites `outputs_v8a/Offsets.hpp` from the template |
| `python tools/verify_offsets.py` | Byte-level verification of `Offsets.hpp` (`errors=0`) |
| `python tools/verify_output.py` | Structural checks on `outputs_v8a/dump.cs` |
| `python tools/verify_json.py` | Schema + cross-file checks on `script.json` / `stringliteral.json` |
| `python tools/probe.py` | CR/MR discovery probe with type-table proof |
| `python tools/labels.py` | Lists/parses the 401 template labels |
| `python -m core.xapk info\|extract` | XAPK/APK/APKS/ZIP inspection and extraction |
| `python -m core.memdump processes\|dump\|selftest` | Live attach and replay |
| `python -m core.ida_bridge status\|summary\|pull\|crosscheck` | IDA export bridge |
| `python -m unittest discover -s tests -v` | 13 offline unit tests |

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `ModuleNotFoundError: capstone` | `python -m pip install -r requirements.txt` |
| `ACE metadata` error | Install `cryptography` or `pycryptodome` |
| GUI does not start on Linux | `python3-tk` must be installed; the GUI is Windows-targeted |
| XAPK import logs warnings but completes | Warnings mean a split had an unexpected ELF class or metadata version; check the logged split names |
| `Offsets.hpp: skipped` in the console | The loaded target is not the MAX 2.135.1 v8a reference build; only that build has the canonical label template |
| `app.py --selftest` fails on a fresh clone | `input/` is gitignored; place the MAX pair there first, or run the offline unit tests instead |
| IDA cross-check shows `ida_zero` / `ida_uninit` | Expected for un-relocated slots / `0xFF`-filled NOBITS tail; hard mismatches are counted separately |
| `verify_output.py` / `verify_json.py` fail | They verify `outputs_v8a/`; regenerate with `python tools/gen_static.py` first |
