# Usage guide

## Install

1. Install Python 3.11 or newer (3.11.9 is the tested baseline). On Windows, the
   python.org installer includes tkinter; on Linux install the `python3-tk`
   package if your distribution splits it out.
2. Dependencies are **auto-installed through pip on first use** (`core/deps.py`:
   `capstone==5.0.7` for InitBase walk, `cryptography` or `pycryptodome` for ACE
   metadata). Optional pre-fetch for offline machines:

```powershell
python -m pip install -r requirements.txt    # capstone==5.0.7
```

3. Optional — only for ACE-protected `global-metadata.dat` (marker
   `0x12724394`); also auto-installed when needed:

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
| `global-metadata.dat` | Same bundle (`assets/bin/Data/Managed/Metadata/global-metadata.dat`); plain v23–v31 (v23 stock/compact auto-detected) or ACE-protected (auto-decoded in memory) |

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
(`+0x58`). AArch64 and ARM32 walks; requires `capstone`. Protected v23+ builds
fall back to the metadataUsages descriptor chain.

### Offset Dumper

Builds `Offsets.hpp` for the loaded target and prints the build summary plus
SHA-256. Every target - the MAX 2.135.1 v8a reference pair included - gets a
full generic metadata-driven header (BASE constants, InitBase chain when
derived, one constant per resolved non-literal field offset per type). Same engine
as `tools/build_offsets.py` and `tools/gen_static.py`.

### Entities

Filter metadata type definitions, select a row, inspect the full rebuilt class
layout in the lower pane, export the list.

### Emulator

Attach to an Android emulator over ADB, install an APK/XAPK, launch it and dump
`libil2cpp.so` + `global-metadata.dat` at runtime. See
[Emulator attach & runtime dump](#emulator-attach--runtime-dump) for the CLI.

- **Row 1** — device combo, `Scan Emulators`, `Device Info`, `Start Emulator`.
  **Scan Emulators** lists `adb devices -l` + TCP-probes the 32 known emulator
  endpoints, and when no device is online it starts an installed host launcher
  (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, Android AVD, Waydroid —
  or the **Emulator executable** set in Settings) and waits for it to boot.
  **Start Emulator** does only the launch + wait. **Device Info** prints
  props, profile, Android version, ABIs, native bridge and density.
- **Row 2** — dump mode (`auto` / `memory` / `installed`), package field,
  `Launch App`.
- **Row 3** — APK / XAPK path + `Browse…` + `Install Bundle` (splits chosen by
  device ABI + density; the installed package prefills the Package field).
- **Row 4** — `Runtime Dump`, `⚡ Runtime Dump + Full Pipeline`,
  `Launch before dump`.
- **Emulator Log** — every `[*]` / `[+]` / `[!]` line; structured failures
  show the message plus `hint:` and the status line shows
  `<job> failed — <code>` (no traceback). A runtime dump updates the
  ELF/metadata paths, clears the engine cache and refreshes the Auto Dump cards.

**Device Info**, **Install Bundle**, **Launch App** and both runtime-dump
buttons also auto-start an installed emulator when no device is online.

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

## Emulator attach & runtime dump

```powershell
python -m core.emulator programs                     # installed host launchers
python -m core.emulator doctor                       # live report: adb, launchers, devices
python -m core.emulator devices [--start]            # list devices (TCP-probes 32 endpoints); --start launches one
python -m core.emulator start [--profile LDPlayer] [--emu-exe <exe>] [--args "-avd Pixel_7"] [--boot-wait 90]
python -m core.emulator info    [--serial 127.0.0.1:5555]
python -m core.emulator install <bundle> [--launch]
python -m core.emulator launch  <package> [--activity .MainActivity]
python -m core.emulator dump    [--package <pkg>] [--mode auto|memory|installed] [--out <dir>]
                                [--launch] [--wait 20] [--pipeline] [--va-base 0x0]
python -m core.emulator selftest [--verbose]         # 33 offline checks
```

Common flags: `--adb <path>` (override auto-detect), `--serial <serial>`
(default: first online device). `info` / `install` / `launch` / `dump`
auto-start an installed emulator when no device is online; add `--no-start`
to disable, `--emu-exe <exe>` to pick the launcher, `--boot-wait <sec>`
(default 90) to bound the wait.

**Auto-start.** With no online device, `start_emulator()` scans the host for
installed launchers — LDPlayer (`dnplayer.exe`), BlueStacks (`HD-Player.exe`),
MuMu (`MuMuPlayer.exe` / `NemuPlayer.exe`), Nox (`Nox.exe`), MEmu
(`memuc.exe start -n <vm>` for each VM from `memuc listvms`, falling back to
`MEmu.exe`), Genymotion (`genymotion.exe` / `player.exe`), Android AVD
(`emulator.exe -avd <name>` per `*.ini` in the AVD home) and Waydroid
(`waydroid session start`) — under `%ProgramFiles%`, `%ProgramFiles(x86)%`,
`%LOCALAPPDATA%`, the `C:`/`D:`/`E:` roots, `ANDROID_HOME`/`ANDROID_SDK_ROOT`
and `PATH`. The launcher is spawned detached and `adb devices` plus the
profile's TCP endpoints are polled until the device is online. Hand-off
launchers (`memuc.exe`) exit immediately while the backend boots, so their
exit is ignored and the wait runs to `--boot-wait`; other launchers get an 8 s
grace after exiting, and fail only when no matching device (any state,
including `offline`) has been visible for that window.
`find_emulator(profile)` picks an exact profile match first, then a substring
match; without a profile the first installed launcher is used.

| Outcome | Error code | Behaviour |
|---------|------------|-----------|
| Nothing installed, or explicit `--emu-exe` missing | `emulator_not_installed` | Hint logged; attach falls through to the regular `no_device` / `device_not_found` error |
| Launcher exited and no matching device appeared after the 8 s grace | `emulator_start_failed` | Hint: run the emulator manually, check VT-x/AMD-V and antivirus; a device visible as `offline` keeps the wait alive |
| Hand-off launcher (`memuc.exe start -n <vm>`) exited while the VM boots | — | Exit is ignored (`handoff: True`); the wait runs to `--boot-wait` |
| Still booting after `--boot-wait` | `emulator_timeout` | Hint: wait and Scan again, or raise `--boot-wait` |

**Install** reads the bundle manifest without unpacking the whole archive
(`.xapk` `manifest.json` / base `AndroidManifest.xml`, `.apkm` `info.json`,
`.apks` split names, plain `.apk`), picks `base` + non-config splits, the ABI
split matching the device `abilist` (all ARM ABIs when a native bridge such as
`libndk_translation.so` is active; `no_matching_abi` otherwise), and the
density bucket nearest `ro.sf.lcd_density` (anydpi/nodpi always kept). It runs
`adb install-multiple -r -d`, retrying once with `-t` on
`INSTALL_FAILED_TEST_ONLY`, and maps every `INSTALL_FAILED_*` code to a hint.

**Runtime dump modes:**

| Mode | How | Needs |
|------|-----|-------|
| `memory` | root (`adb root` or `su -c`) → `/proc/<pid>/maps` + `/proc/<pid>/mem` via `adb exec-out dd` → flat patched ELF (`libil2cpp_(0xBASE).so`, ELF32 + ELF64) + metadata (`global-metadata_v<ver>_(0xBASE).dat`) | rootable emulator (LDPlayer, MEmu, Nox, Genymotion, AVD userdebug) |
| `installed` | `pm path <pkg>` → pull all installed splits → `core.xapk.extract()` → `libil2cpp.so` + `global-metadata.dat` | no root; the app must be installed |
| `auto` | try `memory`, fall back to `installed` on root/memory failure | either |

`--pipeline` runs the static pipeline on the dumped pair (`dump.cs`,
`script.json`, `stringliteral.json`, `il2cpp.h`, full generic `Offsets.hpp`).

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
   `il2cpp.h` and `Offsets.hpp` (full generic metadata-driven field-offset header
   for every target, MAX v8a included).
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

<a id="runtime-derive"></a>

## Runtime offset derivation (`tools/derive_runtime.py`)

Derives live/offline runtime offsets for the three reference targets and writes
`outputs_runtime/<slug>/runtime_derived.json` (`schema:
phantom-dumper/runtime-derived/v1`) plus `RUNTIME_OFFSETS.md`. The output tree is
gitignored (`/outputs_*/`); the reference captures under `runtime_*/` are only
used for cross-checking.

| Target | Slug | Default static pair | Reference |
|--------|------|---------------------|-----------|
| `ffmax` | `ffmax_2.136.1` | `input/libil2cpp.so` + `input/global-metadata.dat` | `runtime_ffmax_2.136.1/runtime_offsets.json` |
| `ffn` | `ffn_1.135.1` | `input_ff/arm64-v8a/libil2cpp.so` + `input_ff/global-metadata.dat` | `runtime_ffn_1.135.1/runtime_offsets.json` |
| `codm` | `codm_1.0.60` | `input_codm/arm64-v8a/libunity.so` + `input_codm/global-metadata.dat` | `runtime_codm_1.0.60/runtime_offsets.json` |

### Modes

- **Offline** — `--offline` derives from the static pair only (`flat=False`,
  structural ELF), compares `inputs` + `runtime_offsets` against the reference
  and, when inputs match, emits `static_cross_check`. `ffn`/`codm` offline exit
  non-zero unless `same_build=True` and `cross_check.all_match=True`; `ffmax`
  offline tolerates a different build (the repo `input/` pair is 2.135.1, the
  reference capture is 2.136.1: expected `same_build=False` with 88 RO
  mismatches) and reports it without failing.
- **Live** — default mode (no `--offline`/`--reuse-dump`). Attaches to an online
  device (`--serial`, default `127.0.0.1:21503`), or launches with `--launch`
  (`--force-stop` first if requested), waits for the app pid (`--wait`), verifies
  the mapped target ELF (`libil2cpp.so` / `libunity.so`) by ELF header + writable
  PT_LOAD overlap, waits for metadata (`--settle`), dumps a flat image and
  metadata into `outputs_runtime/<slug>/dumps/`, then waits for runtime
  readiness: classic targets require the query method's `InitBase` class to be
  resolved with guard byte `1`, GOT slot `base+initbase` and method-pointer slot
  `base+rva`; CODM requires the title-screen usage slot at `base+0x10495DD0` to
  be non-zero before dumping (otherwise it raises a clear error and writes
  nothing). `--pull-static` pulls the on-device ELF named in `/proc/<pid>/maps`
  into `dumps/`-adjacent `static/` and uses the dumped metadata as the
  structural pair; without it FFMAX uses the flat dumped pair (`flat=True`,
  `same_build=False`, no `static_cross_check`). `--static-so` / `--static-md`
  override the pair; `--no-static` forces the flat dumped pair.
- **Reuse** — `--reuse-dump` replays a saved `outputs_runtime/<slug>/dumps/`
  (`dump_meta.json` + `maps.json` + `heap_pages.json` + flat image) through
  `ReplayMem` without any ADB connection, cross-checks the same structural
  pair and probe.

### Outputs and options

- `runtime_derived.json` — `inputs`, `module`, `runtime_offsets`,
  `runtime_values_this_run`, optional `static_cross_check`, `modules`,
  `evidence`, `mode` (`offline` / `live` / `reuse-dump`), `same_build`,
  `cross_check` (`checked`, `skipped`, `mismatches`, `all_match`). Key order is
  stable: schema/target/package/abi/device/captured/capture/inputs/module/
  runtime_offsets/runtime_values_this_run/static_cross_check/modules/evidence/
  mode/same_build/cross_check.
- `RUNTIME_OFFSETS.md` — compact human summary (probe match, guard/GOT/InitBase/
  class layout, registration tables, CODM metadata usages/descriptor chain/field
  table).
- `dumps/dump_meta.json`, `maps.json`, `heap_pages.json`, flat
  `<libil2cpp|libunity>_(0xBASE).so`, `global-metadata_v<ver>_(0xBASE).dat` for
  live/reuse captures (large, disk-only).
- `--ref <path>` overrides the reference JSON; `--no-ref` skips cross-check;
  `--out <dir>` changes the output root. Exit status is non-zero on any target
  exception or failed offline gate; live/reuse failures are reported per target
  and continue across `--target all`.

```powershell
python tools/derive_runtime.py --target ffn --offline
python tools/derive_runtime.py --target ffn --pid 3430 --settle 240
python tools/derive_runtime.py --target ffmax --pid 17872 --pull-static --settle 240
python tools/derive_runtime.py --target ffn --reuse-dump
python tools/derive_runtime.py --target all --offline --out "$env:TEMP\offline_all"
```

CODM live capture is blocked on this MEmu host by the game's unauthorized-emulator
attention popup (code `15035`, "Don't borrow third-party apps (unofficial
emulators, etc.)"); offline CODM derivation still builds and cross-checks the
full structural chain (`same_build=True`, `all_match=True`).

## IDA Pro workflow

1. Open `libil2cpp.so` in IDA Pro 9.x and let auto-analysis finish.
2. **File → Script file…** → `tools/ida_export.py`. It writes
   `ida/ida_export.json`, `ida/functions.tsv` and `ida/ida_export.txt` under
   the repo root.
3. Back in the GUI: **VM Finder → IDA Cross-check** (or
   `python -m core.ida_bridge crosscheck`).

Cross-check rules: on the MAX v8a reference, probe qwords and bytes at the MAX
probe addresses (`0xA59CF10`, `0xAAD4360/368/370`, `0xAE4D44A/456`), target
RVAs (`0x7800B9C`, `0x780220C`) and InitBase chain tokens in the target
disassembly. For other targets the export's own probes are compared against
the loaded pair (no fixed MAX cross-check). Write a target manifest first with
`python -m core.ida_bridge manifest [so] [global-metadata.dat] [out]`
(`ida/ida_targets.json`); `tools/ida_export.py` reads its RVA targets and
probe VAs and falls back to the MAX defaults when no manifest is present, so
the locked `ida/ida_export.json` stays byte-identical. IDA's un-relocated zero
slots are reported `ida_zero`; `0xFF` fill in the NOBITS tail is `ida_uninit`
— neither is a hard mismatch.

`python -m core.ida_bridge pull [timeout]` re-runs the export through a local
`ida-mcp` server (`http://127.0.0.1:8737/mcp`, override with `IDA_MCP_URL`).

## Settings reference

`settings.json` lives next to `app.py` and is gitignored;
`settings.example.json` is the tracked portable template. Filesystem-valued
keys (`elf_path`, `md_path`, `out_dir`, `ida_export`, `xapk_path`, `adb_path`,
`emulator_exe`) may be relative to the repo root and are resolved on load.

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
| `adb_path` | `""` | ADB executable override (empty → auto-detect) |
| `emulator_exe` | `""` | Emulator launcher override for auto-start (empty → detect installed launchers) |
| `emulator_serial` | `""` | Last selected emulator serial (e.g. `127.0.0.1:5555`) |
| `emulator_package` | `""` | Package installed / launched / dumped on the emulator |
| `mode` | `Universal IL2CPP (auto)` | `Universal IL2CPP (auto)` / `Custom ELF pair` |
| `abi` | `Auto` | `Auto` / `v8a 64-bit` / `v7a 32-bit` |

19 keys total. Hex fields accept `0x…` or bare hex. Unknown `mode` falls back to
`Universal IL2CPP (auto)`; unknown `abi` falls back to `Auto`.

## CLI reference

| Command | What it does |
|---------|--------------|
| `python tools/gen_static.py [so] [md] [outdir] [va_base] [label]` | Full static pipeline for any pair (default `input/` → `outputs_v8a/`), including `Offsets.hpp` |
| `python tools/build_offsets.py` | Rebuilds the full generic `outputs_v8a/Offsets.hpp` for the MAX pair (all field offsets) |
| `python tools/verify_offsets.py [path]` | Structural + locked size/counts/SHA-256 verification of `Offsets.hpp` (`errors=0`); optional path checks any generated generic header |
| `python tools/verify_output.py` | Structural checks on `outputs_v8a/dump.cs` |
| `python tools/verify_json.py [outdir] [so]` | Schema + cross-file checks on `script.json` / `stringliteral.json` (default `outputs_v8a/`) |
| `python tools/probe.py [so] [md]` | CR/MR discovery probe with type-table proof (v23–v31, ELF32/64) |
| `python tools/labels.py` | Lists/parses the 401 template labels |
| `python -m core.xapk info\|extract` | XAPK/APK/APKS/ZIP inspection and extraction |
| `python -m core.memdump processes\|dump\|selftest` | Live attach and replay |
| `python -m core.emulator programs\|doctor\|start\|devices\|info\|install\|launch\|dump\|selftest` | Installed launchers, live host report, emulator auto-start, attach, APK/XAPK install, runtime dump |
| `python tools/derive_runtime.py --target {ffmax,ffn,codm,all} [--offline / --pid PID / --reuse-dump]` | Runtime offset derivation + reference cross-check into `outputs_runtime/<slug>/` |
| `python -m core.ida_bridge status\|summary\|pull\|crosscheck [so] [md]\|manifest [so] [md] [out]` | IDA export bridge + target manifest |
| `python -m unittest discover -s tests -v` | 50 offline unit tests |

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `ModuleNotFoundError: capstone` | Should not occur: `core/deps.py` auto-installs on first use. If pip failed (offline/PEP 668), pre-install with `python -m pip install -r requirements.txt` |
| `ACE metadata` error | Auto-install of `cryptography`/`pycryptodome` failed (offline/PEP 668); install one manually |
| GUI does not start on Linux | `python3-tk` must be installed; the GUI is Windows-targeted |
| XAPK import logs warnings but completes | Warnings mean a split had an unexpected ELF class or metadata version; check the logged split names |
| `Offsets.hpp` has few types | The generic builder emits every field-bearing type whose layout resolves (literal/const-only types carry no offset). Any `stride`-sourced or unresolved type is counted in the build log's skipped count — on CODM v23 and FFN v29 that count is 0 |
| `app.py --selftest` fails on a fresh clone | `input/` is gitignored; place the MAX pair there first, or run the offline unit tests instead |
| `no_device` / `device_not_found` even though an emulator is installed | Run `python -m core.emulator doctor` — it lists adb candidates and detected launchers; if the launcher is in a non-standard folder, set `emulator_exe` (Settings → Emulator executable) or pass `--emu-exe`. Enable ADB debugging inside the emulator |
| `emulator_not_installed` | No supported launcher was found (LDPlayer, BlueStacks, MuMu, Nox, MEmu `MEmu.exe` / `memuc.exe`, Genymotion, Android AVD, Waydroid) — install one or point `emulator_exe` / `--emu-exe` at its `.exe` |
| `emulator_timeout` | The emulator is still booting — wait a few seconds and Scan again, or raise `--boot-wait`; first boot of an AVD can take minutes |
| `emulator_start_failed` | The launcher exited and no matching device (any state) appeared within the 8 s grace — run it once manually; on Windows check VT-x/AMD-V virtualization and antivirus quarantine. MEmu hand-off (`memuc.exe`) exits are ignored while the VM boots |
| `device_unauthorized` | Accept the "Allow USB debugging" prompt inside the emulator (enable Developer options first) |
| `no_matching_abi` | The bundle has no split matching the emulator ABI and no native bridge is active — use an x86/x86_64 split bundle or an emulator with ARM translation |
| IDA cross-check shows `ida_zero` / `ida_uninit` | Expected for un-relocated slots / `0xFF`-filled NOBITS tail; hard mismatches are counted separately |
| `verify_output.py` / `verify_json.py` fail | They verify `outputs_v8a/`; regenerate with `python tools/gen_static.py` first |
