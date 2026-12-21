<div align="center">

<img src="docs/assets/banner.svg" alt="Phantom Dumper — Universal IL2CPP Dumper" width="100%" />

# Phantom Dumper

**🧬 Standalone universal IL2CPP dumper for ELF64 `arm64-v8a` and ELF32 `armeabi-v7a` binaries — static dumps, live memory capture, emulator attach + APK/XAPK install + runtime dump, IDA Pro bridge and a full metadata-driven `Offsets.hpp` builder for every target behind an 11-tab desktop GUI.**

[![CI](https://img.shields.io/github/actions/workflow/status/hv-toolkit/phantom-dumper/ci.yml?branch=main&label=CI&logo=github&style=for-the-badge)](https://github.com/hv-toolkit/phantom-dumper/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/hv-toolkit/phantom-dumper/codeql.yml?branch=main&label=CodeQL&logo=github&style=for-the-badge)](https://github.com/hv-toolkit/phantom-dumper/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/hv-toolkit/phantom-dumper?color=8b5cf6&style=for-the-badge)](LICENSE)
[![Version](https://img.shields.io/badge/version-v1.0.0-7c3aed?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white&style=for-the-badge)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%C2%B7%20Linux-0078D6?logo=windows&logoColor=white&style=for-the-badge)](#quickstart)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-8b5cf6?logo=gitbook&logoColor=white&style=for-the-badge)](CONTRIBUTING.md)

[![Stars](https://img.shields.io/github/stars/hv-toolkit/phantom-dumper?style=for-the-badge&logo=github&label=Stars&color=7c3aed)](https://github.com/hv-toolkit/phantom-dumper/stargazers)
[![Forks](https://img.shields.io/github/forks/hv-toolkit/phantom-dumper?style=for-the-badge&logo=github&label=Forks&color=8b5cf6)](https://github.com/hv-toolkit/phantom-dumper/forks)
[![Issues](https://img.shields.io/github/issues/hv-toolkit/phantom-dumper?style=for-the-badge&logo=github&label=Issues&color=f59e0b)](https://github.com/hv-toolkit/phantom-dumper/issues)
[![Last commit](https://img.shields.io/github/last-commit/hv-toolkit/phantom-dumper?style=for-the-badge&logo=git&label=Last%20commit&color=34d399)](https://github.com/hv-toolkit/phantom-dumper/commits/main)
[![Repo size](https://img.shields.io/github/repo-size/hv-toolkit/phantom-dumper?style=for-the-badge&logo=github&label=Repo%20size&color=60a5fa)](https://github.com/hv-toolkit/phantom-dumper)
[![Selftest](https://img.shields.io/badge/selftest-51%20checks%20pass-34d399?style=for-the-badge&logo=checkmarx&logoColor=white)](#verification)

<img src="docs/assets/gui-auto-dump.png" alt="Phantom Dumper GUI — Auto Dump tab" width="860" />

*🖥️ Auto Dump tab — XAPK import row, status cards, one-click pipeline and tagged Pipeline Console*

</div>

---

<a id="contents"></a>

## 📖 Contents

| | | |
|---|---|---|
| [✨ Why Phantom Dumper](#why) | [📋 Project status](#status) | [🚀 Quick start](#quickstart) |
| [🧭 The eleven tabs](#tabs) | [🏗️ Architecture](#architecture) | [🧬 ABI & metadata](#abi) |
| [📦 XAPK import](#xapk) | [📲 Emulator attach](#emulator) | [⚡ Auto Dump pipeline](#autodump) |
| [🔒 Locked outputs](#outputs) | [🛰️ Runtime captures](#runtime) | [🧲 Live attach](#memdump) |
| [🔬 IDA Pro bridge](#ida) | [💻 CLI cheatsheet](#cli) | [✅ Verification](#verification) |
| [🗂️ Repository layout](#layout) | [⚙️ Settings](#settings) | [📚 Documentation](#docs) |
| [🤝 Contributing](#contributing) | [🙏 Acknowledgements](#acknowledgements) | [⭐ Show your support](#support) |

---

<a id="why"></a>

## ✨ Why Phantom Dumper

- 🧩 **One pointer-size-generic engine.** The same code parses ELF64 AArch64 and ELF32 ARM, reconstructs class layouts for both pointer sizes (8-byte on v8a, 4-byte on v7a) and emits the full static set for either ABI.
- 🔎 **No hardcoded registration tables.** `core.finders.find_registrations()` discovers `Il2CppCodeRegistration` and `Il2CppMetadataRegistration` per binary, so new builds work without recompiling offsets into the tool.
- 🔐 **Metadata v23–v31 with ACE support.** Packed/encrypted `global-metadata.dat` (marker `0x12724394`: XOR-0x66 stripes + AES-128-CBC block) is decoded in memory; plain v23–v31 files load directly (v23 stock and compact mobile profiles auto-detected per file).
- 📌 **Reproducible, hash-locked outputs.** The Free Fire MAX 2.135.1 reference set (including the full generic `Offsets.hpp`) is pinned by SHA-256 and checked by dedicated verifiers and offline unit tests; the canonical 401-label template remains a locked legacy fixture.
- 🖥️ **Desktop GUI plus scriptable CLI.** Eleven tkinter tabs share one engine with the `tools/` scripts and `python -m core.*` entry points.
- 📲 **Emulator attach, auto-start, install and runtime dump.** `core/adb.py` + `core/emulator.py` discover LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, Waydroid and AVD instances (32 deduped endpoints, TCP-probed before `adb connect`), auto-start an installed host launcher when no device is online (LDPlayer `dnplayer.exe`, BlueStacks `HD-Player.exe`, MuMu, Nox, MEmu `memuc.exe start -n <vm>` with `MEmu.exe` fallback, Genymotion, Android AVD `emulator.exe -avd <name>`, Waydroid — or an explicit `emulator_exe`), install an APK/XAPK with ABI + density split selection, launch it, and dump `libil2cpp.so` + `global-metadata.dat` from root `/proc/<pid>/mem` (ELF32 + ELF64) or — with no root — from the installed APK splits. Every failure is a structured error with a hint (`adb_missing`, `device_offline`, `emulator_not_installed`, `emulator_timeout`, `root_denied`, `no_matching_abi`, `INSTALL_FAILED_*`, …), never a traceback.
- 📦 **Zero-setup dependencies.** Missing `capstone==5.0.7` or an ACE AES backend (`cryptography` / `pycryptodome`) is pip-installed on first use through `core/deps.py`; if pip cannot run (offline, PEP 668) the dump still completes with InitBase marked not derived.
- ✅ **Built-in verification.** A 51-check GUI selftest, 50 offline unit tests, a 33-check emulator selftest, structural output verifiers, a JSON cross-checker and an IDA cross-checker ship with the repo; GitHub Actions runs the unit tests on Windows + Ubuntu and CodeQL scans every push.

### 📊 At a glance

| | |
|---|---|
| 🎯 **Targets** | Unity IL2CPP — `arm64-v8a` (ELF64) · `armeabi-v7a` (ELF32) |
| 🧾 **Metadata** | `global-metadata.dat` v23–v31 (+ ACE marker `0x12724394`) |
| 📦 **Inputs** | `libil2cpp.so` + `global-metadata.dat` · XAPK / APK / APKS / ZIP · ADB-connected emulator / device |
| 📄 **Outputs** | `dump.cs` · `script.json` · `stringliteral.json` · `il2cpp.h` · `Offsets.hpp` |
| 🖥️ **Interface** | 11-tab tkinter GUI + CLI (`tools/`, `python -m core.*`) |
| 🧪 **Tests** | 51-check selftest · 50 offline unit tests · 33-check emulator selftest · locked SHA-256 baselines |
| ⚖️ **License** | MIT © 2026 hv-toolkit |

### 🧠 How it works in one paragraph

`core.elf` parses the loaded binary (segments, dynamic table, relocations, ASLR bias). `core.metadata` (plus `core.ace` when needed) parses `global-metadata.dat`. `core.layout` rebuilds instance sizes and field offsets from metadata; `core.il2cpp` binds both into a runtime view (CR → modules → method pointers → types/fields/methods). `core.dumpers` writes `dump.cs`, `script.json`, `stringliteral.json` and `il2cpp.h`; `tools/build_offsets.py` builds a full generic metadata-driven `Offsets.hpp` for every target (the MAX reference pair included), one constant per resolved non-literal field offset; the locked 401-label template remains a legacy unit-test fixture. The GUI, the CLI tools and the live-process dumper all sit on that same engine.

<a id="status"></a>

### 📋 Project status

- [x] Pointer-generic ELF32/ELF64 engine
- [x] Metadata v23–v31 parser + ACE decoder
- [x] Runtime dependency auto-install (`core/deps.py`)
- [x] 11-tab GUI with Auto Dump pipeline
- [x] Emulator attach (LDPlayer / BlueStacks / MuMu / Nox / MEmu / Genymotion / Waydroid / AVD), auto-start of installed host launchers, APK/XAPK install, runtime dump (memory or installed splits)
- [x] XAPK / APK / APKS / ZIP importer (dual-ABI)
- [x] Live memory capture (`core.memdump`, Windows + ELF64/ELF32)
- [x] IDA Pro bridge + cross-check + MCP pull
- [x] full metadata-driven `Offsets.hpp` builder (every target, MAX included) + locked legacy template
- [x] 50 unit tests · 51-check selftest · 33-check emulator selftest · locked hash baselines
- [x] CI (Windows + Ubuntu) · CodeQL · Dependabot · issue/PR templates
- [x] Docs, MIT license, citation, security policy, code of conduct

---

<a id="quickstart"></a>

## 🚀 Quick start

**Requirements:** Python 3.11+ (tested on 3.11.9), `capstone==5.0.7`. `cryptography` or `pycryptodome` is optional and only needed for ACE-protected metadata. Missing packages are **auto-installed through pip on first use** (`core/deps.py`); pre-install for offline machines. tkinter ships with the python.org Windows installer.

```powershell
git clone https://github.com/hv-toolkit/phantom-dumper.git
cd phantom-dumper
python -m pip install -r requirements.txt   # optional: pre-fetch; auto-installed when missing
python app.py
```

or double-click `run.bat` (`cd /d "%~dp0"` → `python app.py %*`).

Run the checks:

```powershell
python -m unittest discover -s tests -v   # 50 offline unit tests — works on a fresh clone
python app.py --selftest                  # 51-check GUI + worker selftest (needs the reference input pair)
python -m core.emulator selftest          # 33-check emulator selftest (runs on in-memory fakes, no adb needed)
python -m core.emulator doctor            # live host report: adb candidates, installed launchers, devices
```

> [!NOTE]
> **Large binaries are not in git.** `input/`, `input_ff/`, `input_codm/` and `outputs_*/` are gitignored (multi-GB target files and generated dumps). The repo ships the engine, docs, verifiers, the locked legacy template fixture, the IDA export and the small runtime-capture evidence packages.

> [!TIP]
> To reproduce the locked reference set, place the Free Fire MAX 2.135.1 arm64-v8a pair at `input/libil2cpp.so` and `input/global-metadata.dat`, then:
>
> ```powershell
> python tools/gen_static.py        # dump.cs, script.json, stringliteral.json, il2cpp.h, metadata/.so copies, full Offsets.hpp
> python tools/build_offsets.py     # rebuild the full generic Offsets.hpp only
> python app.py --selftest          # 51 checks
> ```

---

<a id="tabs"></a>

## 🧭 The eleven tabs

| Tab | What it does |
|-----|--------------|
| 🧩 **AOB Dumper** | Byte-pattern scan with `??` / nibble (`A?`, `?F`) wildcards; scope `all` or `exec`; reports RVA, VA, file offset and matched bytes; export results. |
| 🎯 **Match Dump** | Class layout dumper (default `COW.MatchGame`): rebuilt field offsets, methods with RVA / VA / file offset, modifiers, return type and parameter list. Export to `.layout.txt`. Pointer-sized offsets follow the loaded ELF (v8a `m_Match @ 0x90`, v7a `m_Match @ 0x50`). |
| 🔨 **Knock Dump** | Keyword scan (default `knock`) over class fields (real layout offsets, enum fields optional) and live methods. |
| 🔎 **Code Finder** | Substring search over classes, methods (`Type::Method` aware) and fields with a kind filter; export. |
| 🧮 **InitBase Finder** | Capstone walk of an init function (`0x7800B9C` or `COW.GameFacade::GetLocalPlayerUserID` on MAX v8a): GOT slot → InitBase → deref → StaticClass → field offset. AArch64-oriented. |
| 📐 **Offset Dumper** | Full generic `Offsets.hpp` builder for the loaded target (BASE constants, InitBase chain when derived, one constant per resolved non-literal field offset per type; MAX included) and prints the build summary + SHA-256. |
| 🗂️ **Entities** | Filter metadata type defs, pick a row, inspect its full rebuilt class layout in the lower pane; export. |
| ⚙️ **Settings** | Paths (ELF, metadata, XAPK, IDA export, output), VA base, CR/MR, InitBase RVA, StaticClass, display values, process hints; persists `settings.json`. |
| 🧠 **VM Finder** | Pointer-generic CR/MR scan, module table dump, method-pointer stats, IDA export status / cross-check / MCP pull. |
| 📲 **Emulator** | Scan/attach ADB emulators and devices, show device info, install an APK / XAPK (ABI + density split selection), launch the package, runtime-dump `libil2cpp.so` + `global-metadata.dat` (`auto` / `memory` / `installed`) and optionally run the full static pipeline on the result. Structured errors + hints land in the Emulator Log. |
| ⚡ **Auto Dump** | XAPK import row, output folder, status cards, pipeline buttons and tagged Pipeline Console (default view). |

---

<a id="architecture"></a>

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph Inputs
        B["XAPK / APK / APKS / ZIP"]
        ELF["libil2cpp.so / libunity.so<br/>ELF64 arm64-v8a · ELF32 armeabi-v7a"]
        MD["global-metadata.dat<br/>v23–v31 · ACE marker 0x12724394"]
        MEM["Live process memory"]
    end

    X["core.xapk"] --> ELF
    X --> MD
    M["core.memdump"] --> MEM --> ELF
    M --> MD
    EMO["core.adb + core.emulator<br/>emulator attach · install · runtime dump"] -->|memory or installed splits| ELF
    EMO --> MD
    EMO --> X

    ELF --> E["core.elf<br/>bias-aware Elf reader"]
    MD --> P["core.metadata + core.ace"]
    E --> L["core.layout<br/>pointer-generic field reconstruction"]
    P --> L
    E --> I["core.il2cpp<br/>runtime view: CR/MR, modules, methods, types"]
    L --> I
    F["core.finders<br/>CR/MR discovery · AOB · InitBase · search"] --> I

    I --> D["core.dumpers<br/>dump.cs · script.json · stringliteral.json · il2cpp.h"]
    I --> O["tools/build_offsets.py<br/>full generic Offsets.hpp (all field offsets)"]
    I --> G["app.py<br/>11-tab GUI + worker queue"]
    D --> OUT["outputs_*/"]
    O --> OUT
```

📚 Full module-by-module breakdown, data flows and extension points: [`docs/architecture.md`](docs/architecture.md).

---

<a id="abi"></a>

## 🧬 ABI and metadata support

| ABI | ELF | Pointer size | Metadata | Verified pipeline |
|-----|-----|--------------|----------|-------------------|
| `arm64-v8a` | ELF64 AArch64 (`machine 0xB7`) | 8 bytes | v23–v31 | Static dump, live-process memdump, IDA bridge, runtime capture |
| `armeabi-v7a` | ELF32 ARM (`machine 0x28`) | 4 bytes | v23–v31 | Static dump (Free Fire 1.135.1 v7a verified) |

Also verified: Call of Duty: Mobile 1.0.60 (`libunity.so` + metadata v23; 53,219 type defs, 493,116 methods, 485,895 live) — full static set + full generic `Offsets.hpp` in `outputs_codm/`.

**ABI selector** (header dropdown: `Auto` / `v8a 64-bit` / `v7a 32-bit`):

- 🤖 `Auto` — the engine reads ELF class/machine from the header on load and keeps the current ELF path.
- 🔀 `v8a 64-bit` / `v7a 32-bit` — resolves the sibling extracted ELF beside the current path: `<dest>/arm64-v8a/libil2cpp.so` (alias `arm64/`) or `<dest>/armeabi-v7a/libil2cpp.so` (alias `armeabi/`). If present, the engine switches to it and clears its cache; otherwise the current ELF stays and a warning is logged.
- 📝 Auto-detected ABI, bitness, pointer size, CR/MR and bias are logged on every engine load; the selection persists as `abi` in `settings.json`.

> [!IMPORTANT]
> **ACE metadata** (`core/ace.py`): detects marker `0x12724394`, decodes XOR-0x66 stripes and AES-128-CBC `0x800`-byte chunks on `[0x1000, 0x5000)`, normalizes the header to v29. Needs `cryptography` or `pycryptodome`, auto-installed through `core/deps.py` on first use.

---

<a id="xapk"></a>

## 📦 XAPK / APK import

```powershell
python -m core.xapk info    <archive>               # manifest + split candidates (no extraction)
python -m core.xapk extract <archive> [dest_root]   # extract the pair + SHA-256 report
```

- 📥 Accepts `.xapk`, `.apk`, `.apks` or a plain ZIP. Scans the outer archive and nested `*.apk` splits (materialized one at a time in a temp dir, removed in `finally`; up to 96 splits).
- 🧱 `libil2cpp.so` comes from `lib/<abi>/libil2cpp.so` — **every ABI present is extracted** to `<dest>/<abi>/libil2cpp.so` (`arm64-v8a`, `arm64`, `armeabi-v7a`, `armeabi`), and the preferred ABI (`arm64-v8a` > `arm64` > `armeabi-v7a` > `armeabi`) is also copied to `<dest>/libil2cpp.so`. Native libs usually sit in `config.arm64_v8a.apk` / `config.armeabi_v7a.apk`, not `base.apk`.
- 🗃️ `global-metadata.dat` comes from `assets/bin/Data/Managed/Metadata/global-metadata.dat`, preferring the split whose name contains `base`.
- 🔐 Files are streamed with SHA-256; per-ABI ELF class/machine and metadata magic `0xFAB11BAF` + version are validated (warnings are logged, not fatal).
- 📁 Output: `input/xapk/<package>_<version_name>/` containing `libil2cpp.so`, `<abi>/libil2cpp.so`, `global-metadata.dat`.
- 🖱️ In the GUI, **Import XAPK** runs on the worker lock, logs package/version/build, ABIs, winning split + member for both files, each extracted ABI path + size and any warnings, then updates ELF/metadata paths, clears the engine cache, refreshes cards and saves `xapk_path` + `abi`.

---

<a id="emulator"></a>

## 📲 Emulator attach, install & runtime dump

```powershell
python -m core.emulator programs                                  # installed host launchers (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, AVD, Waydroid)
python -m core.emulator doctor                                    # live host report: adb candidates + launchers + devices
python -m core.emulator devices [--start]                         # list emulators/devices (TCP-probes 32 known endpoints); --start launches one if none found
python -m core.emulator start [--profile LDPlayer] [--emu-exe <exe>] [--args "-avd Pixel_7"] [--boot-wait 90]
python -m core.emulator info   [--serial 127.0.0.1:5555]          # props, profile, ABIs, native bridge, density (auto-starts if no device)
python -m core.emulator install <bundle> [--launch]               # install APK / XAPK / APKM / APKS (auto split selection)
python -m core.emulator launch <package> [--activity .MainActivity]
python -m core.emulator dump [--package <pkg>] [--mode auto|memory|installed] [--out <dir>]
                              [--launch] [--wait 20] [--pipeline] [--va-base 0x0]
python -m core.emulator selftest [--verbose]                      # 33 checks on in-memory fakes, no adb needed
```

Common flags: `--adb <path>` (override auto-detect), `--serial <serial>` (default: first online device). `info` / `install` / `launch` / `dump` auto-start an installed emulator when no device is online — pass `--no-start` to keep the plain `no_device` / `device_not_found` errors; `--emu-exe <exe>` picks the launcher and `--boot-wait <sec>` (default 90) bounds the wait.

**Auto-start the host emulator** (`emulator_programs`, `find_emulator`, `start_emulator`, `ensure_device`, `EmulatorSession.attach(auto_start=True)`): when no device is online the dumper scans the host for installed launchers — LDPlayer (`dnplayer.exe`), BlueStacks (`HD-Player.exe`), MuMu (`MuMuPlayer.exe` / `NemuPlayer.exe`), Nox (`Nox.exe`), MEmu (`memuc.exe start -n <vm>` for each VM from `memuc listvms`, falling back to `MEmu.exe`), Genymotion (`genymotion.exe` / `player.exe`), Android AVD (`emulator.exe -avd <name>` for each `*.ini` under the AVD home) and Waydroid (`waydroid session start` from PATH) — under `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%LOCALAPPDATA%` and the `C:`/`D:`/`E:` roots (plus `ANDROID_HOME`/`ANDROID_SDK_ROOT` and PATH on every OS). The chosen launcher is spawned detached, then `adb devices` + profile-scoped TCP probes are polled until the device is online. Hand-off launchers (`memuc.exe`) exit immediately while the backend VM boots, so their early exit is ignored and the wait runs to `--boot-wait`; other launchers get an 8 s grace after exiting, and only fail once no matching device (any state, including `offline`) has been visible for that window. Failures stay structured: `emulator_not_installed` (nothing installed / explicit exe missing — logged with a hint, then the regular `no_device` / `device_not_found` error), `emulator_start_failed` (launcher exited and no device appeared after the grace), `emulator_timeout` (still booting after `--boot-wait`). `emulator_exe` in settings (or `--emu-exe` / `--profile`) overrides auto-detection.

**Profiles and discovery** (`core/emulator.py`, `core/adb.py`): 32 deduped endpoints across LDPlayer (8: `5555+2n`), BlueStacks (6: `5555+10n`), MuMu (7: `7555`, `16384+32n`), Nox (5: `62001`, `62025–62028`), MEmu (5: `21503+10n`), Genymotion (2: `192.168.56.101/102:5555`) and Waydroid (1: `192.168.240.112:5555`); AVD serials `emulator-5554/5556/5558` come straight from `adb devices -l`. Discovery lists `adb devices -l` first, then TCP-prechecks each known port (0.2 s) before calling `adb connect` (never blind-connects dead ports), and tags every row with its profile + a state hint (`offline` → wait/scan again, `unauthorized` → accept the USB-debugging prompt, …). `adb` is located from PATH, `ADB_PATH`, `ANDROID_HOME`/`ANDROID_SDK_ROOT`, `%LOCALAPPDATA%\Android\Sdk\platform-tools` and common LDPlayer / BlueStacks / MuMu / Nox / MEmu folders; `adb_path` overrides.

**Install** (`install_bundle`): reads the bundle manifest without extracting the whole archive — `.xapk` (`manifest.json` or base APK `AndroidManifest.xml`), `.apkm` (`info.json`), `.apks` (split naming), plain `.apk` — and selects splits with `select_splits()`:

- `base` + other non-config splits first, then the ABI split matching the device `abilist` (all ARM ABIs when a native bridge such as `libndk_translation.so` is active, otherwise `no_matching_abi` with an ARM-translation hint), then any `anydpi`/`nodpi` density split plus the bucket nearest the device `ro.sf.lcd_density` (tie → larger bucket).
- `adb install-multiple -r -d`; on `INSTALL_FAILED_TEST_ONLY` it retries once with `-t`. Every `INSTALL_FAILED_*` code maps to a hint (`INSTALL_FAILED_INSUFFICIENT_STORAGE`, `INSTALL_FAILED_VERSION_DOWNGRADE`, `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, …). Package/version come back from the manifest and prefill the Package field.

**Runtime dump** (`dump_runtime`):

| Mode | How | Needs |
|------|-----|-------|
| `memory` | root (`adb root` or `su -c`) → `/proc/<pid>/maps` + `/proc/<pid>/mem` via `adb exec-out dd` → flat patched ELF (`libil2cpp_(0xBASE).so`, ELF32 + ELF64) + metadata (`global-metadata_v<ver>_(0xBASE).dat`) | rootable emulator (LDPlayer, MEmu, Nox, Genymotion, AVD userdebug) |
| `installed` | `pm path <pkg>` → pull all installed splits into a temp XAPK → `core.xapk.extract()` → `libil2cpp.so` + `global-metadata.dat` | no root; the app must be installed |
| `auto` | try `memory`, fall back to `installed` on root/memory failure | either |

`--launch` starts the package (monkey) and `--wait` seconds are allowed before the memory scan; `--pipeline` (GUI: **⚡ Runtime Dump + Full Pipeline**) runs `run_static_pipeline()` on the dumped pair — `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h` and the full generic `Offsets.hpp`.

**Structured errors**: `AdbError` and `EmulatorError` carry `message`, `hint` and a machine-readable `code` — `adb_missing`, `no_device`, `device_not_found`, `device_offline`, `emulator_not_installed`, `emulator_start_failed`, `emulator_timeout`, `root_denied`, `bundle_missing`, `bad_bundle`, `bad_apk`, `no_matching_abi`, `no_package`, `not_installed`, `not_running`, `no_image`, `no_metadata`, `launch_failed`, `bad_mode`, plus raw `INSTALL_FAILED_*` codes. The GUI Emulator tab logs `[!] <job> failed: <message>` + `    hint: <hint>` into its own console and sets the status to `<job> failed — <code>`; no traceback is shown. The worker catches only these three error classes; unexpected bugs still reach the generic error path.

**GUI Emulator tab**: device combo + **Scan Emulators** / **Device Info** / **Start Emulator**, dump mode (`auto` / `memory` / `installed`), package field + **Launch App**, APK/XAPK row + **Install Bundle**, **Runtime Dump** and **⚡ Runtime Dump + Full Pipeline**, **Launch before dump** checkbox, and the Emulator Log. **Scan Emulators** auto-starts an installed emulator when no online device is found (the `emulator_not_installed` hint is logged and the scan still lists whatever adb reports); **Device Info**, **Install Bundle**, **Launch App** and the runtime dumps auto-start too. The optional **Emulator executable** setting (`emulator_exe`) points at a specific launcher. A runtime dump updates the ELF/metadata paths, clears the engine cache and refreshes the Auto Dump cards so the next scan loads the dumped pair.

---

<a id="autodump"></a>

## ⚡ Auto Dump pipeline

The **Auto Dump** tab is the default view. Its offline mirror reads the configured `libil2cpp.so` + `global-metadata.dat` and produces the same static outputs as `tools/gen_static.py`.

```mermaid
flowchart LR
    A["📂 libil2cpp.so + global-metadata.dat"] --> S1["1️⃣ Dump .so"]
    A --> S2["2️⃣ Dump Metadata"]
    S1 --> S3["3️⃣ Generate dump.cs"]
    S2 --> S3
    S3 --> O["📄 dump.cs · script.json · stringliteral.json · il2cpp.h · Offsets.hpp"]
```

| Step | Action | Produces |
|------|--------|----------|
| 1 | **Dump .so** | copies the ELF → `<out>/libil2cpp_(0x<VA_BASE>).so` |
| 2 | **Dump Metadata** | copies the metadata → `<out>/global-metadata_v<ver>_(0x<VA_BASE>).dat` |
| 3 | **Generate dump.cs** | `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h`, full generic `Offsets.hpp` (every target) |
| ⚡ | **Full Auto Pipeline** | steps 1 → 2 → 3 in one locked worker; status cards flip to `Metadata ✓ Dumped` / `Status ✓ Pipeline Complete` |

> [!NOTE]
> `Offsets.hpp` is built for every target — the MAX 2.135.1 v8a reference pair included — as a full generic metadata-driven header: BASE constants, InitBase chain when derived, one constant per resolved non-literal field offset grouped per type (literal/const fields carry no offset). The Status card completes on the four core files; the Metadata card detects any `global-metadata_v*.dat` in the output folder.

---

<a id="outputs"></a>

## 🔒 Locked reference outputs

### 🔥 Free Fire MAX 2.135.1 — `arm64-v8a` (`outputs_v8a/`)

Inputs: `libil2cpp.so` ELF64 AArch64 **182,689,016 B** + `global-metadata.dat` v31 **46,240,156 B** (45,107 type defs, 349,230 methods, 330,882 fields, 49 images).

| File | Bytes | SHA-256 | Contents |
|------|------:|---------|----------|
| `dump.cs` | 60,454,006 | `fdea2b0b852d275452663e745464070689405d209615aad1440a20634862062d` | 49 images, 45,107 types, 330,882 fields, 349,230 methods (341,437 with RVA) |
| `script.json` | 88,054,769 | `7b27bd02a0fd36ff389297d2ef44aef57b9be6cd50c756afac48863cda7e19a5` | 341,437 `ScriptMethod` entries |
| `stringliteral.json` | 5,524,991 | `a82c58acf4b4d71c87a3f03f4d6fdd338f91461ec0e6e387232c11249c116184` | 52,347 string literals |
| `il2cpp.h` | 522 | `812b84854c37b789a6b62edff9af77cbd029fddcfd59a3c98b3196bda851c0d0` | BOM + CRLF canonical header |
| `Offsets.hpp` | 30,422,272 | `4b27d143aded6612820d530a2c9f6d73a952267bcdf7264d19da6c57b656e3cd` | 40,714 type blocks, 264,978 field constants + 12 BASE constants, 346,433 CRLF lines, 0 skipped, 0 `?` |
| `global-metadata_v31_(0xA80AC000).dat` | 46,240,156 | `c7aa3a2fb8fe866e9ca04a473cf2fb08ffeb06f9fb0e40d9be03c2fc492c9fb0` | metadata copy |
| `libil2cpp_(0xA80AC000).so` | 182,689,016 | `aa4e4fee087416c7ced444c169892bb90a8ecfa35db661b36af8f1d20c245c2f` | dumped `.so` copy |

`Offsets.hpp` specifics: lines 1–2 carry the Phantom Dumper header (`// Auto-generated by Phantom Dumper - Free Fire MAX 2.135.1 (v8a / 64-bit)` / `// Source: Phantom Dumper Native IL2CPP Dumper (libil2cpp.so + global-metadata v31)`), followed by the 5-line `// Conventions:` block (class fields = object-pointer offset incl. header; struct/enum fields = value-type start, no header; static fields = static storage block; `Il2Cpp`/`UnityCpp` = runtime ASLR bases). The `BASE` block carries 12 constants (`CodeRegistration = 0xA2BAD60`, `MetadataRegistration = 0xA4397F0`, `TypesTable = 0xA4AED20`, `TypeCount = 0x19CEB`, `FieldOffsetsTable = 0xA73F4B8`, `InitBase = 0xAAD4360`, `InitBaseGOT = 0xA59CF10`, `StaticClass = 0xB8`, `InitField = 0x58`, `InitFlag = 0xE0`); every resolved non-literal field follows as `static constexpr uintptr_t <Type>_<Field> = 0x...;  // <fieldtype> (instance|static)` across 40,714 type blocks. Value-type (struct/enum) instance fields are struct-relative (`UnityEngine_Vector3_x = 0x0`, `y = 0x4`, `z = 0x8`; enum `_value = 0x0`); class instance fields keep the Il2CppObject header included. Literal/const fields carry no runtime offset and are skipped.

### 🎮 Garena Free Fire 1.135.1 — dual ABI (`outputs_ffn_v8a/`, `outputs_ffn_v7a/`)

Inputs: `arm64-v8a/libil2cpp.so` 181,345,528 B, `armeabi-v7a/libil2cpp.so` 173,792,784 B, decoded `global-metadata.dat` v29 45,771,520 B (44,769 type defs, 345,320 methods, 49 images). Both ABIs ran through the same engine with `va_base = 0`; 337,568 of 345,320 methods are live on both, 328,907 fields, 52,174 string literals.

| Output | `dump.cs` SHA-256 | `script.json` SHA-256 | `stringliteral.json` SHA-256 |
|--------|-------------------|------------------------|------------------------------|
| `outputs_ffn_v8a/` | `6b2bfcbf67c4d6cd7fbd014e71a36c8974a39e00d3293f5167cb683ff3b0eddb` | `2c7e2f4e17ad386782e6724848365bae0c4d1d267e6f54fff39e6bada84297f8` | `cbeeda8099197ceca1d6e0e7fcfb4eda2c24abd7cf558ab1ac262fd639d2338b` |
| `outputs_ffn_v7a/` | `a5c3d0244668b4ac2609a24a5a493cd03b049a8e2d404f7165fce7e09bf35add` | `a06180bcfb985507e7c049dd1a63cadd79e1dcb8c1f0d3ed51a8125afccde2bf` | `cbeeda8099197ceca1d6e0e7fcfb4eda2c24abd7cf558ab1ac262fd639d2338b` |

Both sets also carry `il2cpp.h` (`812b8485…c0d0`), `global-metadata_v29_(0x0).dat` (`53a6fd99…8379f`), the copied `.so` (`e7829e3d…9ad5b` v8a / `d9911cf1…47ab` v7a), and full generic `Offsets.hpp` headers (40,418 type blocks, 263,910 field constants + 12 BASE constants, 0 skipped, 0 `?`; 30,300,947 B v8a / 30,231,841 B v7a; struct-relative value-type offsets + `// Conventions:` block).

### 🎯 Call of Duty: Mobile 1.0.60 — `arm64-v8a` (`outputs_codm/`)

Inputs: `libunity.so` 274,610,392 B + `global-metadata.dat` v23 63,951,972 B (53,219 type defs, 364,615 fields, 493,116 methods / 485,895 live, 66,721 string literals). Full static set plus full generic `Offsets.hpp`: 44,820 type blocks, 299,804 field constants + 17 BASE constants (metadataUsages descriptor InitBase chain, `InitBase = 0x10495DD0`), 0 skipped, 0 `?`, 35,190,658 B, SHA-256 `966142d5c2d525be28558218b43dd89be67c1966a8f9c531aea5e5759f33830e`.

### 📍 Registration coordinates (auto-discovery anchors)

| Target | `Il2CppCodeRegistration` | `Il2CppMetadataRegistration` | Notes |
|--------|-------------------------|------------------------------|-------|
| MAX 2.135.1 v8a | `0xA2BAD60` — `codeGenModulesCount` @ `+0x78` (49), `codeGenModules` @ `+0x80` (`0xA7EF7E8`) | `0xA4397F0` — `typesCount` @ `+0x30` (105,707) | 49/49 valid modules, 39/49 name matches, 10/10 typedef round-trip |
| FFN 1.135.1 v8a | `0xA184A60` — modules ptr `0xA6B1718`, 49 modules | `0xA3005D8` | 32/49 name matches, load 1.94 s, 337,568 live methods |
| FFN 1.135.1 v7a | `0x9FF27E0` — modules ptr `0xA28A2C8`, 49 modules | `0xA0B06D4` — types 105,005 | ptr 4, load 2.71 s, 337,568 live methods |

---

<a id="runtime"></a>

## 🛰️ Runtime capture packages

Small archival evidence packages captured live from running games with Frida 16.7.19 attach (no spawn gating, no Interceptor hooks; reads `/proc/self/maps` and native pointers only). Each folder holds `runtime_offsets.json`, `raw_live_attach.json` and `RUNTIME_OFFSETS.md`.

| Folder | Target | Package | Highlights |
|--------|--------|---------|------------|
| `runtime_codm_1.0.60/` | Call of Duty: Mobile 1.0.60 | `com.activision.callofduty.shooter` (pid 19547) | Runtime lives inside `libunity.so` (274,610,392 B); metadata v23 (63,951,972 B); `PushManager.get_LocalPlayerDS` → `LocalPlayerDataStore` chain; custom `Il2CppClass` layout (`0x434F446D` magic) |
| `runtime_ffmax_2.136.1/` | Free Fire MAX 2.136.1 | `com.dts.freefiremax` (pid 4284) | `libil2cpp.so` 185,141,488 B; `GetLocalPlayerUserID` RVA `0x77FBD98`, GOT `0xA598298`, InitBase `0xAACF380`, live UID `19447698107` |
| `runtime_ffn_1.135.1/` | Garena Free Fire 1.135.1 | `com.dts.freefireth` (pid 7830) | `libil2cpp.so` 181,345,528 B; `GetLocalPlayerUserID` RVA `0x73FEC6C`, GOT `0xA461E38`, InitBase `0xA98DF40` |

📚 Coordinates, field tables, hashes and capture caveats: [`docs/runtime-capture.md`](docs/runtime-capture.md).

**Runtime offset derivation CLI (`tools/derive_runtime.py`).** Re-derives the same
coordinates from a static `<libil2cpp|libunity>.so` + metadata pair (`--offline`),
from a running app over ADB (`--pid` after reaching the title/lobby screen, with
`--pull-static` to pull the on-device ELF as the structural static pair), or from
a saved `outputs_runtime/<slug>/dumps/` replay (`--reuse-dump`). Writes
`outputs_runtime/<slug>/runtime_derived.json` (`phantom-dumper/runtime-derived/v1`)
and `RUNTIME_OFFSETS.md`; live/reuse runs also keep `dumps/` (`dump_meta.json`,
`maps.json`, `heap_pages.json`, dumped flat image + metadata), and `--pull-static`
keeps `static/`. Exit status is non-zero when the reference cross-check reports
mismatches. The `outputs_runtime/` tree is gitignored (`/outputs_*/`). See
[`docs/usage.md`](docs/usage.md#runtime-derive) and
[`docs/verification.md`](docs/verification.md#runtime-derive-verification).

---

<a id="memdump"></a>

## 🧲 Live attach (`core.memdump`)

```powershell
python -m core.memdump processes            # list candidate emulator/game processes
python -m core.memdump dump <pid> <outdir>  # attach + dump image and metadata
python -m core.memdump selftest             # file-backed replay of the same path (MAX pair)
```

`dump` attaches with `ReadProcessMemory`, finds the mapped ELF64 image via the module list then a 1 MiB-step VMA scan, scans for the metadata header (`af 1b b1 fa`), and writes a flat patched image `libil2cpp_(0xBASE).so` (`p_offset = p_vaddr`, `p_filesz = p_memsz`, zeroed section header table) plus `global-metadata_v<ver>_(0xBASE).dat`. The dumped `.so` loads back through the same bias-aware `Elf` engine. Default process hints: `HD-Player.exe, LdVBoxHeadless.exe, dnplayer.exe, Nox.exe, NemuHeadless.exe, MEmuHeadless.exe, BlueStacks, HD-Player, Free Fire, FreeFire`. This path is Windows + ELF64/AArch64-oriented.

---

<a id="ida"></a>

## 🔬 IDA Pro bridge

Inside IDA Pro 9.x, after auto-analysis of `libil2cpp.so`: **File → Script file…** → `tools/ida_export.py`. It writes `ida/ida_export.json`, `ida/functions.tsv` and `ida/ida_export.txt` next to the repo root (probe qwords, disassembly, calls, xrefs and pseudocode for `COW.GameFacade::GetLocalPlayerUserID` @ `0x7800B9C` and `CurrentLocalPlayerID` @ `0x780220C`; MAX v8a probe addresses).

**VM Finder** buttons: **IDA Export Status**, **IDA Cross-check** (qword/byte comparison + target RVA match + InitBase chain tokens; IDA's un-relocated zero slots are reported `ida_zero`, IDA's `0xFF` fill in the NOBITS tail is `ida_uninit` — neither is a hard mismatch), **Pull IDA Export (MCP)** (runs `python tools/ida_http.py` as a subprocess against the local `ida-mcp` HTTP endpoint).

```powershell
python -m core.ida_bridge status | summary | pull [timeout] | crosscheck
```

Latest crosscheck for MAX (`ida/ida_export.json`, 285,703 functions): `matches 6 | mismatches 0 | ida_zero 0 | ida_uninit 2`.

---

<a id="cli"></a>

## 💻 CLI cheatsheet

| Command | Purpose |
|---------|---------|
| `python app.py` | Launch the GUI |
| `python app.py --selftest` | 51-check GUI + worker smoke test (restores `settings.json` byte-for-byte) |
| `python tools/gen_static.py [so] [md] [outdir] [va_base] [label]` | Full static pipeline for any pair (default `input/` → `outputs_v8a/`), including full generic `Offsets.hpp` |
| `python tools/build_offsets.py` | Rebuild the full generic MAX `outputs_v8a/Offsets.hpp` (all field offsets) |
| `python tools/verify_offsets.py [path]` | Structural + locked size/counts/SHA-256 verifier for `outputs_v8a/Offsets.hpp` (`errors=0`); optional path verifies any generated generic header |
| `python tools/verify_output.py` | Structural checks on `outputs_v8a/dump.cs` |
| `python tools/verify_json.py` | Schema + cross-file checks for `script.json` / `stringliteral.json` |
| `python tools/probe.py` | CR/MR discovery probe on `input/` |
| `python -m core.xapk info <archive>` / `extract <archive> [dest]` | Inspect / extract an XAPK, APK, APKS or ZIP |
| `python -m core.memdump processes` / `dump <pid> <outdir>` / `selftest` | Live attach and file-backed replay |
| `python -m core.emulator programs` / `doctor` / `start` / `devices` / `info` / `install <bundle>` / `launch <pkg>` / `dump` / `selftest` | Installed launchers, live host report, emulator auto-start, attach, APK/XAPK install, runtime dump (memory or installed splits), 33-check selftest |
| `python tools/derive_runtime.py --target {ffmax,ffn,codm,all} [--offline / --pid PID [--pull-static] / --reuse-dump]` | Runtime offset derivation + reference cross-check; writes `outputs_runtime/<slug>/runtime_derived.json` + `RUNTIME_OFFSETS.md` |
| `python -m core.ida_bridge status` / `summary` / `pull` / `crosscheck` | IDA export bridge |
| `python tools/ida_export.py` (inside IDA) | Export functions/probes/pseudocode to `ida/` |
| `python tools/ida_http.py` | Minimal Streamable-HTTP MCP client used by the pull path |
| `python -m unittest discover -s tests -v` | 50 offline unit tests |

---

<a id="verification"></a>

## ✅ Verification

| Gate | Result (2026-12-21) |
|------|------------------------------|
| `python app.py --selftest` | **PASS — 51 checks** (tabs, header, cards, ABI switching, synthetic dual-ABI XAPK import, AOB, InitBase derive, Emulator tab widgets, missing-adb error hint without traceback, install-without-bundle clean error, Start Emulator missing-exe error hint + start UI render, settings restored) |
| `python -m unittest discover -s tests -v` | **50 tests OK** (template lock, 401 labels, offsets build hash, row semantics, generic `Offsets.hpp` builder incl. struct-relative value-type offsets + conventions block, `build_for()` generic path on the reference target, v23 stock/compact parser, field-offset precedence, IDA manifest, AOB parser/scanner, XAPK dual-ABI extraction, broken archive, deps bootstrap, emulator endpoints/discovery/attach errors/root modes/maps/ABI+splits/AXML/install/launch/runtime dump/ELF32 memdump, host launcher discovery + spawn/wait/error paths + attach auto-start, MEmu `memuc` VM list + hand-off wait, metadata zero-magic header + patch, duplicate `r--p` mmap rejection, bulk-read fast path + fallback, settings example ↔ defaults, repo hygiene) |
| `python -m core.emulator selftest` | **33/33 checks passed** (endpoint table, discovery + connect, attach + info + root, install + launch, runtime dump memory ELF32, duplicate `r--p` mmap rejection + zero-magic `/dev/zero` metadata + bulk reads, bulk-read failure → direct `dd` fallback, auto→installed ELF64 fallback, structured install failure, launcher find/start/not-installed/missing-exe/early-exit/timeout, ensure_device, attach auto-start + no-install fallback, `memuc listvms` parse, hand-off wait past grace) |
| `python tools/derive_runtime.py --target all --offline --out <tmp>` | Offline static-pair derivation: FFN `same_build=True, all_match=True` (425 checked / 55 skipped); CODM `same_build=True, all_match=True` (694 checked / 191 skipped); FFMAX repo `input/` pair is a different build (expected `same_build=False`, 88 mismatches) |
| `python tools/derive_runtime.py --target ffn --pid 3430 --settle 240` / `--target ffmax --pid 17872 --pull-static --settle 240` | Live capture + structural pair cross-check: FFN `mode=live, same_build=True, all_match=True` (427/53/0); FFMAX `mode=live, same_build=True, all_match=True` (364/52/0) |
| `python tools/derive_runtime.py --target ffn --reuse-dump` / `--target ffmax --reuse-dump` | Saved-dump replay without a device: both `mode=reuse-dump, same_build=True, all_match=True` (427/53/0 and 364/52/0) |
| `python -m core.emulator doctor` | Live host report: adb candidates, installed emulator launchers, devices (no fakes) |
| `python tools/verify_offsets.py` | `bytes=30422272 lines=346433 CRLF=346433 types=40714 fields=264978 base=12 question=0`, `initbase=0xAAD4360`, `errors=0` |
| `python tools/verify_json.py` | `script.json` 341,437 entries; address multiset matches `dump.cs` RVAs; `VA = RVA + 0xA80AC000`; RVA→offset mapping clean |
| `python tools/verify_json.py outputs_codm input_codm/arm64-v8a/libunity.so` | CODM v23 schema + cross-file clean (485,895 addresses match, 66,721 literals, 0 bad entries) |
| `python -m core.ida_bridge crosscheck` | `matches 6 \| mismatches 0 \| ida_zero 0 \| ida_uninit 2` |
| CI (`.github/workflows/ci.yml`) | Windows + Ubuntu × Python 3.11 + 3.12: byte-compile + unit tests |
| CodeQL (`.github/workflows/codeql.yml`) | Python, `security-extended`, on push / PR / weekly |

📚 Full test matrix, unit-test names, locked hashes and reproduction steps: [`docs/verification.md`](docs/verification.md).

---

<a id="layout"></a>

## 🗂️ Repository layout

<details>
<summary><b>📁 Click to expand the full tree</b></summary>

```text
phantom-dumper/
├── app.py                    11-tab tkinter GUI, engine worker queue, --selftest
├── run.bat                   repo-relative launcher
├── requirements.txt          capstone==5.0.7 (auto-installed; optional ACE backends in comments)
├── settings.example.json     portable, relative-path settings template
├── core/
│   ├── elf.py                bias-aware ELF32/ELF64 reader (segments, relocations, PT_LOAD overlap)
│   ├── metadata.py           global-metadata.dat v23–v31 parser
│   ├── ace.py                ACE marker 0x12724394 decoder (XOR-0x66 + AES-128-CBC)
│   ├── deps.py               runtime dependency bootstrap (pip auto-install on first use)
│   ├── layout.py             pointer-generic field-offset / instance-size reconstruction
│   ├── il2cpp.py             runtime view: CR/MR, modules, method pointers, types, fields
│   ├── dumpers.py            dump.cs, script.json, stringliteral.json, il2cpp.h, copies
│   ├── finders.py            AOB parser/scanner, InitBase walk, CR/MR discovery, search, knock, class layout
│   ├── memdump.py            Windows live-process dumper (ELF64 + ELF32) + file-backed FileMemory + selftest
│   ├── adb.py                ADB executable discovery, devices/connect/shell/exec-out/install wrapper, install failure hints
│   ├── emulator.py           emulator profiles + discovery, host launcher (programs/start/wait/ensure), AXML/manifest parsing, split selection, AdbProcessMemory, EmulatorSession, install/launch/runtime dump, selftest, CLI
│   ├── ida_bridge.py         IDA export loader, cross-check, MCP pull
│   └── xapk.py               XAPK / APK / APKS / ZIP importer (dual-ABI)
├── tools/
│   ├── build_offsets.py      full generic Offsets.hpp builder for every target (legacy template rewrite)
│   ├── labels.py             canonical template label parser
│   ├── gen_static.py         full static pipeline CLI
│   ├── derive_runtime.py     runtime offset derivation CLI (offline static pair / live ADB capture / saved-dump replay)
│   ├── probe.py              CR/MR discovery probe
│   ├── verify_offsets.py     Offsets.hpp structural + locked size/counts/SHA-256 verifier
│   ├── verify_output.py      dump.cs structural verifier
│   ├── verify_json.py        script.json / stringliteral.json verifier
│   ├── ida_export.py         IDAPython export script
│   ├── ida_http.py           Streamable-HTTP MCP client
│   ├── templates/Offsets.hpp locked 47,736 B canonical template (401 labels, CRLF; legacy unit-test fixture)
│   └── ref/                  vendored Perfare/Il2CppDumper C# references (MIT) + LICENSE
├── tests/test_repo.py        50 offline unit tests (no large inputs)
├── ida/                      ida_export.json + ida_export.txt (tracked); functions.tsv (ignored)
├── runtime_codm_1.0.60/      CODM live capture package
├── runtime_ffmax_2.136.1/    FFMAX 2.136.1 live capture package
├── runtime_ffn_1.135.1/      Free Fire 1.135.1 live capture package
├── docs/                     architecture, usage, verification, runtime-capture, faq + assets
├── .github/                  CI + CodeQL workflows, issue/PR templates, Dependabot
└── input*/ · outputs_*/      local only — gitignored (target binaries + generated dumps)
```

</details>

Ignored locally: `/input/`, `/input_ff/`, `/input_codm/`, `/outputs_*/`, `/ida/functions.tsv`, `/ida/ida_export_error.txt`, `/ida_backup/`, `/settings.json`, `/tools/ida_http.session.json`, `__pycache__/`, `*.pyc`.

---

<a id="settings"></a>

## ⚙️ Settings

<details>
<summary><b>🔧 Click to expand the settings reference</b></summary>

`settings.json` is written by the Settings tab and by a successful XAPK import; `settings.example.json` ships the portable defaults (relative paths resolved against the repo root). Unknown `mode` falls back to `Universal IL2CPP (auto)`, unknown `abi` to `Auto`; saving clears the engine cache so the next scan reloads the new pair.

| Key | Default (example) | Meaning |
|-----|-------------------|---------|
| `elf_path` | `input/libil2cpp.so` | Target ELF (v8a/v7a) |
| `md_path` | `input/global-metadata.dat` | Metadata file |
| `out_dir` | `outputs_v8a` | Output folder for Auto Dump |
| `va_base` | `0xA80AC000` | Display VA base (added to RVA in outputs) |
| `cr` | `0xA2BAD60` | `Il2CppCodeRegistration` RVA (MAX v8a) |
| `mr` | `0xA4397F0` | `Il2CppMetadataRegistration` RVA (MAX v8a) |
| `initbase_rva` | `0x7800B9C` | `COW.GameFacade::GetLocalPlayerUserID` RVA |
| `static_class` | `0xB8` | `Il2CppClass.static_fields` offset |
| `initbase` | `0xAAD4360` | InitBase global RVA |
| `cr3` | `0x9FFA9000` | Header display readout |
| `process_hints` | emulator/game process names | Attach candidates for memdump |
| `ida_export` | `ida/ida_export.json` | IDA export path |
| `xapk_path` | `""` | Last imported bundle |
| `adb_path` | `""` | ADB executable override (empty → auto-detect PATH / SDK / emulator folders) |
| `emulator_exe` | `""` | Emulator launcher override for auto-start (empty → detect LDPlayer / BlueStacks / MuMu / Nox / MEmu / Genymotion / AVD / Waydroid) |
| `emulator_serial` | `""` | Last selected emulator serial (e.g. `127.0.0.1:5555`) |
| `emulator_package` | `""` | Package installed/launched/dumped on the emulator |
| `mode` | `Universal IL2CPP (auto)` | `Universal IL2CPP (auto)` / `Custom ELF pair` |
| `abi` | `Auto` | `Auto` / `v8a 64-bit` / `v7a 32-bit` |

19 keys total; `elf_path`, `md_path`, `out_dir`, `ida_export`, `xapk_path`, `adb_path` and `emulator_exe` may be relative to the repo root.

</details>

---

<a id="docs"></a>

## 📚 Documentation

| Document | What is inside |
|----------|----------------|
| [`docs/architecture.md`](docs/architecture.md) | Engine internals, module map, registration discovery, data flows, extension points |
| [`docs/usage.md`](docs/usage.md) | Install, GUI tour, XAPK import, emulator attach/install/runtime dump, ABI selector, live attach, IDA workflow, CLI reference, troubleshooting |
| [`docs/verification.md`](docs/verification.md) | Selftest / unit-test inventory, locked hashes, verifier outputs, CI/CodeQL, baseline reproduction |
| [`docs/runtime-capture.md`](docs/runtime-capture.md) | Frida attach method, per-package offsets, field tables, hashes, caveats |
| [`docs/faq.md`](docs/faq.md) | Common questions: missing large files, Python/capstone, ACE, Offsets.hpp scope, mojibake notes |
| [`tools/README.md`](tools/README.md) | Tool-by-tool CLI reference |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history (v1.0.0 — 2026-12-20) |

---

<a id="contributing"></a>

## 🤝 Contributing, security, license

- 🛠️ **Contributing** — see [`CONTRIBUTING.md`](CONTRIBUTING.md): setup, testing gates, style, PR checklist.
- 🔐 **Security** — see [`SECURITY.md`](SECURITY.md): report tool vulnerabilities privately via GitHub Security Advisories.
- 💬 **Support** — see [`SUPPORT.md`](SUPPORT.md).
- 🌱 **Community** — [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1).
- ⚖️ **License** — [MIT](LICENSE) © 2026 hv-toolkit. Vendored reference sources in `tools/ref/` are MIT © 2016 Perfare ([`tools/ref/LICENSE`](tools/ref/LICENSE)).

---

<a id="acknowledgements"></a>

## 🙏 Acknowledgements

- 🧱 **Steph Wolf Dumper / Il2CppDumpOut** — the canonical `Offsets.hpp` layout that `tools/templates/Offsets.hpp` (47,736 B, 401 labels) is derived from; the template stays as a locked legacy unit-test fixture whose legacy rewrite uses the Phantom Dumper credit.
- 🐉 **[Perfare/Il2CppDumper](https://github.com/Perfare/Il2CppDumper)** — format references vendored read-only in `tools/ref/` (upstream tree commit `4741d46ba9cd6159c5d853eb9d6fc48b4bfa2b1a`).
- 🔧 **[Capstone](https://www.capstone-engine.org/)** — disassembly engine for InitBase and VM Finder.

---

<a id="support"></a>

## ⭐ Show your support

If Phantom Dumper saves you time, drop a star — it helps other reversers find it.

[![Star this repo](https://img.shields.io/badge/Star%20this%20repo-7c3aed?style=for-the-badge&logo=github&logoColor=white)](https://github.com/hv-toolkit/phantom-dumper/stargazers)
[![Report a bug](https://img.shields.io/badge/Report%20a%20bug-f59e0b?style=for-the-badge&logo=github&logoColor=white)](https://github.com/hv-toolkit/phantom-dumper/issues/new/choose)
[![Read the docs](https://img.shields.io/badge/Read%20the%20docs-60a5fa?style=for-the-badge&logo=readthedocs&logoColor=white)](docs/usage.md)

---

<div align="center">

Phantom Dumper is an independent implementation for analyzing IL2CPP binaries you are authorized to work with. It is not affiliated with Garena, Activision, Unity Technologies, or Hex-Rays.

**[⬆️ Back to top](#phantom-dumper)**

</div>
