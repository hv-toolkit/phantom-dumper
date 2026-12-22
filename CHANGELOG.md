# Changelog

All notable changes to Phantom Dumper are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-22

### Added

- **Runtime offset derivation (`tools/derive_runtime.py`)**: derives runtime
  coordinates for Free Fire MAX 2.136.1, Free Fire 1.135.1 and CODM 1.0.60 from
  a structural static pair (`--offline`), a live ADB attach + image/metadata dump
  (default; `--pid`, `--launch`, `--pull-static`, `--static-so`/`--static-md`,
  `--no-static`), or a saved `outputs_runtime/<slug>/dumps/` replay
  (`--reuse-dump`). Writes gitignored `outputs_runtime/<slug>/runtime_derived.json`
  (`phantom-dumper/runtime-derived/v1`) + `RUNTIME_OFFSETS.md`, dumps under
  `dumps/` (`dump_meta.json`, `maps.json`, `heap_pages.json`, flat
  `<libil2cpp|libunity>_(0xBASE).so`, `global-metadata_v<ver>_(0xBASE).dat`),
  and cross-checks `runtime_offsets` against the tracked `runtime_*/` captures.
  Live readiness gates wait for the verified target ELF + metadata, then for
  classic builds the resolved `InitBase` `GameFacade` class, guard byte, GOT slot
  and method-pointer slot; for CODM the title-screen usage slot
  `base+0x10495DD0` (else clear error, no dump written).
  - `core/emulator.py`: `AdbProcessMemory` bulk reads ≥1 MiB via on-device
    `dd` + `gzip -1` + `adb pull` with direct-`dd` fallback; metadata fd-size
    probe and mapping-aware metadata scan; duplicate `r--p` mmap rejection and
    zero-magic metadata patching (selftest now 33 checks).
  - `core/memdump.py`: writable `PT_LOAD` overlap image verification, lenient
    zero-magic metadata header probe + patch-on-dump, soname-derived dump names
    (`libunity_(0xBASE).so`), metadata-start scan with expected size.
  - `core/finders.py`: normalize relocated usages pointers when deriving the
    v23 descriptor chain from a dumped memory image.
  - Verified 2026-12-21 on MEmu Android 9 (`127.0.0.1:21503`): FFN live
    `all_match=True` 427/53/0, FFMAX live (`--pull-static`) `all_match=True`
    364/52/0, both reuse-dump replays identical; offline all targets pass FFN
    425/55/0 + CODM 694/191/0 and report FFMAX's expected 2.135.1-vs-2.136.1
    build diff (88 RO mismatches). CODM live capture is blocked on that host by
    the game's unauthorized-emulator attention popup (`15035`); offline CODM
    structural cross-check is complete.
- **Runtime dependency auto-install (`core/deps.py`)**: `app.py` and
  `tools/gen_static.py` call `deps.bootstrap()` on startup, and
  `core/finders.py` / `core/ace.py` call `deps.ensure()` on first use; missing
  `capstone==5.0.9`, `cryptography>=42` or `pycryptodome>=3.20` are
  pip-installed automatically (hidden console on Windows, `ensurepip` fallback,
  optional `log` callback). If pip is unavailable the dump still ships and
  InitBase reports `not derived`; `ensure`/`bootstrap` raise/report the pip
  error instead of crashing. Verified in an empty venv: both packages installed
  and imported on first `bootstrap()`; unit tests cover the auto-install and
  pip-failure paths.
- **Standalone pipeline — no reference-data gate.** The engine runs end-to-end
  for any ELF32/ELF64 IL2CPP pair:
  - `core/metadata.py`: `global-metadata.dat` v23 parser — stock (Perfare,
    `0x68` typedef / `0x38` method) and compact mobile (`0x50` / `0x2A`, 10 B
    field/parameter records, dual image type ranges) profiles auto-scored per
    file — alongside v29–v31.
  - `core/layout.py`: v23 zone decoding — type slots split into block1 / pos /
    mixed zones (mixed rows row-shuffled with XOR `0x9E9E9E9E`), and `sizes` /
    `fieldOffsets` rows decode the same rule per 32-bit word (rows spanning
    zone boundaries mix encodings); generic-inst valuetype shapes come from
    the definition bitfield; valuetype managed size is `instance_size - header`.
  - `core/il2cpp.py`: `field_offsets_ex()` precedence — v29–v31 layout-first
    with raw fallback; v23 raw `fieldOffsets` first (validated against field
    shapes and decoded `sizes`), then enum convention, then layout. All v23
    rows decode; 0 types fall back to stride.
  - `core/finders.py`: pointer-generic `find_registrations()` plus v23 CR/MR
    discoverers, `resolve_method()`, `derive_initbase()` (AArch64 + ARM32
    instruction walk) and `derive_descriptor_chain()` (metadataUsages
    descriptor fallback for protected v23+ builds).
  - `core/dumpers.py`, `tools/gen_static.py`, `tools/probe.py`: any pair via
    `gen_static.py <so> <global-metadata.dat> <outdir> [va_base] [label]` and
    `probe.py [so] [global-metadata.dat]`; copies use the target's own names.
  - `tools/build_offsets.py`: `build_for()` always builds the full generic
    metadata-driven `Offsets.hpp` for every target, the MAX 2.135.1 v8a
    reference pair included (BASE constants, InitBase chain from the
    instruction walk or the v23 descriptor chain, per-type field constants,
    0 unresolved-layout types skipped). The canonical 401-label template
    rewrite (`rewrite()`/`build()`) stays as a legacy unit-test fixture.
    MAX full result: 40,714 type blocks, 264,978 field constants + 12 BASE
    constants, 346,433 CRLF lines, 30,422,272 B, SHA-256
    `4b27d143aded6612820d530a2c9f6d73a952267bcdf7264d19da6c57b656e3cd`.
    `gen_static.py` and the GUI Offset Dumper always emit `Offsets.hpp`.
  - `core/ida_bridge.py` + `tools/ida_export.py`: `manifest [so] [md] [out]`
    writes `ida/ida_targets.json`; `ida_export.py` reads it and falls back to
    the MAX defaults when absent. Cross-check is strict only on the MAX
    reference target.
- **New verified targets**: Free Fire 1.135.1 v8a/v7a generic `Offsets.hpp`
  (both with derived InitBase chains; 30,300,947 B / SHA-256 `a5888661…589d4c`
  v8a and 30,231,841 B / SHA-256 `430fcbfe…941fdd50` v7a); Call of Duty:
  Mobile 1.0.60 (`libunity.so` + metadata v23) full static set in
  `outputs_codm/` (53,219 types, 493,116 methods, 485,895 live, 66,721
  literals, 44,820 type blocks / 299,804 field constants in `Offsets.hpp`,
  0 skipped, 0 `?` names; 35,190,658 B / SHA-256 `966142d5…9f33830e`).
- **MAX full generic `Offsets.hpp`**: the Free Fire MAX 2.135.1 v8a reference
  pair gets the full generic metadata-driven header (40,714 type blocks,
  264,978 field constants + 12 BASE constants, 346,433 CRLF lines, 0 skipped,
  0 `?`, 30,422,272 B, SHA-256 `4b27d143…b656e3cd`).
- **Struct-relative value-type offsets + `// Conventions:` block**:
  `generic_build()` now emits struct/enum instance fields relative to the
  value-type start (no Il2CppObject header), matching `dump.cs` and real
  memory layout (`UnityEngine_Vector3_x = 0x0`, `y = 0x4`, `z = 0x8`; enum
  `_value = 0x0`); class instance fields stay object-pointer-relative (header
  included) and static fields stay static-block-relative (`0x0` = first
  static). Every generated header carries a 5-line `// Conventions:` block
  after the two header lines explaining all four scopes. Applies to MAX, FFN
  v8a/v7a and CODM.
- **Emulator attach, APK/XAPK install and runtime dump** (`core/adb.py`,
  `core/emulator.py`, `app.py` **Emulator** tab, `python -m core.emulator`):
  - `core/adb.py`: ADB executable discovery (PATH, `ADB_PATH`,
    `ANDROID_HOME`/`ANDROID_SDK_ROOT`, `%LOCALAPPDATA%\Android\Sdk\platform-tools`,
    LDPlayer / BlueStacks / MuMu / Nox / MEmu folders), `Adb` wrapper
    (`devices`, `connect`, `shell`, `exec-out`, `pull`, `push`,
    `install`/`install-multiple`), `parse_devices`, `parse_install_output`
    and `INSTALL_FAILURE_HINTS`; `AdbError(message, hint, code, output)`.
  - `core/emulator.py`: 32 deduped emulator endpoints across LDPlayer (8),
    BlueStacks (6), MuMu (7), Nox (5), MEmu (5), Genymotion (2), Waydroid (1)
    plus AVD serials from `adb devices -l`; discovery TCP-prechecks each port
    before `adb connect`; device rows carry profile + state hint.
  - Bundle install: `.xapk` / `.apkm` / `.apks` / `.apk` manifest reading
    (`manifest.json`, `info.json`, split naming, AXML `AndroidManifest.xml`),
    `select_splits()` — base first, ABI matching the device `abilist`
    (native-bridge aware, `no_matching_abi` with ARM-translation hint), density
    nearest the device (anydpi/nodpi always kept), `adb install-multiple -r -d`
    with a single `-t` retry on `INSTALL_FAILED_TEST_ONLY` and a hint per
    `INSTALL_FAILED_*` code; `launch_app()` (monkey, `--activity` override).
  - Runtime dump `dump_runtime()` modes `auto` / `memory` / `installed`:
    `memory` = root (`adb root` or `su`) + `AdbProcessMemory` over
    `/proc/<pid>/maps` and `/proc/<pid>/mem` via `adb exec-out dd` → flat
    patched ELF32/ELF64 + metadata; `installed` = `pm path` + pull splits into
    a temp XAPK + `core.xapk.extract()` (no root); `auto` falls back from
    memory to installed. `--pipeline` / **⚡ Runtime Dump + Full Pipeline**
    runs `run_static_pipeline()` on the dumped pair (dump.cs, script.json,
    stringliteral.json, il2cpp.h, full generic Offsets.hpp).
  - **Auto-start the host emulator** (`emulator_programs`, `find_emulator`,
    `_spawn`, `wait_for_device`, `start_emulator`, `ensure_device`,
    `EmulatorSession.attach(auto_start=True)`): when no device is online the
    dumper scans the host for installed launchers — LDPlayer (`dnplayer.exe`),
    BlueStacks (`HD-Player.exe`), MuMu (`MuMuPlayer.exe` / `NemuPlayer.exe`),
    Nox (`Nox.exe`), MEmu (`memuc.exe start -n <vm>` for each VM listed by
    `memuc listvms`, falling back to `MEmu.exe`), Genymotion (`genymotion.exe` /
    `player.exe`), Android AVD (`emulator.exe -avd <name>` from each `*.ini`
    in the AVD home) and Waydroid (`waydroid session start`) under
    `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%LOCALAPPDATA%` and the
    `C:`/`D:`/`E:` roots (plus `ANDROID_HOME`/`ANDROID_SDK_ROOT` and PATH) —
    spawns the chosen launcher detached, then polls `adb devices` + the
    profile's TCP endpoints until the device is online. Hand-off launchers
    (`memuc.exe`) carry `handoff: True`: their immediate exit is ignored and
    the wait runs to `--boot-wait`; other launchers get an 8 s grace after
    exiting and fail only once no matching device (any state, incl. `offline`)
    has been visible for that window. New structured codes:
    `emulator_not_installed` (nothing installed / explicit exe missing — hint
    logged, then the regular `no_device` / `device_not_found` error),
    `emulator_start_failed` (launcher exited and no device appeared after the
    grace), `emulator_timeout` (`--boot-wait`, default 90 s).
  - Structured `EmulatorError(message, hint, code)`: `adb_missing`, `no_device`,
    `device_not_found`, `device_offline`, `emulator_not_installed`,
    `emulator_start_failed`, `emulator_timeout`, `root_denied`, `bundle_missing`,
    `bad_bundle`, `bad_apk`, `no_matching_abi`, `no_package`, `not_installed`,
    `not_running`, `no_image`, `no_metadata`, `launch_failed`, `bad_mode`.
    GUI emulator jobs catch `AdbError`/`EmulatorError`/`XapkError` and show
    message + `hint:` in the Emulator Log and `<job> failed — <code>` in the
    status line, no traceback.
  - GUI: new **Emulator** tab before **Auto Dump** (11 tabs; Auto Dump stays
    the default): device combo + Scan/Info/**Start Emulator**, mode combo,
    package + Launch, shared APK/XAPK row + Install, Runtime Dump + full
    pipeline, Launch-before-dump checkbox, dedicated Emulator Log; Scan and
    every attach action auto-start an installed emulator when no device is
    online; runtime results update ELF/metadata paths and clear the engine
    cache. Settings: `adb_path`, `emulator_exe`, `emulator_serial`,
    `emulator_package` (19 keys).
  - `core.memdump`: ELF32 support — `read_elf_info()` returns class/pointer
    size for ELF32-LE and ELF64-LE (machines ARM / 386 / x86-64 / AArch64),
    ELF32-aware `elf_soname`, `find_elf_image`, metadata scan step,
    `_patch_flat_elf` ELF32 branch and `dump_elf_image`.
  - `python -m core.emulator` CLI: `programs`, `doctor` (live host report),
    `start [--profile --emu-exe --args --boot-wait --poll]`, `devices
    [--start --profile --emu-exe --boot-wait]`, `info`, `install <archive>
    [--launch]`, `launch <pkg> [--activity]`, `dump [--package --mode --out
    --launch --wait --pipeline --va-base]`, `selftest [--verbose]`; attach
    commands auto-start by default and accept `--no-start`, `--emu-exe`,
    `--boot-wait`.
  - `core.emulator._selftest`: 33 checks on in-memory fakes (no adb/emulator
    required), including launcher find/start/not-installed/missing-exe/
    early-exit/timeout, `ensure_device`, `attach(auto_start=True)`,
    `memuc listvms` parsing, the MEmu hand-off wait past the exit grace,
    duplicate `r--p` mmap rejection + zero-magic metadata patch, and bulk-read
    fast path/fallback.
- **Tests**: 50 offline unit tests — synthetic v23 stock/compact metadata,
  field-offset precedence per version, generic `Offsets.hpp` builder
  (including `build_for()` taking the generic path on the MAX reference
  target, and struct-relative value-type offsets + conventions block),
  IDA target manifest, dependency auto-install and pip-failure paths,
  settings example ↔ defaults parity, and 25 emulator tests (endpoint table,
  discovery, attach error codes, root modes, maps/regions, ABIs/native bridge,
  split classification/selection, AXML/APK/bundle manifests, install retries
  and failures, launch, runtime dump memory ELF32 + auto→installed fallback,
  runtime error codes, ELF32 memdump header/soname, zero-magic metadata header +
  patch, duplicate mmap rejection, bulk-read fast path/fallback, host launcher
  discovery + spawn/wait/error paths + `attach(auto_start=True)`, MEmu
  `memuc.exe` candidates + hand-off/grace wait). `app.py --selftest` is
  now 51 checks (Emulator tab widgets, missing-adb error hint without traceback,
  install-without-bundle clean error, Start Emulator missing-exe hint + start
  UI render).

### Changed

- `capstone` pin bumped `5.0.7` → `5.0.9` in `requirements.txt`,
  `core/deps.py` (`CAPSTONE_SPEC`) and the docs/templates; unit tests, the
  emulator selftest and the offline derivation all pass on it.
- `README.md` redesigned with emoji section headers, status and activity badge
  rows, GitHub alert callouts, collapsible layout/settings sections, a task-list
  status block, an Auto Dump pipeline diagram, and a star/bug/docs footer.
- GUI header subtitle now reads `metadata v23–v31`.
- Docs, tool README and PR/issue templates reflect the standalone pipeline
  (50 offline tests, 51-check GUI selftest, 33-check emulator selftest,
  v23–v31 metadata, generic `Offsets.hpp`, emulator attach/auto-start/install/
  runtime dump, 11 tabs, 19 settings keys), plus the runtime derivation CLI
  (`tools/derive_runtime.py`, `outputs_runtime/`, live/reuse/offline modes and
  CODM's title-screen readiness gate).

### Fixed

- **MEmu auto-start on a live host** (`core/emulator.py`): the GUI launcher
  `MEmu.exe` exited `0xC0000409` (STATUS_STACK_BUFFER_OVERRUN) after handing
  the VM to `MEmuSVC`, tearing down the VM it had just booted, and the old
  `wait_for_device` treated any launcher exit as instant
  `emulator_start_failed`. `emulator_programs()` now enumerates VMs with
  `memuc.exe listvms` and prefers `memuc.exe start -n <vm>` candidates
  (`handoff: True`), falling back to `MEmu.exe` when `memuc.exe` or the VM
  list is unavailable. `wait_for_device(..., exit_grace=8.0)` gives
  non-handoff launchers an 8 s grace (a matching device in any state,
  including `offline`, keeps the wait alive) and ignores the exit entirely for
  hand-off launchers until `--boot-wait`. Verified live: `memuc.exe start -n
  MEmu` → `127.0.0.1:21503` online (Android 9 SDK 28, x86_64 + ARM native
  bridge, density 300), `core.emulator devices` / `info` attach cleanly.
- **32-bit `dump.cs` value-type offsets** (`core/dumpers.py`): the instance
  field offset adjustment subtracted a hardcoded `16` instead of the pointer
  header (`ic.L.header`: `0x10` on 64-bit, `0x8` on 32-bit), producing negative
  offsets such as `0x-8` for FFN v7a `struct Vector3` fields. Now
  `x = 0x0`, `y = 0x4`, `z = 0x8`; 64-bit `dump.cs` outputs are byte-identical.
  FFN v7a `dump.cs` regenerated: 59,417,280 B, SHA-256
  `a5c3d0244668b4ac2609a24a5a493cd03b049a8e2d404f7165fce7e09bf35add`.
- **`tools/build_offsets.py` CLI standalone run**: `main()` inserted the repo
  root into `sys.path` after importing `core.*`, so `python tools/build_offsets.py`
  failed with `ModuleNotFoundError: No module named 'core'`; the path insert
  now runs first.
- **Windows-layout emulator fixtures on POSIX hosts** (`core/emulator.py`,
  `tests/test_repo.py`): `emulator_programs()` now scans the install roots the
  environment actually supplies (`ProgramFiles`, `ProgramFiles(x86)`,
  `LOCALAPPDATA`) on every OS and keeps the `C:\`/`D:\`/`E:\` drive sweep
  Windows-only, so the Ubuntu CI jobs resolve the same candidate lists without
  platform skips; the launcher cwd assertion uses `os.path.dirname(...)` so a
  POSIX `C:\e` path is not treated as an absolute directory.

### Verified

- 2026-12-22 (Python 3.11.9, capstone 5.0.9): `python -m unittest discover -s
  tests -v` 50/50 OK, `python -m compileall -q app.py core tools tests`,
  `python -m core.emulator selftest` 33/33, `python tools/derive_runtime.py
  --target all --offline --out <tmp>` → FFN 425/55/0, CODM 694/191/0, FFMAX
  expected 2.135.1-vs-2.136.1 build diff (88 mismatches); CI green on Windows
  and Ubuntu (Python 3.11 + 3.12).

## [1.0.0] - 2026-12-20

First public release of the cleaned, documented, CI-backed repository.

### Added

- **Universal engine** (`core/`): pointer-size-generic ELF32/ELF64 reader
  (`elf.py`), `global-metadata.dat` v29–v31 parser (`metadata.py`), ACE metadata
  decoder for marker `0x12724394` (`ace.py`), layout reconstruction
  (`layout.py`) and the IL2CPP runtime view (`il2cpp.py`).
- **Output generators** (`dumpers.py`): `dump.cs`, `script.json`,
  `stringliteral.json`, canonical `il2cpp.h`, and metadata/ELF copies.
- **Discovery and search** (`finders.py`): AOB parser/scanner with `??` and
  nibble wildcards, Capstone InitBase walk, pointer-generic CR/MR discovery,
  entity search, knock scan, class layout.
- **10-tab Windows desktop GUI** (`app.py`): AOB Dumper, Match Dump, Knock Dump,
  Code Finder, InitBase Finder, Offset Dumper, Entities, Settings, VM Finder and
  the default **Auto Dump** tab with XAPK import, status cards, pipeline buttons
  and tagged Pipeline Console; ABI selector (`Auto` / `v8a 64-bit` /
  `v7a 32-bit`) and profile selector.
- **XAPK / APK / APKS / ZIP importer** (`core/xapk.py`): split scanning, dual-ABI
  extraction, ELF/metadata validation, per-ABI SHA-256 report.
- **Live memory capture** (`core/memdump.py`): Windows `ReadProcessMemory`
  attach path, flat patched image dump, file-backed `selftest`.
- **IDA Pro bridge** (`core/ida_bridge.py`, `tools/ida_export.py`,
  `tools/ida_http.py`): export loader, probe/RVA/chain cross-check, MCP pull via
  the local `ida-mcp` HTTP endpoint.
- **`Offsets.hpp` builder** (`tools/build_offsets.py`, `tools/labels.py`,
  locked 47,736 B template): 401 labels, 392 rewritten entries, 390 changed
  values, 3 identifier fixes, Phantom Dumper header.
- **Verifiers and probes** (`tools/verify_offsets.py`, `verify_output.py`,
  `verify_json.py`, `probe.py`, `gen_static.py`).
- **Runtime capture packages**: `runtime_codm_1.0.60/`,
  `runtime_ffmax_2.136.1/`, `runtime_ffn_1.135.1/` (Frida 16.7.19 live attach
  evidence, 9 files).
- **IDA export evidence**: `ida/ida_export.json` + `ida/ida_export.txt`
  (285,703 functions; cross-check `matches 6 | mismatches 0 | ida_zero 0 |
  ida_uninit 2`).
- **Offline test suite** (`tests/test_repo.py`): 13 unit tests covering the
  locked template, `Offsets.hpp` build hash and row semantics, AOB parser and
  scanner, synthetic dual-ABI XAPK extraction, broken-archive rejection and
  repo hygiene.
- **Portable settings**: relative-path `settings.example.json`; `app.py`
  resolves filesystem settings against the repository root.
- **Documentation set**: redesigned README with SVG banner and GUI screenshot,
  `docs/architecture.md`, `docs/usage.md`, `docs/verification.md`,
  `docs/runtime-capture.md`, `docs/faq.md`, `tools/README.md`.
- **GitHub project files**: MIT `LICENSE`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `SECURITY.md`,
  `SUPPORT.md`, `CHANGELOG.md`, `CITATION.cff`, `.gitignore`, `.gitattributes`,
  `.editorconfig`, `requirements.txt`.
- **Automation**: `.github/workflows/ci.yml` (Windows + Ubuntu, Python 3.11/3.12,
  compile + unit tests), `.github/workflows/codeql.yml` (Python,
  `security-extended`), issue forms, PR template, Dependabot (pip +
  github-actions).

### Changed

- Repository cleaned for publication: removed session scratch, IDA database
  leftovers, backup folders, throwaway pickles and development-only scripts
  (`verify_map.py`, `audit_final.py`, `smoke_il2cpp.py`); retained tools are the
  nine scripts documented in `tools/README.md`.
- All source files resolve paths from `__file__`; no machine-specific roots.
- Tool scripts wrapped file handles in context managers.
- `run.bat` uses repo-relative `cd /d "%~dp0"`.
- README rewritten from scratch for the public repository layout.

### Verified

- `python app.py --selftest` — PASS, 44/44 checks.
- `python -m unittest discover -s tests -v` — 13/13 OK.
- `python tools/verify_offsets.py` — `bytes=47811 lines=482 CRLF=482 rows=401
  changed_values=390 type_fixes=1 name_fixes=2 errors=0`.
- `python tools/verify_json.py` — schema and cross-file checks clean.
- Reference output hashes unchanged for `outputs_v8a/`, `outputs_ffn_v8a/`,
  `outputs_ffn_v7a/` (16 files; see `docs/verification.md`).

[Unreleased]: https://github.com/hv-toolkit/phantom-dumper/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/hv-toolkit/phantom-dumper/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/hv-toolkit/phantom-dumper/releases/tag/v1.0.0
