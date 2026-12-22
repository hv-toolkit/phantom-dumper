# Verification

Everything in this file was run locally on 2026-12-20 and re-run on 2026-12-21
and 2026-12-22 after the standalone-pipeline, struct-relative value-type offset,
emulator attach / auto-start, runtime derivation and capstone `5.0.9` changes
(Windows, Python 3.11.9, capstone 5.0.9) and is enforced by committed tests and
CI where the required inputs are present in the repository.

## Gates at a glance

| Gate | Command | Scope | Result |
|------|---------|-------|--------|
| GUI selftest | `python app.py --selftest` | 51 checks across the 11 tabs, workers, synthetic XAPK import, Emulator tab error paths, settings restore | **PASS — 51/51** |
| Offline unit tests | `python -m unittest discover -s tests -v` | 50 tests, only git-tracked files + synthetic bundles | **OK (50/50)** |
| Emulator selftest | `python -m core.emulator selftest` | 33 checks on in-memory fakes: endpoints, discovery, attach, root, install, launch, runtime dump, duplicate-mmap rejection + zero-magic metadata + bulk reads/fallback, host launcher find/start/errors, attach auto-start, `memuc listvms` parse, MEmu hand-off wait | **33/33 passed** |
| Emulator host probe (live) | `python -m core.emulator programs` / `doctor` | Real host scan (no fakes): launchers, adb candidates, devices | 2 launchers (MEmu `memuc.exe start -n MEmu`, Android AVD `jiagu_x86`), 3 adb candidates (adb 1.0.41), MEmu VM online at `127.0.0.1:21503` (Android 9 SDK 28, x86_64 + ARM native bridge, density 300) |
| Offset verifier | `python tools/verify_offsets.py` | Structural + locked size/counts/SHA-256 check of the generic `Offsets.hpp` | `bytes=30422272 lines=346433 CRLF=346433 types=40714 fields=264978 base=12 question=0`, `initbase=0xAAD4360`, `errors=0` |
| Output verifier | `python tools/verify_output.py` | Structural checks over `outputs_v8a/dump.cs` | clean |
| JSON verifier | `python tools/verify_json.py` | Schema + cross-file consistency of `script.json` / `stringliteral.json` | clean |
| JSON verifier (CODM v23) | `python tools/verify_json.py outputs_codm input_codm/arm64-v8a/libunity.so` | Schema + cross-file consistency of the generic v23 output | clean (`485,895` addresses match, va base `0x0`, bad va `0`, 66,721 literals, 0 bad entries) |
| Live-capture replay | `python -m core.memdump selftest` | File-backed replay of the live dump path on the MAX pair | clean |
| Runtime derivation (offline) | `python tools/derive_runtime.py --target all --offline --out <temp>` | Structural static-pair derivation + reference cross-check | `ffn` 425/55/0, `codm` 694/191/0 matched; `ffmax` expected build-diff (88 mismatches) |
| Runtime derivation (live/reuse) | `python tools/derive_runtime.py --target ffn/ffmax --pid <pid> [--pull-static]` then `--reuse-dump` | Live attach capture + structural cross-check, saved-dump replay | `ffn` 427/53/0, `ffmax` 364/52/0 matched (live + reuse) |
| IDA cross-check | `python -m core.ida_bridge crosscheck` | Probes, target RVAs, InitBase chain tokens vs. `ida/ida_export.json` | `matches 6 \| mismatches 0 \| ida_zero 0 \| ida_uninit 2` |

Dependency bootstrap (`core/deps.py`) was verified on 2026-12-21 in a clean
`venv` without system site packages: `deps.bootstrap()` pip-installed
`capstone==5.0.9` and `cryptography>=42` and imported both on the first call;
the two `DepsTests` unit tests cover the install command and pip-failure path.

Live MEmu attach (2026-12-21): `MEmu.exe` exited `0xC0000409`
(STATUS_STACK_BUFFER_OVERRUN) after handing the VM to `MEmuSVC`, tearing it
down; `memuc.exe start -n MEmu` → `SUCCESS: start vm finished.` with
`memuc listvms` reporting `0,MEmu,2951250,1,22160`. `python -m core.emulator
devices` → `127.0.0.1:21503 · MEmu · device · SM_S938B`; `info` → Profile
MEmu, Android 9 (SDK 28), ABI `x86_64`, ABI list
`x86_64,arm64-v8a,x86,armeabi-v7a,armeabi`, Native bridge yes, Density 300,
Fingerprint `samsung/samsung/SM-S938B:9/dev03041042:user/release-keys`.

<a id="runtime-derive-verification"></a>

## Runtime offset derivation (`tools/derive_runtime.py`)

Verified 2026-12-21 on the MEmu Android 9 device at `127.0.0.1:21503`
(installed packages verified: `com.dts.freefiremax` 2.136.1,
`com.dts.freefireth` 1.135.1, `com.activision.callofduty.shooter` 1.0.60).
The tool combines `core.metadata.Metadata`, `core.elf.Elf`,
`core.finders.find_registrations`, `core.il2cpp.Il2Cpp` with
`core.emulator.AdbProcessMemory` (live) or `ReplayMem` (saved dump) and writes
`outputs_runtime/<slug>/runtime_derived.json` +
`RUNTIME_OFFSETS.md`; `outputs_runtime/` is gitignored (`/outputs_*/`).

- **Offline (`--offline`, all targets, temp `--out`)**: rc=0. `ffn` →
  `same_build=True`, `cross_check.all_match=True`, 425 checked / 55 skipped /
  0 mismatches; `codm` → `same_build=True`, `all_match=True`, 694 / 191 / 0;
  `ffmax` → expected build-diff (`same_build=False`, 88 mismatches) because the
  repo `input/` pair is 2.135.1 while the reference capture is 2.136.1; the
  offline `ffmax` gate reports it without failing. `static_cross_check` is
  emitted for `ffn` and `codm`, omitted for the mismatched `ffmax` pair.
- **Live FFN (`--target ffn --pid 3430 --settle 240`)**: verified ELF
  `libil2cpp.so @ 0x7F84D5000000` (ELF64 span 175.33 MB, via maps), metadata
  v24 43.65 MB @ `0x7F849D259000` (zeroed magic, patched on dump). Dumps:
  `libil2cpp_(0x7F84D5000000).so` 183,850,744 B and
  `global-metadata_v24_(0x7F84D5000000).dat` 45,771,520 B. Readiness:
  `initbase=0x7f849cda2680 class='GameFacade' guard=1 got_rva=0xa98df40
  method_ok=True`. Result: `mode=live same_build=True
  static_cross_check=True all_match=True checked=427 skipped=53 mismatches=0`.
- **Live FFMAX (`--target ffmax --pid 17872 --pull-static --settle 240`)**:
  cold start takes >240 s before `libil2cpp.so` maps, so attach after the app
  reaches the lobby. Verified ELF `libil2cpp.so @ 0x7F8494F00000` (ELF64 span
  176.61 MB, via maps), metadata v31 44.09 MB @ `0x7F84B27E8000`. Dumps:
  `libil2cpp_(0x7F8494F00000).so` 185,188,848 B and
  `global-metadata_v31_(0x7F8494F00000).dat` 46,232,904 B. Pulled static ELF
  `static/libil2cpp.so` 185,141,488 B (SHA-256 `11e02387…064105`) matches the
  reference input; metadata dump 46,232,904 B (SHA-256 `f6ba4087…851d8c`).
  Readiness: `initbase=0x7f84b1fd7b00 class='GameFacade' guard=1
  got_rva=0xaacf380 method_ok=True`. Result: `mode=live same_build=True
  static_cross_check=True all_match=True checked=364 skipped=52 mismatches=0`.
- **Reuse-dump (`--target ffn --reuse-dump`, `--target ffmax --reuse-dump`)**:
  rc=0 for both, replaying `outputs_runtime/<slug>/dumps/` without ADB;
  both report `mode=reuse-dump same_build=True static_cross_check=True
  all_match=True` with the same checked/skipped counts (427/53 and 364/52).
- **CODM live gate**: `python tools/derive_runtime.py --target codm --pid
  13015 --settle 5` → verified `libunity.so @ 0x7F84DE47A000` (ELF64 span
  268.12 MB) and metadata v23 60.99 MB @ `0x7F84D4983000`, then failed cleanly
  with `RuntimeError: CODM pid 13015 still on the loading screen: slot
  0x7f84ee90fdd0 is 0; reach the title screen first or raise --settle` (rc=1,
  no `dumps/` written). On this MEmu host the CODM login screen shows the
  unauthorized-emulator attention popup (`Don't borrow third-party apps
  (unofficial emulators, etc.), 22:16:20 21-12-2026 (15035)`); guest login
  returns to the same popup, the BSS metadata-usage slots
  (`16246/21528/29186/30360/58376` at `0x10423D90 + d*8`) stay `0`, and the
  title-screen slot `base+0x10495DD0` never resolves. On-device files still
  match the static CODM pair (`libunity.so` SHA-256 `7b4a28e5…ff1d9`,
  `global-metadata.dat` SHA-256 `4392275d…67d9ce4`); the offline CODM
  derivation cross-checks all 694 structural rows, so CODM is evidenced offline
  until the emulator block is lifted or the check runs on an authorized device.

`tools/verify_map.py`, `audit_final.py` and `smoke_il2cpp.py` from earlier
development rounds were removed: they depended on throwaway pickles that are no
longer part of the repository. Their invariants are covered by
`tests/test_repo.py` (legacy template row semantics, generic builder,
`build_for()` path) and `tools/verify_offsets.py` (default locked header).

## `app.py --selftest` — 51 checks

Builds a real `App()`, drives workers through the same handlers the buttons
use, and restores `settings.json` byte-for-byte (it snapshots the file before
the synthetic XAPK import and writes the bytes back at the end). It never
writes into `outputs_v8a/`; step 1/2/Offsets go to a temp directory that is
removed afterwards.

| Group | Checks | What is asserted |
|-------|--------|------------------|
| Shell / header | 5 | Tab order equals `TAB_NAMES`; Auto Dump is the active tab; `● Attached` status; `CR3: 0x9FFA9000 \| IL2CPP: 0xA80AC000`; `Base 0xA80AC000` card |
| Cards / controls | 5 | `.so Size` equals `fmt_mb(size)`; Metadata `✓ Dumped`; Status `✓ Pipeline Complete`; purple `⚡ Full Auto Pipeline` button; the three step buttons |
| Profile / title / ABI / XAPK row / console | 5 | Profile is `Universal IL2CPP (auto)`; window title has no `MAX`; ABI list is `Auto / v8a 64-bit / v7a 32-bit`; XAPK buttons + `xapk_path` binding; console seed mentions Phantom Dumper + `● Attached` and no removed branding |
| Tab selection | 11 | Each of the 11 tabs can be selected and reports the right index |
| AOB Dumper | 1 | Scan `7F 45 4C 46` returns offset 0 |
| InitBase Finder | 1 | RVA `0x7800B9C` derives GOT `0xA59CF10`, InitBase `0x0AAD4360`, StaticClass `+0xB8`, field `+0x58` |
| Match Dump | 1 | `COW.MatchGame` layout contains `m_Match @ 0x90` |
| Knock Dump | 1 | Keyword `knock` finds `get_KnockDownDamage` |
| Code Finder | 1 | `GetLocalPlayerUserID` found at RVA `0x7800B9C` |
| Entities | 2 | Search returns rows; selecting the first row fills the layout pane with `COW.MatchGame` + `m_Match` |
| VM Finder | 1 | `CR @ 0xA2BAD60`, `MR @ 0xA4397F0`, `341437 live` |
| IDA bridge | 1 | Status output contains `[*] IDA export path:` (absent export is a clean state) |
| Offset Dumper | 2 | Writes 30,422,272 B with SHA-256 `4b27d143…b656e3cd`; header says Phantom Dumper, `// Conventions:` block present, `InitBase = 0xAAD4360`, 40,714 type blocks / 264,978 field constants + 12 BASE constants |
| Auto Dump steps 1–2 | 3 | `.so` copy name `libil2cpp_(0xA80AC000).so` and exact size; metadata copy `global-metadata_v31_(0xA80AC000).dat` and exact size; Metadata card flips to `✓ Dumped` |
| XAPK import (synthetic) | 3 | Split bundle `com.dts.freefiremax` 2.135.1 (build 2135101) imports; log names `config.arm64_v8a.apk :: lib/arm64-v8a/libil2cpp.so` and `base.apk :: …/global-metadata.dat`; both ABIs extracted (`arm64-v8a` + `armeabi-v7a`) |
| ABI selector | 1 | `v7a 32-bit` swaps to `armeabi-v7a/libil2cpp.so`, `v8a 64-bit` swaps to `arm64-v8a/libil2cpp.so`, `Auto` keeps the path |
| Broken archive | 1 | `broken.xapk` fails cleanly with `XAPK import failed` in status and console |
| Emulator tab | 6 | Widgets (`btn_emu_start`, `v_emu_exe`, mode `auto`) present; `emulator._selftest` 33/33; missing adb → `adb_missing` + `hint:` no traceback; install without bundle → clean error + hint; missing `emulator_exe` on Start → `emulator_not_installed` + hint, no traceback; `_ui_emu({"start": …})` renders `Started LDPlayer — 127.0.0.1:5555 online` |

> **Requires the untracked input pair.** `input/libil2cpp.so` +
> `input/global-metadata.dat` (Free Fire MAX 2.135.1 arm64-v8a) must be present,
> because the selftest drives real workers against them. On a fresh clone, run
> the offline unit tests instead.

## Offline unit tests — 50 tests

`tests/test_repo.py` uses only committed files and synthetic data, so CI runs
it on a fresh checkout.

| Class | Test | Asserts |
|-------|------|---------|
| `TemplateAndOffsetsTests` | `test_template_is_locked` | 47,736 B, SHA-256 `05906a4a…cc61`, no BOM, 482 CRLF, header lines `// Auto-generated by …` / `// Source: …` |
| | `test_template_has_401_unique_labels` | 401 labels, unique line numbers, unique names |
| | `test_offsets_build_matches_locked_sha256` | In-memory rewrite is 47,811 B, SHA-256 `5e696b0c…277f`, 482 CRLF, 3 identifier fixes, 51 width changes, Phantom header, no template credit |
| | `test_offsets_rows_hold_semantics` | Every one of the 401 rows keeps its comment text and column-83 offset; identifier fixes limited to `uintptr_t` / `Camera_Up` / `Camera_Right`; values follow `NEW_OFFSETS`; spot values `[2]=0xAAD4360`, `[4]=0x90`, `[400]=0x2A0` |
| | `test_build_writes_same_bytes_to_disk` | `build()` writes nested dirs and produces the locked SHA-256 |
| `AobTests` | `test_parse_aob_wildcards` | `??` whole-byte and nibble wildcards match/reject correctly and reject short input |
| | `test_parse_aob_rejects_garbage` | Empty, whitespace, non-hex, 3-char tokens raise `ValueError` |
| | `test_aob_scan_uses_offsets_and_display_va` | Two hits, offsets `[2, 7]`, RVA/VA with `va_base=0x1000`, matched bytes `7F454C46` |
| `XapkTests` | `test_extract_synthetic_dual_abi_bundle` | Manifest fields, `kind` `XAPK`, preferred ABI `arm64-v8a`, both ABIs + preferred copy + metadata extracted byte-exact, SHA-256 per ABI, destination folder `com.dts.freefiremax_2.135.1`, no warnings |
| | `test_extract_rejects_broken_archive` | Non-zip file raises `XapkError` |
| `RepoHygieneTests` | `test_source_files_have_no_machine_specific_roots` | No `C:\Users\`, `Downloads\dumps` or account numbers in `app.py`, `core/*.py`, `tools/*.py` |
| | `test_settings_example_is_relative_and_complete` | Exact 19 keys; path keys relative; `mode=Universal IL2CPP (auto)`, `abi=Auto`; `adb_path`/`emulator_exe`/`emulator_serial`/`emulator_package` empty |
| | `test_default_settings_match_example` | `DEFAULT_SETTINGS` keys equal `settings.example.json`; `adb_path` + `emulator_exe` in `SETTING_PATH_KEYS`; 11 tabs ending in `Auto Dump` |
| | `test_run_bat_is_repo_relative` | `cd /d "%~dp0"` + `python app.py %*` |
| `OffsetsGenericTests` | `test_ident_and_comment_helpers` | Identifier sanitizer (spaces/`-` → `_`, leading digit, C++ keywords, empty → `x`) and comment normalizer (`None` → `?`) |
| | `test_is_reference_target_gate` | Strict gate: CR `0xA2BAD60`, MR `0xA4397F0`, ptr 8, 45,107 type defs; each mismatch rejected |
| | `test_field_offsets_precedence_by_version` | v29 layout-first; v23 raw `fieldOffsets` first (all-zero raw kept); stride fallback when raw and layout are absent |
| | `test_generic_build_from_resolved_layout` | Generic header lines/source (`libunity.so + global-metadata v23`), `// Conventions:` block, BASE constants, `TypeCount`, field constants with `(instance)`/`(static)` comments, unresolved type skipped, CRLF, SHA-256 of bytes |
| | `test_generic_build_value_type_offsets_struct_relative` | Struct/enum instance fields emitted struct-relative (`Vec3_m_X = 0x0`, `m_Y = 0x4`), static fields stay static-block-relative (`s_Zero = 0x8`), enum `_value = 0x0`, class field keeps the object header (`m_A = 0x10`), conventions block present |
| | `test_build_for_reference_target_uses_generic_build` | `build_for()` calls `generic_build()` even when `is_reference_target` is true, passes `REFERENCE_LABEL` by default, honors an explicit label, never takes the legacy template branch |
| | `test_build_targets_manifest` | Manifest targets from resolved methods + probe dedupe (CR, MR, InitBase, +8, +16, slot) |
| `MetadataV23Tests` | `test_stock_profile_parses` | Synthetic v23 stock (`0x68` typedef / `0x38` method, `0x10` field/param) parses with `v23_profile=stock`, single image range, `validate()` no warnings |
| | `test_compact_profile_parses` | Synthetic v23 compact (`0x50` / `0x2A`, 10 B field/param, dual image ranges `(0,1)` + `(0,1)`) parses with `v23_profile=compact`, `validate()` clean |
| `DepsTests` | `test_ensure_auto_installs_missing_module` | Missing module triggers `python -m pip install <spec>` once, then imports the module and returns it |
| | `test_ensure_surfaces_pip_failure` | Non-zero pip exit raises `RuntimeError` naming the failed `pip install <spec>` instead of silently continuing |
| `EmulatorTests` (25) | `test_emulator_selftest_passes` | `core.emulator._selftest()` returns 0 (33 checks) |
| | `test_endpoint_table_is_deduped_and_ordered` | 32 unique endpoints, LDPlayer `127.0.0.1:5555` first, profiles cover all 8 emulators |
| | `test_parse_devices_describe_and_format` | `adb devices -l` parsing, profile inference from serial/model, `format_device` label + state hint |
| | `test_discover_probes_tcp_and_connects` | TCP pre-check gates `adb connect`; dead ports are never connected; connected rows are re-listed |
| | `test_attach_error_codes` | `no_device`, `device_not_found`, `device_offline`/`unauthorized` hints |
| | `test_root_modes_and_denial` | `adb root`, `su -c` fallback, `root_denied` when neither works |
| | `test_find_adb_missing_has_hint` | Missing adb raises `AdbError(code="adb_missing")` with a hint; candidate discovery ordering |
| | `test_maps_modules_and_regions` | `/proc/pid/maps` parse, `libil2cpp.so` module base, region filter (base.apk + anon kept, `.so`/system dropped) |
| | `test_props_abis_and_native_bridge` | `getprop` parse, ABI list, native-bridge detection (ARM ABIs usable on x86) |
| | `test_classify_split_variants` | Split classification: base / config / ABI / density |
| | `test_select_splits_density_and_fallbacks` | ABI + nearest-density split selection; `no_matching_abi` on mismatch |
| | `test_axml_manifest_and_apk_package` | Binary AXML `AndroidManifest.xml` parse → package, versionName, versionCode |
| | `test_read_bundle_manifest_kinds` | XAPK `manifest.json`, APKM `info.json`, APKS, plain APK manifests |
| | `test_install_bundle_selects_splits_and_launches` | `adb install-multiple -r -d` with selected splits; package/version returned; `--launch` path |
| | `test_install_retries_test_only_with_t_and_surfaces_failures` | `INSTALL_FAILED_TEST_ONLY` retried once with `-t`; other `INSTALL_FAILED_*` → `EmulatorError` with hint |
| | `test_runtime_dump_memory_elf32_and_installed_fallback` | Memory dump via `exec-out dd` → flat ELF32 + metadata; `auto` falls back to installed ELF64 splits; `memory` never falls back |
| | `test_runtime_dump_error_codes` | `bad_mode`, `not_installed`, `not_running`, `no_image`, `no_metadata` |
| | `test_emulator_programs_detects_sdk_avd_and_find_picks` | Fake SDK AVD home → `emulator.exe -avd Test_AVD`; `find_emulator` exact → substring → first, missing → `None` |
| | `test_start_emulator_spawns_and_waits` | Detached spawn, polling until online, AVD args, explicit exe + extra args, reported seconds/pid/serial |
| | `test_start_emulator_errors_and_attach_auto_start` | `emulator_not_installed` (+hint, profile + installed list), missing explicit exe, `emulator_start_failed`, `emulator_timeout`, `ensure_device(auto_start=False)` → `None`, `attach(auto_start=True)` boots + attaches, no-launcher fallback logs hint and raises `no_device` |
| | `test_memu_memuc_candidates_and_handoff_wait` | `memuc listvms` parse (injected runner + `subprocess.run` mock + `OSError` → `[]`); `emulator_programs` emits `memuc.exe start -n <vm>` with `handoff: True` per VM and falls back to `MEmu.exe` without `handoff`; hand-off launcher exits 0 and the wait runs 10 s past `EXIT_GRACE` to an online VM; non-handoff early exit fails `emulator_start_failed` only after the grace; a visible `offline` device keeps the wait alive |
| | `test_memdump_reads_elf32_header_and_soname` | ELF32-LE header class/ptr size/machine + `DT_SONAME` extraction |
| | `test_metadata_header_lenient_and_magic_patch` | Zeroed metadata magic tolerated with `allow_zero_magic`, metadata region-start probe finds it, `dump_metadata` patches magic back and reports `magic_patched`; `so_name` handles `libunity.so` |
| | `test_find_elf_image_rejects_duplicate_mmap` | Whole-file `r--p` duplicate mmap is rejected in favor of the real `PT_LOAD` base with writable overlap |
| | `test_bulk_read_fast_path_and_fallback` | ≥1 MiB reads use the bulk fast path; bulk failure falls back to direct `dd` with matching bytes |

## Locked hashes

### Canonical assets

| File | Bytes | SHA-256 |
|------|------:|---------|
| `tools/templates/Offsets.hpp` | 47,736 | `05906a4a12c28757dc4e23f65bb79f661d64d121043231d3c5806bec4956cc61` |
| `settings.example.json` | 647 | `88bae32390741d3286bddc65366796d20e18e1cbd77e5599c1f858437b0faf88` |
| `ida/ida_export.json` | 18,539 | `7fa6774c78143739f1a97479059f2810f3ae4fdb766f2681ce4bf0931451520d` |
| `ida/ida_export.txt` | 7,407 | `6d214cfc4cfd140b5fb03c28425ccd0cbfeffe8ae5c0ba815a013d526908f6fd` |
| `docs/assets/gui-auto-dump.png` | 88,765 | `49ec731aa6311c484b8ec51335bee1ea35698d0d71cf211355fbc7795a6a3ca7` |
| `docs/assets/banner.svg` | 5,493 | `d1b76c499b8b0fe9b7fea3b77cc2fc63aac123c2818a2baba41cb41421df8995` |

### Reference outputs — `outputs_v8a/` (Free Fire MAX 2.135.1 arm64-v8a)

| File | Bytes | SHA-256 |
|------|------:|---------|
| `dump.cs` | 60,454,006 | `fdea2b0b852d275452663e745464070689405d209615aad1440a20634862062d` |
| `global-metadata_v31_(0xA80AC000).dat` | 46,240,156 | `c7aa3a2fb8fe866e9ca04a473cf2fb08ffeb06f9fb0e40d9be03c2fc492c9fb0` |
| `il2cpp.h` | 522 | `812b84854c37b789a6b62edff9af77cbd029fddcfd59a3c98b3196bda851c0d0` |
| `libil2cpp_(0xA80AC000).so` | 182,689,016 | `aa4e4fee087416c7ced444c169892bb90a8ecfa35db661b36af8f1d20c245c2f` |
| `Offsets.hpp` | 30,422,272 | `4b27d143aded6612820d530a2c9f6d73a952267bcdf7264d19da6c57b656e3cd` |
| `script.json` | 88,054,769 | `7b27bd02a0fd36ff389297d2ef44aef57b9be6cd50c756afac48863cda7e19a5` |
| `stringliteral.json` | 5,524,991 | `a82c58acf4b4d71c87a3f03f4d6fdd338f91461ec0e6e387232c11249c116184` |

### `outputs_ffn_v8a/` (Free Fire 1.135.1 arm64-v8a)

| File | Bytes | SHA-256 |
|------|------:|---------|
| `dump.cs` | 59,486,386 | `6b2bfcbf67c4d6cd7fbd014e71a36c8974a39e00d3293f5167cb683ff3b0eddb` |
| `global-metadata_v29_(0x0).dat` | 45,771,520 | `53a6fd99dc53ce57bc6a793bc3c8f7cffd587f44747405686ac30093ac58379f` |
| `il2cpp.h` | 522 | `812b84854c37b789a6b62edff9af77cbd029fddcfd59a3c98b3196bda851c0d0` |
| `libil2cpp_(0x0).so` | 181,345,528 | `e7829e3d448f46032a910a87f673e85bc1d2e16c88195fc3f66e8ac2cb79ad5b` |
| `Offsets.hpp` | 30,300,947 | `a58886616a05ce76eae57342dd2577bb0b55add5929534df6556e231e5589d4c` |
| `script.json` | 87,066,553 | `2c7e2f4e17ad386782e6724848365bae0c4d1d267e6f54fff39e6bada84297f8` |
| `stringliteral.json` | 5,506,846 | `cbeeda8099197ceca1d6e0e7fcfb4eda2c24abd7cf558ab1ac262fd639d2338b` |

### `outputs_ffn_v7a/` (Free Fire 1.135.1 armeabi-v7a)

| File | Bytes | SHA-256 |
|------|------:|---------|
| `dump.cs` | 59,417,280 | `a5c3d0244668b4ac2609a24a5a493cd03b049a8e2d404f7165fce7e09bf35add` |
| `global-metadata_v29_(0x0).dat` | 45,771,520 | `53a6fd99dc53ce57bc6a793bc3c8f7cffd587f44747405686ac30093ac58379f` |
| `il2cpp.h` | 522 | `812b84854c37b789a6b62edff9af77cbd029fddcfd59a3c98b3196bda851c0d0` |
| `libil2cpp_(0x0).so` | 173,792,784 | `d9911cf16a127b496c9b9aecda5a0c1a46deaeea7fa7f9ad6da0c49ee3d847ab` |
| `Offsets.hpp` | 30,231,841 | `430fcbfef3d99c43c09bc8e19fb87ebf4227ba739a524a993a2832e0941fdd50` |
| `script.json` | 87,029,630 | `a06180bcfb985507e7c049dd1a63cadd79e1dcb8c1f0d3ed51a8125afccde2bf` |
| `stringliteral.json` | 5,506,846 | `cbeeda8099197ceca1d6e0e7fcfb4eda2c24abd7cf558ab1ac262fd639d2338b` |

### `outputs_codm/` (Call of Duty: Mobile 1.0.60 arm64-v8a, `libunity.so` + metadata v23)

Generated with `va_base = 0` and label `CODM (metadata v23 / 64-bit)`: 10
images, 53,219 type defs, 364,615 fields, 493,116 methods (485,895 live),
66,721 string literals, 0 `?` names. `Offsets.hpp` is the generic builder
output: 44,820 type blocks, 299,804 field constants + 17 BASE constants,
0 types skipped (17 const-only types emit no offset); CR `0xFCC1938`, MR
`0xFCC19E0`, metadataUsages descriptor InitBase chain (`InitBase 0x10495DD0`,
`InitHelper 0x73F2E30`, `StaticClass 0x78`, `InitField 0x70`, `InitTail
0x7117D74`, `UsageDest 0xE408`).

| File | Bytes | SHA-256 |
|------|------:|---------|
| `dump.cs` | 77,670,282 | `f5d700b2e32673a370c41940f5e965b3664bcf01f201a06872914d2dbc0aa0d3` |
| `global-metadata_v23_(0x0).dat` | 63,951,972 | `4392275ddf22686042ca6501d7e190d3175f5d58aad35da93774ec6a567d9ce4` |
| `il2cpp.h` | 522 | `812b84854c37b789a6b62edff9af77cbd029fddcfd59a3c98b3196bda851c0d0` |
| `Offsets.hpp` | 35,190,658 | `966142d5c2d525be28558218b43dd89be67c1966a8f9c531aea5e5759f33830e` |
| `script.json` | 124,930,375 | `b1b905d4369cc7c8311f9ae50e2d803af2f92780e6a38c228419ef5c1fa75483` |
| `stringliteral.json` | 7,361,631 | `6352af63e0779ebe2f6e60fa6c45beedae002ee0a5f0a500ff99c81f3917fb93` |

### Runtime capture packages (tracked)

| File | Bytes | SHA-256 |
|------|------:|---------|
| `runtime_codm_1.0.60/raw_live_attach.json` | 54,114 | `c7916ba68a7ac95d2ecab5492dd128b483186f672746fdd7cd0cdca41cc18e79` |
| `runtime_codm_1.0.60/runtime_offsets.json` | 34,451 | `455e46cd6a4f76217398cb03910a3a236ba54ebacaec687948efee330ea8e7e6` |
| `runtime_codm_1.0.60/RUNTIME_OFFSETS.md` | 11,668 | `d48b47cb851f07d55da44cb8649b5e1edcec08982542e846fde47511be3783de` |
| `runtime_ffmax_2.136.1/raw_live_attach.json` | 11,349 | `f606a0a9ac0ca30d8d7e171ef370b97c6bce1bcf773d1b7d1c435bf216f7071e` |
| `runtime_ffmax_2.136.1/runtime_offsets.json` | 15,154 | `a8c6a06f101c7c7b266483ef11057b6f5ae5846c3cec9a778b39e9024d551154` |
| `runtime_ffmax_2.136.1/RUNTIME_OFFSETS.md` | 5,235 | `4b9d254e38e3beb6859f58cc7261970a83225f609d5e457522a5682bbfe5c9c1` |
| `runtime_ffn_1.135.1/raw_live_attach.json` | 11,012 | `24426c4097bd446736863477201192bc0983aa89288d73697576feb3cbfe5f86` |
| `runtime_ffn_1.135.1/runtime_offsets.json` | 18,251 | `cff3707e3ebe209258a697120155393c23db5b3bcaea4fda752e80e5d61f91a3` |
| `runtime_ffn_1.135.1/RUNTIME_OFFSETS.md` | 6,530 | `1572799734b81c99a5e0d3f69b572c37aed44e07ce7301a1cab0778e3c7c8408` |

### Target inputs (local only, gitignored)

| Path | Bytes | SHA-256 |
|------|------:|---------|
| `input/libil2cpp.so` | 182,689,016 | `aa4e4fee087416c7ced444c169892bb90a8ecfa35db661b36af8f1d20c245c2f` |
| `input/global-metadata.dat` | 46,240,156 | `c7aa3a2fb8fe866e9ca04a473cf2fb08ffeb06f9fb0e40d9be03c2fc492c9fb0` |
| `input_ff/arm64-v8a/libil2cpp.so` | 181,345,528 | `e7829e3d448f46032a910a87f673e85bc1d2e16c88195fc3f66e8ac2cb79ad5b` |
| `input_ff/armeabi-v7a/libil2cpp.so` | 173,792,784 | `d9911cf16a127b496c9b9aecda5a0c1a46deaeea7fa7f9ad6da0c49ee3d847ab` |
| `input_ff/global-metadata.dat` | 45,771,520 | `53a6fd99dc53ce57bc6a793bc3c8f7cffd587f44747405686ac30093ac58379f` |
| `input_codm/arm64-v8a/libunity.so` | 274,610,392 | `7b4a28e5f3f8cbfd5773d8ac9fc514fabf64e9bb36ab63cc094aded6169ff1d9` |
| `input_codm/global-metadata.dat` | 63,951,972 | `4392275ddf22686042ca6501d7e190d3175f5d58aad35da93774ec6a567d9ce4` |

The `.so` copies in `outputs_v8a/` and `outputs_ffn_*/` are byte-identical to
these inputs, and the metadata copies equal the input metadata (see table
above).

## CI, CodeQL and Dependabot

| Workflow | File | Trigger | Steps |
|----------|------|---------|-------|
| CI | `.github/workflows/ci.yml` | push to `main`, all PRs, manual | Matrix `windows-latest` + `ubuntu-latest` × Python `3.11` + `3.12`; checkout → setup-python (pip cache) → `pip install -r requirements.txt` → `python -m compileall -q app.py core tools tests` → `python -m unittest discover -s tests -v` |
| CodeQL | `.github/workflows/codeql.yml` | push/PR to `main`, weekly `23 4 * * 1`, manual | Python analysis with `security-extended` queries (`github/codeql-action` v4) |

Dependabot (`.github/dependabot.yml`) checks `pip` (from `requirements.txt`)
and `github-actions` weekly, grouped into one PR per ecosystem.

The GUI selftest and verifiers are not run in CI because they need the
gitignored target binaries and a display; they are reproduced locally with the
steps below.

## Toolchain versions (local baseline)

| Component | Version |
|-----------|---------|
| Python | 3.11.9 |
| capstone | 5.0.9 |
| cryptography | 49.0.0 (optional, ACE metadata) |
| tkinter | bundled with Python 3.11.9 (Windows) |
| IDA Pro | 9.4 (IDA export / crosscheck) |
| Frida (runtime captures) | 16.7.19 (python) + remote frida-server |
| Android platform-tools (emulator probe) | adb 1.0.41 (`Google.PlatformTools` WinGet package) |
| Git | 2.56.1.windows.2 |

## Reproducing the baseline locally

1. Clone the repository and install requirements:
   `python -m pip install -r requirements.txt` (optional pre-fetch;
   `core/deps.py` auto-installs missing packages on first run).
2. Place the Free Fire MAX 2.135.1 pair at `input/libil2cpp.so` and
   `input/global-metadata.dat` (hashes above). For the FFN sets, place the
   decoded pair under `input_ff/` as listed in the target-input table.
3. `python -m unittest discover -s tests -v` → 50 tests OK; `python -m core.emulator selftest` → 33/33 passed (both run offline on fakes).
4. `python tools/gen_static.py` → regenerates the static set in `outputs_v8a/`
   (full generic `Offsets.hpp` for the MAX pair, label `Free Fire MAX 2.135.1
   (v8a / 64-bit)`); `python tools/build_offsets.py` → rebuilds the same generic
   MAX `Offsets.hpp` only.
5. Other targets (the `Offsets.hpp` hash depends on the exact `label`):
   - `python tools/gen_static.py input_ff/arm64-v8a/libil2cpp.so input_ff/global-metadata.dat outputs_ffn_v8a 0 "FFN v8a (metadata v29 / 64-bit)"`
   - `python tools/gen_static.py input_ff/armeabi-v7a/libil2cpp.so input_ff/global-metadata.dat outputs_ffn_v7a 0 "FFN v7a (metadata v29 / 32-bit)"`
   - `python tools/gen_static.py input_codm/arm64-v8a/libunity.so input_codm/global-metadata.dat outputs_codm 0 "CODM (metadata v23 / 64-bit)"`
   - `python tools/probe.py input_codm/arm64-v8a/libunity.so input_codm/global-metadata.dat` → CR `0xFCC1938`, MR `0xFCC19E0`.
6. Re-hash the files against the tables above.
7. `python app.py --selftest` → `[selftest] PASS — all checks green`
   (51 checks; needs a desktop session for tkinter).
8. Optional: `python -m core.memdump selftest`, `python -m core.ida_bridge
   crosscheck`, and `python tools/verify_json.py outputs_codm
   input_codm/arm64-v8a/libunity.so`.
9. Optional live emulator probe (real host, no fakes): `python -m core.emulator
   programs`, `python -m core.emulator doctor`, then `python -m core.emulator
   start --profile LDPlayer` (or `--emu-exe <path>`) and `python -m core.emulator
   devices`.
10. Optional runtime derivation: `python tools/derive_runtime.py --target all
    --offline --out <temp>` for the static-pair gates; live attach
    `python tools/derive_runtime.py --target ffn --pid <pid> --settle 240` and
    `python tools/derive_runtime.py --target ffmax --pid <pid> --pull-static
    --settle 240` (app at lobby/title); replay
    `python tools/derive_runtime.py --target ffn --reuse-dump`.

## Known limits

- The GUI selftest requires a desktop display; headless Linux CI can only run
  the unit tests and byte-compile.
- `core.memdump` live attach is Windows-oriented (`ReadProcessMemory`); the
  emulator runtime dump (`core.emulator` `mode=memory`) is the cross-platform
  live path and handles ELF32 + ELF64. `tools/derive_runtime.py` live mode uses
  `core.emulator.AdbProcessMemory` over ADB, so it needs a root-capable adb
  shell and a game process at a ready screen (classic: title/lobby with InitBase
  resolved; CODM: title screen with slot `base+0x10495DD0` non-zero; on MEmu the
  CODM unauthorized-emulator attention popup code `15035` blocks login, so only
  offline CODM derivation was verified there).
- Emulator auto-start and the unit/selftest suites use injected spawn/list/clock
  hooks and in-memory ADB doubles, so they pass with no emulator installed; the
  live host path is `python -m core.emulator programs` / `doctor` / `start`.
  The selftest count is printed as 52 `[ok]` lines because the nested emulator
  selftest prints its own summary line (51 app checks + 1 nested line).
- `ida/ida_export.json` reflects one IDA session for the MAX v8a build; the
  probe addresses in `tools/ida_export.py` and `core/ida_bridge.py` default to
  that build. For other targets write `ida/ida_targets.json` with
  `python -m core.ida_bridge manifest [so] [global-metadata.dat] [out]`;
  `tools/ida_export.py` reads it and falls back to the MAX defaults when
  absent. Cross-check is strict (probe-qword equality) only on the MAX
  reference target.
- The generic `Offsets.hpp` builder emits one offset constant per
  instance/static field whose layout resolves (literal/const fields carry no
  offset and are skipped): 40,714 type blocks / 264,978 field constants + 12
  BASE constants on MAX v31, 44,820 / 299,804 + 17 on CODM v23 and
  40,418 / 263,910 + 12 on FFN v29; 0 types are skipped as unresolved. Any
  future unresolvable-layout type is counted in the build log. Value-type
  (struct/enum) instance fields are emitted struct-relative (no Il2CppObject
  header) — `UnityEngine_Vector3_x = 0x0`, `y = 0x4`, `z = 0x8`, enum
  `_value = 0x0` — while class fields stay object-pointer-relative (header
  included) and statics stay static-block-relative; the header's
  `// Conventions:` block states all four scopes. Zero-valued value-type
  instance fields are expected: every enum `_value` (5,285 on MAX) plus
  struct fields that sit at value-type offset `0x0` (751 on MAX).
- The `InitBase` chain derivation covers both pointer sizes: the instruction
  walk resolves FFN v8a (`InitBase 0xA98DF40`) and v7a (`InitBase 0xA3F8604`,
  GOT `0xA1612C4`, StaticClass `0x5C`, InitField `0x30`, InitFlag `0x74`), and
  protected v23+ builds fall back to the metadataUsages descriptor chain
  (CODM: `InitBase 0x10495DD0`, `InitHelper 0x73F2E30`, `StaticClass 0x78`,
  `InitField 0x70`, `InitTail 0x7117D74`, `UsageDest 0xE408`). Only when no
  chain resolves does the header emit `InitBase = 0x0;  // not derived: ...`
  plus the remaining BASE constants.
- CODM v23 registration tables are zone-encoded: type slots split into
  block1 / pos / mixed zones (mixed rows row-shuffled and XOR `0x9E9E9E9E`),
  and `sizes` / `fieldOffsets` rows decode the same zone rule per 32-bit word
  (rows straddling `0x4000`/`0x10000` boundaries mix both encodings). All
  275,104 type slots decode (0 invalid), all 53,219 `sizes` rows pass the
  plausibility gate, and every field-bearing type resolves
  (`fieldOffsets` 38,127, `enum` 5,648, `layout` 1,062 — 0 stride);
  `dump.cs` carries 0 `?` names. A few v23 metadata tables (typedef declaring
  type, generic-parameter flags, assembly name/culture/public-key fields,
  image p5/p6 semantics) are still decoded best-effort; none of them change
  the emitted counts or addresses.
