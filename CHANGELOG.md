# Changelog

All notable changes to Phantom Dumper are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `README.md` redesigned with emoji section headers, status and activity badge
  rows, GitHub alert callouts, collapsible layout/settings sections, a task-list
  status block, an Auto Dump pipeline diagram, and a star/bug/docs footer.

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

[Unreleased]: https://github.com/hv-toolkit/phantom-dumper/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/hv-toolkit/phantom-dumper/releases/tag/v1.0.0
