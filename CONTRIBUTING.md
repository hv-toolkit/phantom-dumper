# Contributing to Phantom Dumper

Thanks for taking the time to improve the project. This guide covers the
development setup, the checks every change must pass, and the conventions used
across the codebase.

## Development setup

```powershell
git clone https://github.com/hv-toolkit/phantom-dumper.git
cd phantom-dumper
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Requirements: Python 3.11+, `capstone==5.0.9`. Optional: `cryptography` or
`pycryptodome` for ACE-protected metadata; `tkinter` (bundled with the
python.org Windows installer, `python3-tk` on Linux) for the GUI.

The offline unit tests run on a fresh clone with no large files. The GUI
selftest (`python app.py --selftest`) and the full verifiers need the untracked
Free Fire MAX 2.135.1 pair under `input/` — see
[`docs/verification.md`](docs/verification.md) for the exact hashes.

## Where things live

| Area | Files |
|------|-------|
| GUI, worker queue, selftest | `app.py` |
| ELF / metadata / ACE / layout / runtime view | `core/elf.py`, `core/metadata.py`, `core/ace.py`, `core/layout.py`, `core/il2cpp.py` |
| Discovery and search | `core/finders.py` |
| Output writers | `core/dumpers.py` |
| XAPK importer | `core/xapk.py` |
| Live memory dumper | `core/memdump.py` |
| IDA bridge | `core/ida_bridge.py`, `tools/ida_export.py`, `tools/ida_http.py` |
| `Offsets.hpp` builder and template | `tools/build_offsets.py`, `tools/labels.py`, `tools/templates/Offsets.hpp` |
| Verifiers and probes | `tools/verify_offsets.py`, `tools/verify_output.py`, `tools/verify_json.py`, `tools/probe.py` |
| `core/emulator.py` | Emulator attach / auto-start / runtime dump | Unit tests + `python -m core.emulator selftest` (33 checks) |
| `core/deps.py` | Runtime dependency bootstrap | Unit tests (`DepsTests` auto-install and pip-failure paths) |
| `core/memdump.py` | Live memory dumper | Unit tests + `python -m core.memdump selftest` (needs the MAX input pair) |
| `tools/derive_runtime.py` | Runtime offset derivation CLI | Unit tests + `python tools/derive_runtime.py --target all --offline --out <temp>` |
| Tests | `tests/test_repo.py` |
| Docs | `README.md`, `docs/*.md`, `tools/README.md` |

Architecture details and extension points: [`docs/architecture.md`](docs/architecture.md).

## Checks before opening a pull request

| Change touches | Required checks |
|----------------|-----------------|
| Anything | `python -m unittest discover -s tests -v` (50 tests) and `python -m compileall -q app.py core tools tests` |
| `core/elf.py`, `core/metadata.py`, `core/ace.py`, `core/layout.py`, `core/il2cpp.py`, `core/dumpers.py`, `core/finders.py`, `app.py` | Above + `python app.py --selftest` (51 checks, requires the MAX input pair) against the reference hashes |
| `tools/build_offsets.py`, `tools/templates/Offsets.hpp` | Unit tests + `python tools/build_offsets.py` + `python tools/verify_offsets.py` (`errors=0`, SHA-256 unchanged) |
| `core/xapk.py` | Unit tests (synthetic dual-ABI bundle) + selftest XAPK import steps |
| Docs only | Link check by eye; no code checks needed |

Never commit the large ignored directories (`input*/`, `outputs_*/`) or
`settings.json`. If a change requires a new locked hash, update
`docs/verification.md` and the constants in `tests/test_repo.py` together in the
same PR and explain why the bytes changed.

## Conventions

- **Python 3.11+**, standard library first. `capstone` is the only required
  third-party dependency; crypto backends stay optional.
- 4-space indentation, LF line endings (`.editorconfig` enforces this).
  `run.bat` is CRLF; `tools/templates/Offsets.hpp`, `ida/*.json`, `ida/*.txt`
  and `runtime_*/*` are byte-locked and must not be normalized (see
  `.gitattributes`).
- No machine-specific absolute paths in source. Resolve the repository root
  from `__file__`; filesystem settings are stored relative to the root and
  resolved by `resolve_setting_path()` in `app.py`.
- Pointer-size generic code: never hardcode 8-byte table slots in engine code —
  use `elf.ptr_size`.
- Errors as values or explicit exceptions with context; worker handlers in
  `app.py` catch and log to the Pipeline Console; every failure ends with a
  clean message, never a bare traceback dialog.
- Deterministic output: any change to an output writer must state its effect on
  the locked hashes.
- Keep docstrings and comments focused on mechanism (why, gotchas, version
  pins) rather than narration.

## Commit messages and PRs

- Use short imperative subjects (`xapk: keep arm64-v8a preferred when arm64 exists`).
- One logical change per PR. Fill in the PR template: summary, type of change,
  checks run with their results, and any hash changes.
- Reference issues with `Fixes #123` / `Relates to #123`.
- By contributing, you agree your changes are licensed under the MIT License
  and that you will follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting bugs and requesting features

Use the issue templates in `.github/ISSUE_TEMPLATE/`. Include the Python and
capstone versions, the target build/ABI/metadata version if relevant, the exact
command or GUI action, and the console output. Never attach copyrighted game
binaries; a hash and offsets are enough.

Security problems in the tool itself go through
[`SECURITY.md`](SECURITY.md), not public issues.
