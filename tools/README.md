# tools/

Command-line helpers behind the GUI. Every script resolves the repository root
from its own `__file__`, so the folder can be cloned anywhere.

| Script | Purpose | Run |
|--------|---------|-----|
| `build_offsets.py` | Builds the full generic metadata-driven `Offsets.hpp` for every target (MAX v8a included): BASE constants, InitBase chain when derived, `// Conventions:` block, one constant per resolved non-literal field offset — class fields object-pointer-relative, struct/enum fields struct-relative, statics static-block-relative (used by `gen_static.py` and the GUI). Legacy `rewrite()` keeps the canonical 401-label template lock for unit tests. | `python tools/build_offsets.py` (MAX full `outputs_v8a/Offsets.hpp`) |
| `labels.py` | Parser for the canonical `Offsets.hpp` label list. | `python tools/labels.py` |
| `gen_static.py` | Full static pipeline for any pair (defaults to `input/` → `outputs_v8a/`): `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h`, typed metadata/ELF copies + `Offsets.hpp` (full generic field-offset header for every target). | `python tools/gen_static.py [so] [global-metadata.dat] [outdir] [va_base] [label]` (or legacy `[outdir]`) |
| `derive_runtime.py` | Runtime offset derivation for FFMAX, FFN and CODM: offline static-pair derivation (`--offline`), live ADB attach + image/metadata dump + structural cross-check (`--pid`, `--pull-static`, `--no-static`), or saved-dump replay (`--reuse-dump`). Writes `runtime_derived.json` (`phantom-dumper/runtime-derived/v1`) + `RUNTIME_OFFSETS.md` under `outputs_runtime/<slug>/` (gitignored), with live/reuse `dumps/` and reference `cross_check`. | `python tools/derive_runtime.py --target {ffmax,ffn,codm,all} [--offline / --pid PID / --reuse-dump] [--out DIR]` |
| `probe.py` | Auto-discovers `Il2CppCodeRegistration` / `Il2CppMetadataRegistration` (v23–v31, ELF32/ELF64) and proves the type table decodes. | `python tools/probe.py [so] [global-metadata.dat]` |
| `verify_output.py` | Structural checks over `outputs_v8a/dump.cs` (line endings, declarations, fields, methods, RVA headers). | `python tools/verify_output.py` |
| `verify_json.py` | Schema + cross-file check of `script.json`, `stringliteral.json` against `dump.cs` and the target ELF (VA base inferred; default `outputs_v8a/` + `input/libil2cpp.so`). | `python tools/verify_json.py [outdir] [so_path]` |
| `verify_offsets.py` | Structural + locked-size/counts/SHA-256 verifier for the generic `outputs_v8a/Offsets.hpp`: CRLF-only, unique identifiers, zero `?`, conventions + prologue blocks, enum `_value = 0x0`, 40,714 type blocks / 264,978 field constants / 12 BASE constants, InitBase derived. Optional path checks structure for any generated generic header. | `python tools/verify_offsets.py [path]` |
| `ida_export.py` | IDAPython export script. Run inside IDA Pro 9.x via *File → Script file…* after auto-analysis; writes `ida/ida_export.json`, `ida/functions.tsv`, `ida/ida_export.txt`. Reads optional `ida/ida_targets.json` (written by `python -m core.ida_bridge manifest [so] [md] [out]`); falls back to the MAX v8a targets/probes. | inside IDA |
| `ida_http.py` | Minimal Streamable-HTTP MCP client for the local `ida-mcp` server (used by **Pull IDA Export**). | `python tools/ida_http.py tools` |
| `templates/Offsets.hpp` | Canonical 47,736 B v7 Offsets template (401 labels, CRLF); locked legacy unit-test fixture. **Do not reformat** — the template lock and legacy rewrite hashes depend on these bytes. | — |
| `ref/` | Vendored read-only C# format references from Perfare/Il2CppDumper (MIT). | — |

Requirements: Python 3.11+, `capstone==5.0.9` (InitBase walk, VM Finder);
`cryptography` or `pycryptodome` only when decoding ACE-protected metadata.
Missing packages are auto-installed through pip on first use (`core/deps.py`).
