# tools/

Command-line helpers behind the GUI. Every script resolves the repository root
from its own `__file__`, so the folder can be cloned anywhere.

| Script | Purpose | Run |
|--------|---------|-----|
| `build_offsets.py` | Rewrites `templates/Offsets.hpp` with the MAX 2.135.1 v8a offsets (401 labels, CRLF, Phantom Dumper header). | `python tools/build_offsets.py` |
| `labels.py` | Parser for the canonical `Offsets.hpp` label list. | `python tools/labels.py` |
| `gen_static.py` | Full static pipeline on `input/`: `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h` + `Offsets.hpp`. | `python tools/gen_static.py [outdir]` |
| `probe.py` | Auto-discovers `Il2CppCodeRegistration` / `Il2CppMetadataRegistration` and proves the type table decodes. | `python tools/probe.py` |
| `verify_output.py` | Structural checks over `outputs_v8a/dump.cs` (line endings, declarations, fields, methods, RVA headers). | `python tools/verify_output.py` |
| `verify_json.py` | Schema + cross-file check of `script.json`, `stringliteral.json` against `dump.cs` and the input ELF. | `python tools/verify_json.py` |
| `verify_offsets.py` | Byte-level verifier: `outputs_v8a/Offsets.hpp` vs. template — 482 CRLF lines, 401 rows, only documented value/identifier changes, zero errors expected. | `python tools/verify_offsets.py` |
| `ida_export.py` | IDAPython export script. Run inside IDA Pro 9.x via *File → Script file…* after auto-analysis; writes `ida/ida_export.json`, `ida/functions.tsv`, `ida/ida_export.txt`. | inside IDA |
| `ida_http.py` | Minimal Streamable-HTTP MCP client for the local `ida-mcp` server (used by **Pull IDA Export**). | `python tools/ida_http.py tools` |
| `templates/Offsets.hpp` | Canonical 47,736 B v7 Offsets template (401 labels, CRLF). **Do not reformat** — the locked output hash depends on these bytes. | — |
| `ref/` | Vendored read-only C# format references from Perfare/Il2CppDumper (MIT). | — |

Requirements: Python 3.11+, `capstone` 5.0.7 (InitBase walk, VM Finder);
`cryptography` or `pycryptodome` only when decoding ACE-protected metadata.
