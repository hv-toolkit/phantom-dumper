# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.1.x   | Yes       |
| < 1.1   | No        |

## Reporting a vulnerability

Report vulnerabilities in Phantom Dumper privately through **GitHub Security
Advisories** on this repository (Security tab → *Report a vulnerability*). Do not
open a public issue, and do not attach copyrighted game binaries to the report.
Include:

- the affected file or component (for example `core/xapk.py`, `core/ace.py`),
- Python and capstone versions and the OS,
- a minimal crafted input or step-by-step reproduction,
- the impact you believe it has.

**Response targets:** acknowledgment within 72 hours, an initial assessment
within 7 days, and a fix or coordinated disclosure plan after triage. Credit is
given in the advisory unless you prefer otherwise.

## Scope

In scope — the tool's own handling of untrusted files and environments:

- **Archive handling** (`core/xapk.py`): nested split names, path traversal in
  members, zip bombs / decompression limits, temp-file cleanup.
- **Binary parsers** (`core/elf.py`, `core/metadata.py`, `core/ace.py`,
  `core/layout.py`, `core/il2cpp.py`): out-of-bounds reads, integer overflow,
  unbounded allocation or hangs on malformed ELF/metadata inputs.
- **Live memory dumper** (`core/memdump.py`): PID / process handling, output
  path construction, buffer bounds on cross-process reads.
- **IDA bridge** (`core/ida_bridge.py`, `tools/ida_http.py`): subprocess
  argument handling, HTTP endpoint/session handling, JSON parsing of export
  files.
- **Output path handling** in `tools/build_offsets.py`, `tools/gen_static.py`
  and `app.py` (for example settings values that escape the intended folder).

Out of scope:

- Vulnerabilities in the games, engines or binaries you analyze with Phantom
  Dumper (report those to their vendors).
- Bugs in IDA Pro, capstone, `cryptography`/`pycryptodome`, or the optional
  `ida-mcp` server (report upstream).
- The content of generated dumps (`dump.cs`, `script.json`, …) — outputs are
  data produced from your inputs.

## Hardening notes for users

- Analyze untrusted samples in a disposable VM or analysis account; `core.xapk`
  extracts nested archives and `core.elf`/`core.metadata` parse attacker-provided
  binaries by design.
- `python -m core.ida_bridge pull` starts a subprocess against `IDA_MCP_URL`
  (default `http://127.0.0.1:8737/mcp`); keep that endpoint on localhost.
- The GUI's live-attach path reads another process's memory and normally
  requires the same privilege level as that process.
