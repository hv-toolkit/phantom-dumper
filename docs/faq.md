# FAQ

### Why are `input/` and `outputs_*/` missing after cloning?

They are large (multi-GB) target binaries and generated dumps, so they are
gitignored. The repository tracks the engine, tools, tests, docs, canonical
template, IDA export and the small runtime-capture packages. Locked hashes for
every generated file are in [`docs/verification.md`](verification.md) so you can
confirm a local rebuild.

### What do I need to reproduce the reference outputs byte-for-byte?

- `input/libil2cpp.so` — Free Fire MAX 2.135.1 `arm64-v8a`, 182,689,016 B,
  SHA-256 `aa4e4fee…45c2f`
- `input/global-metadata.dat` — v31, 46,240,156 B, SHA-256
  `c7aa3a2f…2c9fb0`

Place them there and run `python tools/gen_static.py`, then
`python tools/build_offsets.py`. For the Free Fire 1.135.1 dual-ABI sets, place
the decoded pair under `input_ff/` as listed in
[`docs/verification.md`](verification.md#target-inputs-local-only-gitignored).

### Can I use a newer Free Fire MAX build?

Yes. Import the bundle (or point `elf_path` / `md_path` at the pair) and run the
pipeline. CR/MR discovery is per-binary. The canonical `Offsets.hpp` is only
generated for the MAX 2.135.1 v8a reference build (CR `0xA2BAD60`, MR
`0xA4397F0`, 45,107 typedefs, 64-bit); other builds log
`Offsets.hpp: skipped (MAX v8a reference template only; …)`.

### Which Python and libraries are required?

Python 3.11+ (tested on 3.11.9). `capstone==5.0.7` is required for the InitBase
Finder walk and VM Finder disassembly. For ACE-protected `global-metadata.dat`
(marker `0x12724394`), install `cryptography` or `pycryptodome`. Everything else
is the standard library (`tkinter` ships with the python.org Windows installer;
on Linux install `python3-tk`).

### Does it run on Linux/macOS?

The static engine, CLI tools and unit tests are cross-platform — CI runs them on
Ubuntu and Windows. The GUI (`app.py`) is tkinter and Windows-targeted in
practice (palette/fonts assume Segoe UI/Cascadia Mono are available; it still
starts on Linux with a display and tk). `core.memdump` live attach is Windows +
ELF64/AArch64-oriented. `tools/ida_export.py` needs IDA Pro.

### Is IDA Pro required?

No. Only the **IDA Pro bridge** (VM Finder IDA buttons, `tools/ida_export.py`,
`core.ida_bridge`, `tools/ida_http.py`) needs IDA Pro 9.x and, for the live pull
path, a local `ida-mcp` server. Everything else runs without IDA. The committed
`ida/ida_export.json` + `ida_export.txt` are the export from one IDA session
for the MAX v8a build.

### How does CR/MR auto-discovery work?

`core.finders.find_registrations()` scans for `Il2CppCodeRegistration` /
`Il2CppMetadataRegistration` candidates and validates them by decoding the
type table and resolving module names through the candidate structures. The
count/pointer slot offsets differ per layout (e.g., MAX v8a places
`codeGenModulesCount` at CR `+0x78`; FFN v7a uses 4-byte slots). The `cr` / `mr`
values in `settings.json` are probe/display anchors for the MAX build, not a
hard requirement for discovery.

### What is ACE metadata and why do I sometimes need `cryptography`?

Some `global-metadata.dat` files start with marker `0x12724394` instead of the
plain magic `0xFAB11BAF`. `core/ace.py` decodes them in memory: XOR-0x66 stripes
plus AES-128-CBC `0x800`-byte chunks on `[0x1000, 0x5000)`, then normalizes the
header to v29. That AES step needs `cryptography` or `pycryptodome`. Free Fire
1.135.1's original metadata is ACE-protected; the `input_ff/global-metadata.dat`
in the doc tables is the already-decoded v29 copy.

### Why is `Offsets.hpp` only produced for one build?

It is a line-by-line rewrite of the canonical 401-label `Offsets.hpp` template,
whose labels and comments are specific to the MAX v8a reference layout. The
builder therefore runs only when the loaded target matches the reference
(CR/MR values, 45,107 type defs, 64-bit). For other builds the engine still
produces `dump.cs`, `script.json`, `stringliteral.json` and `il2cpp.h`.

### `app.py --selftest` fails on a fresh clone — is that expected?

Yes, if `input/libil2cpp.so` / `input/global-metadata.dat` are not present. The
selftest drives the real workers against the MAX reference pair. On a fresh
clone run `python -m unittest discover -s tests -v` (13 tests, no large inputs).
Once the pair is in `input/`, run `python app.py --selftest` for the 44-check
GUI test.

### `verify_output.py` / `verify_json.py` fail after I changed something — why?

They verify the reference set in `outputs_v8a/`. Regenerate it with
`python tools/gen_static.py`, then rerun them. `verify_offsets.py` checks the
bytes of `outputs_v8a/Offsets.hpp` against the canonical template, so any
unintended edit to the template or `NEW_OFFSETS` is reported as an error.

### What about the `verify_map.py` / `audit_final.py` / `smoke_il2cpp.py` scripts mentioned in older notes?

They were development-only checks that depended on throwaway `.pkl` files and
were removed with the rest of the session scratch. Their invariants are now
covered by `tests/test_repo.py` and `tools/verify_offsets.py` (see
[`docs/verification.md`](verification.md)).

### Why do the `RUNTIME_OFFSETS.md` files contain `�?"` and similar characters?

The capture console emitted arrows/em-dashes through a non-UTF-8 code page, and
the files were preserved byte-for-byte as captured evidence. The JSON files are
clean UTF-8. Hashes for all nine runtime files are locked in
[`docs/verification.md`](verification.md#runtime-capture-packages-tracked).

### Do the runtime capture packages affect the tool?

No. They are archival evidence (RVA coordinates, InitBase chains, class
layouts, live values, raw maps/hexdumps) and are tracked only because they are
small. See [`docs/runtime-capture.md`](runtime-capture.md).

### How do I add a new target/build?

1. Import the XAPK/APK (`Import XAPK`) or set `elf_path` / `md_path` in
   **Settings**.
2. Choose the ABI (`Auto` reads the ELF header).
3. Press **⚡ Full Auto Pipeline** (or run the three steps).
4. If the build is unusual, adjust `va_base`, `cr`, `mr`, `initbase_rva`,
   `static_class` or `initbase` in Settings. New registration layouts belong in
   `core.finders.find_registrations()`; see
   [`docs/architecture.md`](architecture.md#extension-points).

### Why does the header show `CR3: 0x9FFA9000 | IL2CPP: 0xA80AC000`?

Those are the display values configured in `settings.json` (`cr3`, `va_base`)
for the MAX reference build. `va_base` is added to RVAs when emitting VAs;
`cr3` is purely a header readout.

### Where do I report a bug or a security issue?

Bugs and feature requests: GitHub issues (templates provided). Security
problems in the tool itself (for example, archive handling in `core/xapk.py`):
see [`SECURITY.md`](../SECURITY.md) — use GitHub Security Advisories, not a
public issue.
