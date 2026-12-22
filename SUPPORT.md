# Support

Need help running or extending Phantom Dumper? Start here.

## Read first

| Question | Document |
|----------|----------|
| What is it and how do I start? | [README](README.md) |
| GUI tour, CLI reference, settings, troubleshooting | [docs/usage.md](docs/usage.md) |
| Engine internals and extension points | [docs/architecture.md](docs/architecture.md) |
| Test gates, locked hashes, CI, reproducing the baseline | [docs/verification.md](docs/verification.md) |
| Runtime offset derivation CLI (offline / live / reuse-dump) | [tools/README.md](tools/README.md#tools) |
| Runtime capture method, per-package offsets, caveats | [docs/runtime-capture.md](docs/runtime-capture.md) |
| Common questions (missing `input/`, ACE, Python, Offsets.hpp, …) | [docs/faq.md](docs/faq.md) |
| Tool-by-tool CLI details | [tools/README.md](tools/README.md) |

## Getting help

- **Bug report** — open an issue with the *Bug report* template. Include the OS,
  Python version, capstone version, the exact command or GUI action, and the
  full console output. If it concerns a specific build, include the ELF/metadata
  sizes and SHA-256 (not the files).
- **Feature request** — open an issue with the *Feature request* template or
  start a GitHub Discussion if Discussions are enabled on the repository.
- **Security issue in the tool** — follow [SECURITY.md](SECURITY.md); do not
  open a public issue.

## What to expect

This is a volunteer-maintained project; responses are best-effort. Issues that
include reproduction steps, console output and hashes are resolved fastest.
Requests to analyze specific third-party game builds are out of scope — the
tool is designed so you can run the pipeline yourself on files you are
authorized to analyze.

## Quick self-check before filing

```powershell
python -m unittest discover -s tests -v     # 50 offline tests — must pass on any clone
python -m core.emulator selftest            # 33 checks — in-memory emulator/ADB fakes, no device
python app.py --selftest                    # 51 checks — needs the MAX reference pair in input/
python tools/verify_offsets.py              # errors=0 against the locked Offsets.hpp hash
```

If the unit tests pass on your machine but the selftest or verifiers fail, the
untracked `input*/` or `outputs_*/` copies are the usual cause — compare their
hashes with the tables in [docs/verification.md](docs/verification.md).
