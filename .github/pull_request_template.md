## Summary

<!-- What does this PR change and why? Link the issue: Fixes #123 -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Engine / tooling improvement
- [ ] Documentation
- [ ] Tests / CI / repo maintenance
- [ ] Breaking change (describe impact below)

## What changed

<!-- Bullet list of the concrete changes. -->

## Verification

<!-- Paste the relevant command output. Delete rows that do not apply. -->

| Check | Result |
|-------|--------|
| `python -m compileall -q app.py core tools tests` | |
| `python -m unittest discover -s tests -v` (23 tests) | |
| `python app.py --selftest` (44 checks, needs MAX `input/` pair) | |
| `python tools/verify_offsets.py` (`errors=0`) | |
| `python tools/verify_output.py` / `verify_json.py` | |

## Locked hashes

- [ ] This PR does not change any locked output, template or evidence hash listed in `docs/verification.md`.
- [ ] If it does, `docs/verification.md` and `tests/test_repo.py` are updated together and the reason is explained below.

## Checklist

- [ ] No machine-specific paths were added (paths resolve from `__file__` / repo root).
- [ ] No large binaries or generated outputs (`input*/`, `outputs_*/`, `settings.json`) are committed.
- [ ] Docs (`README.md`, `docs/*.md`, `tools/README.md`, `CHANGELOG.md`) are updated where behavior changed.
- [ ] New code follows the repository conventions in `CONTRIBUTING.md`.
- [ ] My contribution is licensed under the MIT License and follows the Code of Conduct.
