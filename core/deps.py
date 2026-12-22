# language: Python 3.11, file: core/deps.py
# Runtime dependency bootstrap: auto-installs missing pip packages on first use.
# *pip runs in a child process with hidden console on Windows GUI launches
#  (CREATE_NO_WINDOW); on PEP 668 externally-managed Pythons pip refuses to
#  install, so ensure() raises RuntimeError and callers degrade gracefully
#  (dump still ships, InitBase noted not derived, ACE reports the pip error).*
from __future__ import annotations

import importlib
import os
import subprocess
import sys
import threading

CAPSTONE_SPEC = "capstone==5.0.9"
CRYPTO_SPECS = (("cryptography", "cryptography>=42"),
                ("Crypto", "pycryptodome>=3.20"))

_lock = threading.Lock()
_installed: list[str] = []


def install_events() -> list[str]:
    """Packages installed by ensure() in this process."""
    return list(_installed)


def _run(cmd: list[str], timeout: int = 600):
    env = os.environ.copy()
    env.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout, env=env, creationflags=flags)


def _pip_install(spec: str) -> None:
    proc = _run([sys.executable, "-m", "pip", "install", "--no-input", spec])
    blob = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 and "No module named pip" in blob:
        boot = _run([sys.executable, "-m", "ensurepip", "--upgrade"])
        if boot.returncode == 0:
            proc = _run([sys.executable, "-m", "pip", "install", "--no-input", spec])
            blob = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        tail = " ".join(blob.strip().split())[-280:]
        raise RuntimeError("pip install %s failed (exit %d): %s" % (
            spec, proc.returncode, tail or "no output"))


def ensure(module: str, spec: str | None = None):
    """Import module, auto-installing spec through pip first when missing."""
    try:
        return importlib.import_module(module)
    except ImportError:
        with _lock:
            try:
                return importlib.import_module(module)
            except ImportError:
                target = spec or module
                _pip_install(target)
                importlib.invalidate_caches()
                try:
                    mod = importlib.import_module(module)
                except ImportError as exc:
                    raise RuntimeError("installed %s but import %s failed: %s" % (
                        target, module, exc)) from exc
                _installed.append(target)
                return mod


def bootstrap(log=None) -> dict:
    """Verify/auto-install capstone plus one AES backend for ACE metadata."""
    errors: list[str] = []
    result = {"capstone": False, "crypto": None, "errors": errors}
    before = len(_installed)
    try:
        ensure("capstone", CAPSTONE_SPEC)
        result["capstone"] = True
    except Exception as exc:
        errors.append("capstone: %s" % exc)
    for module, spec in CRYPTO_SPECS:
        try:
            ensure(module, spec)
            result["crypto"] = module
            break
        except Exception as exc:
            errors.append("%s: %s" % (module, exc))
    if log:
        for spec in _installed[before:]:
            log("[deps] installed %s" % spec)
        for err in errors:
            log("[deps] auto-install unavailable: %s" % err)
    return result
