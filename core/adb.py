# language: Python 3.11, file: core/adb.py
# ADB client wrapper for emulator attach: binary discovery (PATH, Android SDK
# platform-tools, bundled adb in LDPlayer / BlueStacks / MuMu / Nox / MEmu),
# subprocess runner with hard timeouts, `adb devices -l` parsing, endpoint
# connect probes, shell / exec-out / pull / install / install-multiple, and a
# structured AdbError carrying a hint + failure code.
# *Windows GUI launches must pass CREATE_NO_WINDOW or every adb call flashes a
#  console window; binary reads (exec-out) must never go through `adb shell`
#  because the shell PTY rewrites LF -> CRLF and corrupts /proc/<pid>/mem.*
from __future__ import annotations

import os
import re
import shutil
import subprocess

CREATE_NO_WINDOW = 0x08000000


class AdbError(RuntimeError):
    """Structured ADB failure: message + optional hint + machine code."""

    def __init__(self, message: str, hint: str | None = None, code: str | None = None,
                 output: str | None = None):
        super().__init__(message)
        self.hint = hint
        self.code = code
        self.output = output


def adb_candidates() -> list[str]:
    """Existing adb executables in priority order (explicit env first)."""
    out: list[str] = []

    def add(path: str):
        if not path:
            return
        p = os.path.normpath(path)
        if p not in out and os.path.isfile(p):
            out.append(p)

    env = os.environ
    add(env.get("ADB_PATH", "").strip())
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = env.get(var, "").strip()
        if root:
            add(os.path.join(root, "platform-tools", "adb.exe" if os.name == "nt" else "adb"))
    which = shutil.which("adb")
    if which:
        add(which)
    if os.name == "nt":
        exe = "adb.exe"
        local = env.get("LOCALAPPDATA") or os.path.join(env.get("USERPROFILE", ""), "AppData", "Local")
        add(os.path.join(local, "Android", "Sdk", "platform-tools", exe))
        pf = env.get("ProgramFiles") or r"C:\Program Files"
        pf86 = env.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
        for base in (pf, pf86):
            add(os.path.join(base, "Android", "platform-tools", exe))
            add(os.path.join(base, "BlueStacks_nxt", "HD-Adb.exe"))
            add(os.path.join(base, "BlueStacks", "HD-Adb.exe"))
            add(os.path.join(base, "Netease", "MuMuPlayer-12.0", "shell", exe))
            add(os.path.join(base, "Netease", "MuMu Player 12", "shell", exe))
            add(os.path.join(base, "Netease", "MuMuPlayer", exe))
            add(os.path.join(base, "Nox", "bin", exe))
            add(os.path.join(base, "Nox", "bin", "nox_adb.exe"))
            add(os.path.join(base, "Microvirt", "MEmu", exe))
            add(os.path.join(base, "LDPlayer", "LDPlayer9", exe))
            add(os.path.join(base, "LDPlayer", "LDPlayer4.0", exe))
        for drive in ("C:", "D:", "E:"):
            add(os.path.join(drive + "\\", "LDPlayer", "LDPlayer9", exe))
            add(os.path.join(drive + "\\", "LDPlayer", "LDPlayer4.0", exe))
            add(os.path.join(drive + "\\", "changzhi", "LDPlayer", exe))
    else:
        add(os.path.expanduser("~/Android/Sdk/platform-tools/adb"))
        add("/usr/bin/adb")
        add("/usr/local/bin/adb")
        add(os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"))
    return out


def find_adb(explicit: str | None = None) -> str:
    """Resolve an adb executable or raise AdbError(adb_missing) with a hint."""
    if explicit:
        p = os.path.abspath(os.path.expanduser(explicit.strip().strip('"')))
        if os.path.isfile(p):
            return p
        raise AdbError(
            "ADB executable not found: %s" % p,
            code="adb_missing",
            hint="Point ADB path at adb.exe (Android platform-tools) or clear it to auto-detect.")
    found = adb_candidates()
    if found:
        return found[0]
    raise AdbError(
        "ADB executable not found — install Android platform-tools or an emulator with bundled adb",
        code="adb_missing",
        hint=("Checked PATH, ADB_PATH, ANDROID_HOME/ANDROID_SDK_ROOT, "
              "%LOCALAPPDATA%\\Android\\Sdk\\platform-tools and common "
              "LDPlayer / BlueStacks / MuMu / Nox / MEmu folders; set ADB path in "
              "Settings (or --adb) to override."))


DEVICE_STATES = ("device", "offline", "unauthorized", "recovery", "sideload",
                 "bootloader", "authorizing", "connecting", "host")


def parse_devices(text: str) -> list[dict]:
    """Parse `adb devices -l` output into dicts."""
    out: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("*") or line.lower().startswith("list of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if state not in DEVICE_STATES and not state.isalpha():
            continue
        details: dict[str, str] = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                details[k] = v
        out.append({
            "serial": serial, "state": state, "details": details,
            "model": details.get("model", ""), "device": details.get("device", ""),
            "product": details.get("product", ""),
            "transport_id": details.get("transport_id", ""),
        })
    return out


INSTALL_FAILURE_HINTS = {
    "INSTALL_FAILED_VERSION_DOWNGRADE": (
        "A newer version is installed — allow downgrade (-d, on by default) or "
        "uninstall the app first (`adb uninstall <pkg>`)."),
    "INSTALL_FAILED_UPDATE_INCOMPATIBLE": (
        "Existing install was signed with a different key — uninstall it first "
        "(`adb uninstall <pkg>`) then install again."),
    "INSTALL_FAILED_ALREADY_EXISTS": (
        "Package already exists — reinstall with -r or uninstall it first."),
    "INSTALL_FAILED_INSUFFICIENT_STORAGE": (
        "Emulator storage is full — free space (or increase the emulator data "
        "partition) and retry."),
    "INSTALL_FAILED_NO_MATCHING_ABIS": (
        "No native library matches the emulator CPU ABI — use an emulator with "
        "ARM translation (LDPlayer/BlueStacks/MuMu/Nox/MEmu) or a build with "
        "matching libs."),
    "INSTALL_FAILED_INVALID_APK": (
        "The APK is corrupt or signed incorrectly — re-download the bundle."),
    "INSTALL_FAILED_TEST_ONLY": (
        "APK is marked testOnly — install with -t (the installer retries automatically)."),
    "INSTALL_FAILED_OLDER_SDK": (
        "Emulator Android version is older than the app's minSdk — use a newer emulator image."),
    "INSTALL_FAILED_MISSING_FEATURE": (
        "The app requires a hardware feature the emulator does not expose."),
    "INSTALL_FAILED_DEPRECATED_SDK_VERSION": (
        "App targets an SDK the emulator rejects — use a different emulator image."),
    "INSTALL_FAILED_USER_RESTRICTED": (
        "Install blocked by a device/emulator restriction — enable 'Install via "
        "USB' / unknown sources in the emulator."),
    "INSTALL_FAILED_ABORTED": (
        "Install was aborted on the device — confirm the install prompt on screen and retry."),
    "INSTALL_FAILED_INTERNAL_ERROR": (
        "Internal package manager error — restart the emulator or free storage, then retry."),
    "INSTALL_PARSE_FAILED_NOT_APK": (
        "File is not an APK — check the archive path."),
    "INSTALL_PARSE_FAILED_MANIFEST_MALFORMED": (
        "APK manifest is malformed — the bundle is corrupt or repacked incorrectly."),
}


def parse_install_output(text: str, rc: int = 0) -> dict:
    """Classify adb install output -> {ok, code, message, hint}."""
    text = text or ""
    m = re.search(r"Failure\s*\[([^\]]+)\]", text)
    code = None
    message = None
    hint = None
    if m:
        body = m.group(1).strip()
        code = body.split(":", 1)[0].strip()
        message = body
        hint = INSTALL_FAILURE_HINTS.get(code)
    ok = bool(m is None and ("success" in text.lower()))
    if not m and rc != 0:
        ok = False
        message = " ".join(text.split())[-300:] or ("adb install exited %d" % rc)
        hint = hint or ("Check the device is online and the bundle matches the emulator "
                        "ABI / Android version.")
    if not m and rc == 0 and not ok and text.strip():
        # adb sometimes prints only "Performing Streamed Install" without Success
        ok = False
        message = " ".join(text.split())[-300:]
    return {"ok": ok, "code": code, "message": message, "hint": hint}


class Adb:
    """Thin subprocess wrapper around one adb executable."""

    def __init__(self, path: str | None = None):
        self.path = find_adb(path)

    # ---------------------------------------------------------------- process
    def run(self, args: list, serial: str | None = None, timeout: float = 30,
            binary: bool = False, check: bool = True, stdin_bytes: bytes | None = None):
        cmd = [self.path]
        if serial:
            cmd += ["-s", str(serial)]
        cmd += [str(a) for a in args]
        kwargs = {"input": stdin_bytes, "capture_output": True, "timeout": timeout,
                  "creationflags": CREATE_NO_WINDOW if os.name == "nt" else 0}
        if binary:
            kwargs["text"] = False
        else:
            kwargs["text"] = True
            kwargs["encoding"] = "utf-8"
            kwargs["errors"] = "replace"
        try:
            proc = subprocess.run(cmd, **kwargs)
        except FileNotFoundError:
            raise AdbError("ADB executable not found: %s" % self.path, code="adb_missing",
                           hint="Install Android platform-tools or set the ADB path.")
        except subprocess.TimeoutExpired:
            op = args[0] if args else "?"
            raise AdbError("adb %s timed out after %ss" % (op, timeout), code="timeout",
                           hint="The device/emulator did not respond — check that it is running "
                                "and `adb devices` shows it online.")
        except OSError as exc:
            raise AdbError("failed to launch adb: %s" % exc, code="launch_failed",
                           hint="Check the ADB executable path and permissions.")
        if check and proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
            out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
            blob = " ".join((out + " " + err).split())[-400:]
            raise AdbError("adb %s failed (exit %d): %s" % (
                args[0] if args else "?", proc.returncode, blob or "no output"),
                code="exit", output=blob)
        return proc

    # ---------------------------------------------------------------- server
    def version(self) -> str:
        proc = self.run(["version"], timeout=10, check=False)
        text = proc.stdout if isinstance(proc.stdout, str) else ""
        return text.splitlines()[0].strip() if text else ""

    def start_server(self, timeout: float = 20) -> None:
        proc = self.run(["start-server"], timeout=timeout, check=False)
        if proc.returncode != 0:
            blob = " ".join(((proc.stdout or "") + " " + (proc.stderr or "")).split())[-300:]
            raise AdbError("adb start-server failed (exit %d): %s" % (proc.returncode, blob or "no output"),
                           code="server_failed",
                           hint="Another process may hold port 5037 — run `adb kill-server` and retry.")

    def kill_server(self) -> None:
        self.run(["kill-server"], timeout=15, check=False)

    # ---------------------------------------------------------------- devices
    def devices(self, timeout: float = 20) -> list[dict]:
        proc = self.run(["devices", "-l"], timeout=timeout, check=False)
        if proc.returncode != 0:
            blob = " ".join(((proc.stdout or "") + " " + (proc.stderr or "")).split())[-300:]
            raise AdbError("adb devices failed (exit %d): %s" % (proc.returncode, blob or "no output"),
                           code="devices_failed", hint="Run `adb kill-server` then retry.")
        return parse_devices(proc.stdout or "")

    def connect(self, hostport: str, timeout: float = 5) -> tuple[bool, str]:
        proc = self.run(["connect", hostport], timeout=timeout, check=False)
        blob = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        low = blob.lower()
        ok = ("connected to" in low or "already connected" in low) and "cannot connect" not in low \
            and "failed to connect" not in low and "unable to connect" not in low
        return ok, blob

    def disconnect(self, hostport: str, timeout: float = 5) -> None:
        self.run(["disconnect", hostport], timeout=timeout, check=False)

    # ---------------------------------------------------------------- shell
    def shell(self, serial: str, command: str, timeout: float = 30, check: bool = True) -> str:
        proc = self.run(["shell", command], serial=serial, timeout=timeout, check=check)
        return proc.stdout or ""

    def exec_out(self, serial: str, command: str, timeout: float = 30) -> tuple[int, bytes, str]:
        """Binary-safe command output (no PTY newline translation)."""
        proc = self.run(["exec-out", command], serial=serial, timeout=timeout,
                        binary=True, check=False)
        out = proc.stdout if isinstance(proc.stdout, bytes) else (proc.stdout or b"").encode()
        err = proc.stderr.decode("utf-8", "replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
        return proc.returncode, out, err

    # ---------------------------------------------------------------- files
    def pull(self, serial: str, remote: str, local: str, timeout: float = 600) -> str:
        proc = self.run(["pull", remote, local], serial=serial, timeout=timeout, check=False)
        blob = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        if proc.returncode != 0 or not os.path.exists(local):
            raise AdbError("adb pull %s failed: %s" % (remote, " ".join(blob.split())[-300:] or "no output"),
                           code="pull_failed",
                           hint="Check the remote path exists and the device is still online.")
        return blob

    def push(self, serial: str, local: str, remote: str, timeout: float = 600) -> str:
        proc = self.run(["push", local, remote], serial=serial, timeout=timeout, check=False)
        blob = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        if proc.returncode != 0:
            raise AdbError("adb push %s failed: %s" % (local, " ".join(blob.split())[-300:] or "no output"),
                           code="push_failed")
        return blob

    # ---------------------------------------------------------------- install
    def install(self, serial: str, apk_path: str, flags: list[str] | None = None,
                timeout: float = 900):
        args = ["install"] + list(flags or []) + [apk_path]
        return self.run(args, serial=serial, timeout=timeout, check=False)

    def install_multiple(self, serial: str, apk_paths: list[str], flags: list[str] | None = None,
                         timeout: float = 900):
        args = ["install-multiple"] + list(flags or []) + list(apk_paths)
        return self.run(args, serial=serial, timeout=timeout, check=False)
