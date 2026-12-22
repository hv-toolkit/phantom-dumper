# language: Python 3.11, file: core/emulator.py
# Emulator attach / install / runtime dump for Phantom Dumper.
#   - profiles + endpoint discovery for LDPlayer, BlueStacks, MuMu, Nox, MEmu,
#     Genymotion, Waydroid and Android AVD (TCP pre-check, then `adb connect`)
#   - APK / XAPK / APKM / APKS install: bundle manifest (manifest.json /
#     info.json / binary AXML AndroidManifest.xml), device-ABI + density split
#     selection, `adb install` / `adb install-multiple`, testOnly retry (-t)
#   - runtime dump: mode=memory reads /proc/<pid>/maps + /proc/<pid>/mem via
#     `adb exec-out dd` (root adbd or `su -c`), mode=installed pulls the
#     installed APK splits through `pm path` and extracts libil2cpp.so +
#     global-metadata.dat (no root); mode=auto tries memory then falls back
#   - optional static pipeline (dump.cs / script.json / stringliteral.json /
#     il2cpp.h / Offsets.hpp) on the dumped pair
# *`adb shell` runs through a PTY that rewrites LF -> CRLF and corrupts binary
#  data; every memory read and cmdline read goes through `adb exec-out`.*
from __future__ import annotations

import argparse
import bisect
import gzip
import io
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

from . import memdump, xapk
from .adb import (CREATE_NO_WINDOW, Adb, AdbError, adb_candidates, parse_devices,
                  parse_install_output)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "outputs_emu")


class EmulatorError(RuntimeError):
    """Structured emulator failure: message + optional hint + machine code."""

    def __init__(self, message: str, hint: str | None = None, code: str | None = None):
        super().__init__(message)
        self.hint = hint
        self.code = code


# ====================================================================== profiles / discovery
EMULATOR_PROFILES = [
    {"name": "LDPlayer",
     "endpoints": ["127.0.0.1:%d" % (5555 + 2 * n) for n in range(8)],
     "markers": ["ldplayer", "ldbox", "changzhi"], "ports": "5555+2n (n=0..7)"},
    {"name": "BlueStacks",
     "endpoints": ["127.0.0.1:%d" % (5555 + 10 * n) for n in range(6)],
     "markers": ["bluestacks", "bst"], "ports": "5555+10n (n=0..5)"},
    {"name": "MuMu",
     "endpoints": ["127.0.0.1:7555"] + ["127.0.0.1:%d" % (16384 + 32 * n) for n in range(6)],
     "markers": ["mumu", "nemu", "netease"], "ports": "7555, 16384+32n (n=0..5)"},
    {"name": "Nox",
     "endpoints": ["127.0.0.1:62001"] + ["127.0.0.1:%d" % p for p in range(62025, 62029)],
     "markers": ["nox"], "ports": "62001, 62025-62028"},
    {"name": "MEmu",
     "endpoints": ["127.0.0.1:%d" % (21503 + 10 * n) for n in range(5)],
     "markers": ["memu", "microvirt"], "ports": "21503+10n (n=0..4)"},
    {"name": "Genymotion",
     "endpoints": ["192.168.56.101:5555", "192.168.56.102:5555"],
     "markers": ["genymotion", "vbox86"], "ports": "192.168.56.10x:5555"},
    {"name": "Waydroid",
     "endpoints": ["192.168.240.112:5555"],
     "markers": ["waydroid"], "ports": "192.168.240.112:5555"},
    {"name": "Android AVD", "endpoints": [],
     "markers": ["sdk_gphone", "goldfish", "ranchu", "android sdk built for", "generic_x86"],
     "ports": "emulator-5554/5556/5558 (listed by adb devices)"},
]

DEVICE_STATE_HINTS = {
    "device": None,
    "offline": "emulator is still booting or the adb connection dropped — wait a few seconds and Scan again",
    "unauthorized": "confirm the 'Allow USB debugging' prompt inside the emulator (enable Developer options first)",
    "authorizing": "wait for the USB debugging authorization prompt in the emulator",
    "connecting": "connection still negotiating — Scan again in a moment",
    "recovery": "device is in recovery mode — boot Android normally",
    "sideload": "device is in sideload mode — reboot it into Android",
    "bootloader": "device is in bootloader/fastboot mode — boot Android normally",
    "host": "unexpected adb host entry — ignore",
}


def endpoint_candidates() -> list[dict]:
    """Every known emulator ADB endpoint, first profile wins on duplicates."""
    out: list[dict] = []
    seen: set[str] = set()
    for prof in EMULATOR_PROFILES:
        for ep in prof["endpoints"]:
            if ep in seen:
                continue
            seen.add(ep)
            host, port = ep.rsplit(":", 1)
            out.append({"endpoint": ep, "profile": prof["name"], "host": host, "port": int(port)})
    return out


def profile_for_endpoint(endpoint: str) -> str:
    ep = (endpoint or "").strip()
    for cand in endpoint_candidates():
        if cand["endpoint"] == ep:
            return cand["profile"]
    if ep.startswith("emulator-"):
        return "Android AVD"
    return ""


def tcp_open(host: str, port: int, timeout: float = 0.25) -> bool:
    """True if a TCP connect to host:port succeeds within `timeout`."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def describe_device(d: dict) -> dict:
    """Add profile + state hint to an `adb devices -l` dict."""
    out = dict(d)
    serial = out.get("serial", "")
    prof = out.get("profile") or profile_for_endpoint(serial)
    if not prof and serial.startswith("emulator-"):
        prof = "Android AVD"
    out["profile"] = prof or "Android device"
    out["state_hint"] = DEVICE_STATE_HINTS.get(out.get("state", ""))
    return out


def format_device(d: dict) -> str:
    """One-line device label: serial · profile · state[ · model]."""
    if "profile" not in d:
        d = describe_device(d)
    s = "%s · %s · %s" % (d.get("serial", "?"), d.get("profile", "?"), d.get("state", "?"))
    model = (d.get("model") or "").strip()
    if model:
        s += " · %s" % model
    return s


def discover(adb=None, log=None, probe_tcp: bool = True, tcp_check=None,
             connect_timeout: float = 4.0, tcp_timeout: float = 0.2) -> list[dict]:
    """List emulator/device endpoints: `adb devices -l` first, then TCP-probe
    the known emulator ports and `adb connect` the ones that answer."""
    say = log or (lambda *a: None)
    cli = adb if (adb is not None and not isinstance(adb, str)) else Adb(adb)
    devs = cli.devices()
    if probe_tcp:
        known = {d["serial"] for d in devs}
        check = tcp_check or (lambda h, p: tcp_open(h, p, tcp_timeout))
        connected = []
        for cand in endpoint_candidates():
            ep = cand["endpoint"]
            if ep in known:
                continue
            if not check(cand["host"], cand["port"]):
                continue
            say("[*] Probing %s (%s) ..." % (ep, cand["profile"]))
            try:
                ok, blob = cli.connect(ep, timeout=connect_timeout)
            except AdbError as exc:
                say("[!] adb connect %s: %s" % (ep, exc))
                continue
            if ok:
                connected.append(ep)
                say("[+] Connected %s (%s)" % (ep, cand["profile"]))
        if connected:
            devs = cli.devices()
    out: list[dict] = []
    seen: set[str] = set()
    for d in devs:
        if d["serial"] in seen:
            continue
        seen.add(d["serial"])
        out.append(describe_device(d))
    return out


# ====================================================================== host emulator launcher
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


def _avd_names() -> list[str]:
    """AVD names found in the Android AVD home (*.ini files)."""
    homes = []
    if os.environ.get("ANDROID_AVD_HOME"):
        homes.append(os.environ["ANDROID_AVD_HOME"])
    if os.environ.get("ANDROID_USER_HOME"):
        homes.append(os.path.join(os.environ["ANDROID_USER_HOME"], "avd"))
    user_home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    homes.append(os.path.join(user_home, ".android", "avd"))
    names: list[str] = []
    for home in homes:
        try:
            entries = sorted(os.listdir(home))
        except OSError:
            continue
        for fn in entries:
            if fn.lower().endswith(".ini"):
                name = fn[:-4]
                if name not in names:
                    names.append(name)
    return names


def _memu_vms(memuc: str, run_fn=None) -> list[str]:
    """VM names from `memuc.exe listvms` (lines: index,name,pid,running,pid)."""
    try:
        if run_fn is not None:
            text = run_fn([memuc, "listvms"]) or ""
        else:
            kw = {"capture_output": True, "text": True, "timeout": 6}
            if os.name == "nt":
                kw["creationflags"] = CREATE_NO_WINDOW
            text = subprocess.run([memuc, "listvms"], **kw).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    names: list[str] = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.strip().split(",")]
        if len(parts) >= 2 and parts[0].isdigit() and parts[1] and parts[1] not in names:
            names.append(parts[1])
    return names


def emulator_programs() -> list[dict]:
    """Installed host emulator launchers: [{profile, name, path, args}].
    Windows install locations come from %ProgramFiles% / %ProgramFiles(x86)% /
    %LOCALAPPDATA% and the C:/D:/E: roots; AVDs are enumerated from *.ini files
    under the Android AVD home; Waydroid is picked up from PATH. MEmu VMs are
    started through the vendor CLI `memuc.exe start -n <vm>` (the GUI launcher
    MEmu.exe can exit with 0xC0000409 after handing off to MEmuSVC); those
    candidates carry `handoff: True` so the boot wait ignores the launcher's
    early exit."""
    out: list[dict] = []
    seen: set[tuple] = set()

    def add(profile: str, name: str, path: str, args=(), handoff: bool = False):
        if not path:
            return
        p = os.path.normpath(path)
        if not os.path.isfile(p):
            return
        key = (p, tuple(args))
        if key in seen:
            return
        seen.add(key)
        row = {"profile": profile, "name": name, "path": p, "args": list(args)}
        if handoff:
            row["handoff"] = True
        out.append(row)

    def add_memu(directory: str):
        memuc = os.path.join(directory, "memuc.exe")
        vms = _memu_vms(memuc) if os.path.isfile(memuc) else []
        if vms:
            for vm in vms:
                label = "MEmu Play (%s)" % vm if len(vms) > 1 else "MEmu Play"
                add("MEmu", label, memuc, ("start", "-n", vm), handoff=True)
            return
        add("MEmu", "MEmu Play", os.path.join(directory, "MEmu.exe"))

    env = os.environ
    user_home = env.get("USERPROFILE") or os.path.expanduser("~")
    local = env.get("LOCALAPPDATA") or (os.path.join(user_home, "AppData", "Local")
                                        if os.name == "nt" else "")
    # Scan the Windows install roots when the environment supplies them (unit
    # tests do this on Linux too); the C:\ defaults only make sense on Windows.
    pf = env.get("ProgramFiles") or (r"C:\Program Files" if os.name == "nt" else "")
    pf86 = env.get("ProgramFiles(x86)") or (r"C:\Program Files (x86)" if os.name == "nt" else "")
    for base in (pf, pf86):
        if not base:
            continue
        add("LDPlayer", "LDPlayer 9", os.path.join(base, "LDPlayer", "LDPlayer9", "dnplayer.exe"))
        add("LDPlayer", "LDPlayer 4.0", os.path.join(base, "LDPlayer", "LDPlayer4.0", "dnplayer.exe"))
        add("BlueStacks", "BlueStacks 5", os.path.join(base, "BlueStacks_nxt", "HD-Player.exe"))
        add("BlueStacks", "BlueStacks", os.path.join(base, "BlueStacks", "HD-Player.exe"))
        add("MuMu", "MuMu Player 12", os.path.join(base, "Netease", "MuMuPlayer-12.0", "shell", "MuMuPlayer.exe"))
        add("MuMu", "MuMu Player 12", os.path.join(base, "Netease", "MuMu Player 12", "shell", "MuMuPlayer.exe"))
        add("MuMu", "MuMu Player 6", os.path.join(base, "Netease", "MuMuPlayer", "NemuPlayer.exe"))
        add("Nox", "NoxPlayer", os.path.join(base, "Nox", "bin", "Nox.exe"))
        add_memu(os.path.join(base, "Microvirt", "MEmu"))
        add("Genymotion", "Genymotion", os.path.join(base, "Genymobile", "Genymotion", "genymotion.exe"))
        add("Genymotion", "Genymotion Player", os.path.join(base, "Genymobile", "Genymotion", "player.exe"))
    if local:
        add("Genymotion", "Genymotion", os.path.join(local, "Genymobile", "Genymotion", "genymotion.exe"))
        add("Genymotion", "Genymotion Player", os.path.join(local, "Genymobile", "Genymotion", "player.exe"))
    if os.name == "nt":
        for drive in ("C:", "D:", "E:"):
            root = drive + "\\"
            add("LDPlayer", "LDPlayer 9", os.path.join(root, "LDPlayer", "LDPlayer9", "dnplayer.exe"))
            add("LDPlayer", "LDPlayer 4.0", os.path.join(root, "LDPlayer", "LDPlayer4.0", "dnplayer.exe"))
            add("LDPlayer", "LDPlayer", os.path.join(root, "changzhi", "LDPlayer", "dnplayer.exe"))
            add("BlueStacks", "BlueStacks 5", os.path.join(root, "Program Files", "BlueStacks_nxt", "HD-Player.exe"))
            add("BlueStacks", "BlueStacks", os.path.join(root, "Program Files", "BlueStacks", "HD-Player.exe"))
            add("BlueStacks", "BlueStacks 5", os.path.join(root, "Program Files (x86)", "BlueStacks_nxt", "HD-Player.exe"))
            add("MuMu", "MuMu Player 12", os.path.join(root, "Program Files", "Netease", "MuMuPlayer-12.0", "shell", "MuMuPlayer.exe"))
            add("MuMu", "MuMu Player 12", os.path.join(root, "Netease", "MuMuPlayer-12.0", "shell", "MuMuPlayer.exe"))
            add("Nox", "NoxPlayer", os.path.join(root, "Program Files", "Nox", "bin", "Nox.exe"))
            add("Nox", "NoxPlayer", os.path.join(root, "Program Files (x86)", "Nox", "bin", "Nox.exe"))
            add("Nox", "NoxPlayer", os.path.join(root, "Nox", "bin", "Nox.exe"))
            add_memu(os.path.join(root, "Program Files", "Microvirt", "MEmu"))
            add_memu(os.path.join(root, "Program Files (x86)", "Microvirt", "MEmu"))
            add_memu(os.path.join(root, "Microvirt", "MEmu"))
    sdk_emus = []
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = env.get(var, "").strip()
        if root:
            sdk_emus.append(os.path.join(root, "emulator", "emulator.exe" if os.name == "nt" else "emulator"))
    if os.name == "nt":
        sdk_emus.append(os.path.join(local, "Android", "Sdk", "emulator", "emulator.exe"))
    else:
        sdk_emus.append(os.path.expanduser("~/Android/Sdk/emulator/emulator"))
        sdk_emus.append(os.path.expanduser("~/Library/Android/sdk/emulator/emulator"))
    which_emu = shutil.which("emulator")
    if which_emu:
        sdk_emus.append(which_emu)
    avds = _avd_names()
    for exe in sdk_emus:
        if not os.path.isfile(exe):
            continue
        for avd in avds:
            add("Android AVD", avd, exe, ("-avd", avd))
    which_wd = shutil.which("waydroid")
    if which_wd:
        add("Waydroid", "Waydroid session", which_wd, ("session", "start"))
    return out


def find_emulator(profile: str | None = None, candidates=None) -> dict | None:
    """Pick an installed emulator program: exact profile match first, then a
    substring match, else the first candidate when profile is None."""
    cands = list(emulator_programs() if candidates is None else candidates)
    if not cands:
        return None
    if not profile:
        return cands[0]
    want = profile.strip().lower()
    for c in cands:
        if (c.get("profile") or "").lower() == want:
            return c
    for c in cands:
        p = (c.get("profile") or "").lower()
        if p and (want in p or p in want):
            return c
    return None


def format_program(p: dict) -> str:
    return "%s · %s" % (p.get("profile", "?"), p.get("path", "?"))


def _spawn(cmd: list[str], cwd: str | None = None):
    """Start a GUI emulator detached from the dumper process."""
    kwargs = {"cwd": cwd, "stdin": subprocess.DEVNULL,
              "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


def _pick_device(devs: list[dict], serial: str | None = None,
                 profile: str | None = None) -> dict | None:
    online = [d for d in devs if d.get("state") == "device"]
    if serial:
        for d in online:
            if d.get("serial") == serial:
                return d
        return None
    if profile:
        want = profile.strip().lower()
        for d in online:
            p = (d.get("profile") or "").lower()
            if p == want or (p and (want in p or p in want)):
                return d
        return None
    return online[0] if online else None


EXIT_GRACE = 8.0


def _matches_device(d: dict, serial: str | None = None, profile: str | None = None) -> bool:
    """True when a device row (any state, incl. offline/unauthorized) belongs
    to the requested serial or profile."""
    if serial:
        return d.get("serial") == serial
    if profile:
        want = profile.strip().lower()
        p = (d.get("profile") or "").lower()
        return bool(p) and (p == want or want in p or p in want)
    return True


def _poll_devices(cli, profile: str | None = None, tcp_check=None,
                  tcp_timeout: float = 0.2) -> list[dict]:
    """One boot-wait poll: `adb devices` first, then TCP-probe + connect the
    endpoints of the target profile (all endpoints when the profile is unknown)."""
    devs = [describe_device(d) for d in cli.devices()]
    known = {d["serial"] for d in devs}
    cands = endpoint_candidates()
    if profile:
        want = profile.strip().lower()
        scoped = [c for c in cands
                  if c["profile"].lower() == want or want in c["profile"].lower()
                  or c["profile"].lower() in want]
        if scoped:
            cands = scoped
    check = tcp_check or (lambda h, p: tcp_open(h, p, tcp_timeout))
    for cand in cands:
        ep = cand["endpoint"]
        if ep in known:
            continue
        if not check(cand["host"], cand["port"]):
            continue
        try:
            ok, _blob = cli.connect(ep, timeout=2.0)
        except AdbError:
            continue
        if ok:
            return [describe_device(d) for d in cli.devices()]
    return devs


def wait_for_device(cli, serial: str | None = None, profile: str | None = None,
                    timeout: float = 90.0, poll: float = 2.0, proc=None, log=None,
                    list_fn=None, tcp_check=None, sleep_fn=time.sleep,
                    clock_fn=time.time, exit_grace: float | None = EXIT_GRACE) -> dict:
    """Poll until an online device (matching serial/profile) appears, or
    `timeout` elapses. A launcher that exits early is not an instant failure:
    some launchers hand off to a backend and exit (`memuc.exe start -n <vm>`
    exits 0 while MEmuHeadless boots; MEmu.exe exits 0xC0000409 after handing
    off to MEmuSVC). With `exit_grace=None` (hand-off launchers) the wait runs
    to `timeout`; otherwise it fails with `emulator_start_failed` once the
    launcher has exited and no matching device (any state) has been visible for
    `exit_grace` seconds."""
    say = log or (lambda *a: None)
    lister = list_fn or (lambda c: _poll_devices(c, profile=profile, tcp_check=tcp_check))
    t0 = clock_fn()
    deadline = t0 + max(0.0, float(timeout))
    exit_rc = None
    exit_at = None
    while True:
        devs = lister(cli)
        dev = _pick_device(devs, serial=serial, profile=profile)
        if dev is not None:
            return dev
        now = clock_fn()
        if proc is not None and exit_rc is None:
            rc = proc.poll()
            if rc is not None:
                exit_rc = rc
                exit_at = now
                if exit_grace is None:
                    say("[*] launcher exited (code %s) — waiting for the emulator to boot ..." % rc)
                else:
                    say("[!] launcher exited (code %s) — waiting up to %.0fs for a device ..." % (rc, exit_grace))
        if exit_rc is not None and exit_grace is not None:
            visible = any(_matches_device(d, serial=serial, profile=profile) for d in devs)
            if not visible and (now - exit_at) >= exit_grace:
                raise EmulatorError(
                    "emulator exited with code %s before a device came online" % exit_rc,
                    code="emulator_start_failed",
                    hint="Run the emulator once manually to confirm it boots; on Windows "
                         "check that virtualization (VT-x / AMD-V) is enabled and the "
                         "emulator is not blocked by antivirus.")
        if now >= deadline:
            raise EmulatorError(
                "emulator did not come online in adb within %.0fs" % timeout,
                code="emulator_timeout",
                hint="The emulator may still be booting — wait a few seconds and Scan "
                     "again, or raise the wait time (--wait).")
        remaining = deadline - now
        say("[*] Waiting for emulator ... %.0fs elapsed, %.0fs left" % (now - t0, remaining))
        sleep_fn(min(max(0.05, poll), max(0.05, remaining)))


def start_emulator(profile: str | None = None, exe: str | None = None, args=None,
                   adb=None, log=None, wait_timeout: float = 90.0, poll: float = 2.0,
                   candidates=None, spawn=None, list_fn=None, tcp_check=None,
                   sleep_fn=time.sleep, clock_fn=time.time) -> dict:
    """Start an installed emulator launcher (LDPlayer / BlueStacks / MuMu / Nox /
    MEmu / Genymotion / Android AVD / Waydroid, or an explicit `exe`) and wait
    for its ADB device to come online. Returns {ok, profile, name, exe, args,
    pid, device, serial, seconds}."""
    say = log or (lambda *a: None)
    cands = list(emulator_programs() if candidates is None else candidates)
    if exe:
        p = os.path.abspath(os.path.expanduser(str(exe).strip().strip('"')))
        if not os.path.isfile(p):
            raise EmulatorError(
                "emulator executable not found: %s" % p,
                code="emulator_not_installed",
                hint="Point the Emulator executable setting (or --emu-exe) at the emulator "
                     "launcher: dnplayer.exe (LDPlayer), HD-Player.exe (BlueStacks), "
                     "MuMuPlayer.exe, Nox.exe, MEmu.exe / memuc.exe (MEmu), "
                     "genymotion.exe or emulator.exe.")
        cand = {"profile": profile or "Custom", "name": os.path.basename(p),
                "path": p, "args": list(args or [])}
    else:
        cand = find_emulator(profile, cands)
        if cand is None:
            detected = ", ".join(sorted({c.get("profile") or "?" for c in cands})) or "none"
            where = " for profile %r" % profile if profile else ""
            raise EmulatorError(
                "no installed emulator found%s (detected: %s)" % (where, detected),
                code="emulator_not_installed",
                hint="Install LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion or an "
                     "Android AVD, or set the Emulator executable (Settings / --emu-exe) "
                     "to the launcher path.")
        cand = dict(cand)
        if args:
            cand["args"] = list(args)
    # resolve adb only after the launcher is known to exist: a missing exe is
    # emulator_not_installed even on a host without adb
    cli = adb if (adb is not None and not isinstance(adb, str)) else Adb(adb)
    cmd = [cand["path"]] + list(cand.get("args") or [])
    say("[*] Starting %s: %s" % (cand.get("name") or cand.get("profile"), " ".join(cmd)))
    try:
        proc = (spawn or _spawn)(cmd, os.path.dirname(cand["path"]) or None)
    except OSError as exc:
        raise EmulatorError(
            "failed to start %s: %s" % (cand["path"], exc),
            code="emulator_start_failed",
            hint="Run the emulator once manually to confirm it starts; on Windows check "
                 "that antivirus did not quarantine the launcher.")
    say("[+] %s process started (pid %s)" % (cand.get("name") or cand.get("profile"),
                                              getattr(proc, "pid", "?")))
    t0 = clock_fn()
    want_profile = None if cand.get("profile") in (None, "", "Custom") else cand["profile"]
    grace = None if cand.get("handoff") else EXIT_GRACE
    dev = wait_for_device(cli, profile=want_profile, timeout=wait_timeout, poll=poll,
                          proc=proc, log=say, list_fn=list_fn, tcp_check=tcp_check,
                          sleep_fn=sleep_fn, clock_fn=clock_fn, exit_grace=grace)
    elapsed = round(clock_fn() - t0, 2)
    say("[+] %s online: %s (%.1fs)" % (cand.get("profile"), dev["serial"], elapsed))
    return {"ok": True, "profile": cand.get("profile"), "name": cand.get("name"),
            "exe": cand["path"], "args": list(cand.get("args") or []),
            "pid": getattr(proc, "pid", None), "device": dev, "serial": dev["serial"],
            "seconds": elapsed}


def ensure_device(adb=None, serial: str | None = None, profile: str | None = None,
                  log=None, auto_start: bool = True, exe: str | None = None,
                  wait_timeout: float = 90.0, poll: float = 2.0, candidates=None,
                  spawn=None, list_fn=None, tcp_check=None, sleep_fn=time.sleep,
                  clock_fn=time.time) -> dict | None:
    """Return an online device dict, starting an installed emulator when none is
    found and auto_start is set. Returns None when nothing is found and
    auto_start is False (callers raise their own structured error)."""
    say = log or (lambda *a: None)
    cli = adb if (adb is not None and not isinstance(adb, str)) else Adb(adb)
    lister = list_fn or (lambda c: _poll_devices(c, profile=profile, tcp_check=tcp_check))
    dev = _pick_device(lister(cli), serial=serial, profile=profile)
    if dev is not None:
        return dev
    if not auto_start:
        return None
    want = profile or (profile_for_endpoint(serial) if serial else None) or None
    say("[!] no online emulator/device found — starting an installed emulator ...")
    res = start_emulator(profile=want, exe=exe, adb=cli, log=say,
                         wait_timeout=wait_timeout, poll=poll, candidates=candidates,
                         spawn=spawn, list_fn=list_fn, tcp_check=tcp_check,
                         sleep_fn=sleep_fn, clock_fn=clock_fn)
    return res["device"]


# ====================================================================== /proc maps, props, splits
MAPS_RE = re.compile(r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(\S+)\s+([0-9a-fA-F]+)\s+(\S+)\s+(\d+)\s*(.*)$")
REGION_SKIP_PREFIXES = ("/system", "/vendor", "/apex", "/product", "/odm", "/dev", "/proc",
                        "/sys", "/memfd:", "/data/misc/")
REGION_SKIP_SUFFIXES = (".so", ".oat", ".vdex", ".art", ".odex")


def parse_maps(text: str) -> list[dict]:
    """Parse /proc/<pid>/maps text into dicts."""
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        m = MAPS_RE.match(raw.strip())
        if not m:
            continue
        start, end = int(m.group(1), 16), int(m.group(2), 16)
        if end <= start:
            continue
        rows.append({"start": start, "end": end, "size": end - start, "perms": m.group(3),
                     "offset": int(m.group(4), 16), "dev": m.group(5),
                     "inode": int(m.group(6)), "path": m.group(7).strip()})
    return rows


def _clean_map_path(path: str) -> str:
    p = (path or "").strip()
    if p.endswith(" (deleted)"):
        p = p[:-len(" (deleted)")]
    return p


def maps_to_modules(rows: list[dict]) -> list[dict]:
    """File-backed .so / libil2cpp mappings -> modules [{name, path, base, size}]."""
    groups: dict[str, list[dict]] = {}
    order: list[str] = []
    for r in rows:
        p = _clean_map_path(r.get("path", ""))
        if not p.startswith("/"):
            continue
        low = p.lower()
        if ".so" not in low and "libil2cpp" not in low:
            continue
        if p not in groups:
            groups[p] = []
            order.append(p)
        groups[p].append(r)
    mods = []
    for p in order:
        rs = groups[p]
        base = min(r["start"] - r["offset"] for r in rs)
        end = max(r["end"] for r in rs)
        mods.append({"name": os.path.basename(p), "path": p, "base": base,
                     "size": max(end - base, 0)})
    mods.sort(key=lambda m: m["base"])
    return mods


def maps_to_regions(rows: list[dict]) -> list[dict]:
    """Readable, non-system, non-native-code mappings as scan regions."""
    out: list[dict] = []
    for r in rows:
        if "r" not in r.get("perms", ""):
            continue
        p = _clean_map_path(r.get("path", ""))
        low = p.lower()
        if p.startswith("/"):
            if any(low.startswith(pre) for pre in REGION_SKIP_PREFIXES):
                continue
            if any(low.endswith(sfx) for sfx in REGION_SKIP_SUFFIXES):
                continue
        elif p:
            # pseudo mappings like [heap] / [anon:...] / [stack] count as anonymous
            p = ""
        out.append({"base": r["start"], "size": r["size"], "perms": r.get("perms", ""), "path": p})
    return out


def parse_getprop(text: str) -> dict:
    """`adb shell getprop` ([key]: [value]) or key=value lines -> dict."""
    props: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^\[([^\]]+)\]\s*:\s*\[(.*)\]$", line)
        if m:
            props[m.group(1).strip()] = m.group(2)
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def parse_pm_paths(text: str) -> list[str]:
    """`pm path <pkg>` output -> remote APK paths."""
    out: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("package:"):
            p = line[len("package:"):].strip()
            if p and p not in out:
                out.append(p)
    return out


def profile_from_props(props: dict) -> str:
    """Identify the emulator from getprop values (marker match, first wins)."""
    vals = " ".join(str(v) for v in (props or {}).values()).lower()
    for prof in EMULATOR_PROFILES:
        for mk in prof["markers"]:
            if mk in vals:
                return prof["name"]
    return "Unknown"


def device_abis(props: dict) -> list[str]:
    raw = (props or {}).get("ro.product.cpu.abilist") or (props or {}).get("ro.product.cpu.abi") or ""
    abis = [a.strip() for a in raw.split(",") if a.strip()]
    if not abis:
        a = ((props or {}).get("ro.product.cpu.abi") or "").strip()
        if a:
            abis = [a]
    return abis


def has_native_bridge(props: dict) -> bool:
    nb = str((props or {}).get("ro.dalvik.vm.native.bridge", "")).strip().lower()
    if nb and nb not in ("0", "none", "false"):
        return True
    return str((props or {}).get("ro.enable.native.bridge.exec", "")).strip() == "1"


ABI_TOKENS = ("arm64_v8a", "arm64-v8a", "arm64", "armeabi_v7a", "armeabi-v7a", "armeabi",
              "x86_64", "x86", "mips64", "mips", "riscv64")
ABI_CANON = {"arm64_v8a": "arm64-v8a", "arm64-v8a": "arm64-v8a", "arm64": "arm64-v8a",
             "armeabi_v7a": "armeabi-v7a", "armeabi-v7a": "armeabi-v7a", "armeabi": "armeabi",
             "x86_64": "x86_64", "x86": "x86", "mips": "mips", "mips64": "mips64",
             "riscv64": "riscv64"}
DENSITY_BUCKETS = {"ldpi": 120, "mdpi": 160, "tvdpi": 213, "hdpi": 240, "xhdpi": 320,
                   "xxhdpi": 480, "xxxhdpi": 640}


def _split_tokens(split_id: str) -> str:
    s = (split_id or "").strip().lower()
    if s.endswith(".apk"):
        s = s[:-4]
    for pre in ("split_config.", "config."):
        if s.startswith(pre):
            s = s[len(pre):]
    return s


def _is_density_token(t: str) -> bool:
    return t in DENSITY_BUCKETS or t in ("anydpi", "nodpi") or bool(re.match(r"^\d+dpi$", t))


def _split_qualifier(split_id: str) -> str:
    """The qualifier token of a split id: config.arm64_v8a -> arm64_v8a,
    base-hdpi -> hdpi, config.xxhdpi -> xxhdpi."""
    t = _split_tokens(split_id)
    parts = [p for p in re.split(r"[-.]", t) if p]
    if len(parts) >= 2:
        last = parts[-1]
        if last in ABI_TOKENS or _is_density_token(last):
            return last
    return t


def classify_split(split_id: str) -> str:
    """'base' | 'abi' | 'density' | 'other'."""
    s = (split_id or "").strip().lower()
    if s.endswith(".apk"):
        s = s[:-4]
    if s in ("", "base", "config.base", "split_config.base"):
        return "base"
    q = _split_qualifier(s)
    if q in ABI_TOKENS:
        return "abi"
    if _is_density_token(q):
        return "density"
    return "other"


def select_splits(splits: list, abis: list[str], native_bridge: bool = False,
                  density: int | None = None) -> list[dict]:
    """Pick the split APKs to install: base splits first, ABI splits matching
    the device ABIs (all ARM ABIs when a native bridge is active), the density
    split nearest the device density (anydpi/nodpi always kept), plus other
    splits (language, feature). Raises EmulatorError(no_matching_abi) when the
    bundle has ABI splits but none match."""
    norm: list[dict] = []
    for sp in splits or []:
        if isinstance(sp, str):
            file_, sid = sp, os.path.splitext(os.path.basename(sp))[0]
        else:
            file_ = sp.get("file") or sp.get("path") or ""
            sid = sp.get("id") or os.path.splitext(os.path.basename(file_))[0]
        norm.append({"file": file_, "id": sid})
    allowed = {ABI_CANON.get(a.strip().lower(), a.strip().lower()) for a in (abis or []) if a}
    if native_bridge:
        allowed |= {"arm64-v8a", "armeabi-v7a", "armeabi"}
    base, abi_all, abi_sel, dens_all, dens_sel, other = [], [], [], [], [], []
    for sp in norm:
        kind = classify_split(sp["id"])
        if kind == "base":
            base.append(sp)
        elif kind == "abi":
            abi_all.append(sp)
            q = _split_qualifier(sp["id"])
            if ABI_CANON.get(q, q) in allowed:
                abi_sel.append(sp)
        elif kind == "density":
            dens_all.append(sp)
            q = _split_qualifier(sp["id"])
            if q in ("anydpi", "nodpi"):
                dens_sel.append(sp)
        else:
            other.append(sp)
    if abi_all and not abi_sel:
        have = sorted({ABI_CANON.get(_split_qualifier(s["id"]), _split_qualifier(s["id"])) for s in abi_all})
        raise EmulatorError(
            "bundle has ABI splits (%s) but none match the emulator ABIs (%s)" % (
                ", ".join(have), ", ".join(abis or ["?"])),
            hint="Use an emulator image with ARM translation (LDPlayer / BlueStacks / MuMu / Nox / "
                 "MEmu) or a bundle with a matching ABI.",
            code="no_matching_abi")
    numeric = [s for s in dens_all if s not in dens_sel]
    if numeric:
        target = int(density) if density else 320

        def bucket(sp):
            q = _split_qualifier(sp["id"])
            if q in DENSITY_BUCKETS:
                return DENSITY_BUCKETS[q]
            m = re.match(r"^(\d+)dpi$", q)
            return int(m.group(1)) if m else 0
        pick = min(numeric, key=lambda sp: (abs(bucket(sp) - target), -bucket(sp)))
        dens_sel.append(pick)
    return base + other + abi_sel + dens_sel
# ====================================================================== binary AXML manifest
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102


def _read_len8(data: bytes, pos: int):
    n = data[pos]
    pos += 1
    if n & 0x80:
        n = ((n & 0x7F) << 8) | data[pos]
        pos += 1
    return n, pos


def _read_len16(data: bytes, pos: int):
    n = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if n & 0x8000:
        n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
        pos += 2
    return n, pos


def _axml_strings(data: bytes) -> list[str]:
    """String pool of a binary AndroidManifest.xml (AXML) -> list of strings."""
    if len(data) < 8:
        return []
    ctype, hsize, csize = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_XML_TYPE:
        return []
    end = min(len(data), csize or len(data))
    pos = hsize
    while pos + 28 <= end:
        t, hs, sz = struct.unpack_from("<HHI", data, pos)
        if t == RES_STRING_POOL_TYPE:
            break
        if sz <= 0:
            return []
        pos += sz
    else:
        return []
    string_count, style_count, flags, strings_start, styles_start = \
        struct.unpack_from("<IIIII", data, pos + 8)
    utf8 = bool(flags & 0x100)
    offsets_at = pos + hs
    base = pos + strings_start
    strings: list[str] = []
    for i in range(string_count):
        if offsets_at + 4 * i + 4 > len(data):
            break
        off = struct.unpack_from("<I", data, offsets_at + 4 * i)[0]
        p = base + off
        try:
            if utf8:
                _, p = _read_len8(data, p)        # UTF-16 length
                blen, p = _read_len8(data, p)     # UTF-8 byte length
                strings.append(data[p:p + blen].decode("utf-8", "replace"))
            else:
                clen, p = _read_len16(data, p)
                strings.append(data[p:p + clen * 2].decode("utf-16-le", "replace"))
        except Exception:
            strings.append("")
    return strings


def parse_axml_manifest(data: bytes) -> dict:
    """Extract package / versionName / versionCode / split / minSdk from a
    binary AXML manifest (plain-text XML falls back to regex)."""
    out = {"package": "", "version_name": "", "version_code": "", "split": "", "min_sdk": ""}
    if not data or len(data) < 8:
        return out
    ctype, hsize, csize = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_XML_TYPE:
        txt = bytes(data).decode("utf-8", "replace")
        m = re.search(r'package\s*=\s*"([^"]+)"', txt)
        if m:
            out["package"] = m.group(1)
        m = re.search(r'versionName\s*=\s*"([^"]*)"', txt)
        if m:
            out["version_name"] = m.group(1)
        m = re.search(r'versionCode\s*=\s*"([^"]*)"', txt)
        if m:
            out["version_code"] = m.group(1)
        return out
    strings = _axml_strings(data)
    end = min(len(data), csize or len(data))
    pos = hsize
    while pos + 8 <= end:
        t, hs, sz = struct.unpack_from("<HHI", data, pos)
        if sz < 8:
            break
        if t == RES_XML_START_ELEMENT_TYPE and pos + 36 <= len(data):
            name_idx = struct.unpack_from("<I", data, pos + 20)[0]
            attr_start = struct.unpack_from("<H", data, pos + 24)[0]
            attr_size = struct.unpack_from("<H", data, pos + 26)[0] or 20
            attr_count = struct.unpack_from("<H", data, pos + 28)[0]
            el_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            apos = pos + 16 + attr_start
            for i in range(attr_count):
                ao = apos + i * attr_size
                if ao + 20 > len(data):
                    break
                ans, aname, araw, vsize, res0, dtype, adata = \
                    struct.unpack_from("<IIIHBBI", data, ao)
                an = strings[aname] if 0 <= aname < len(strings) else ""
                val = None
                if araw != 0xFFFFFFFF and 0 <= araw < len(strings):
                    val = strings[araw]
                elif dtype == 0x03 and 0 <= adata < len(strings):
                    val = strings[adata]
                elif dtype == 0x10:
                    val = str(adata)
                elif dtype == 0x11:
                    val = str(adata - (1 << 32))
                if el_name == "manifest":
                    if an == "package":
                        out["package"] = val or ""
                    elif an == "versionName":
                        out["version_name"] = val or ""
                    elif an == "versionCode" and val is not None:
                        out["version_code"] = str(val)
                    elif an == "split":
                        out["split"] = val or ""
                elif el_name == "uses-sdk" and an == "minSdkVersion" and val is not None:
                    out["min_sdk"] = str(val)
        pos += sz
    return out


def apk_package(apk_path: str) -> dict:
    """Parse AndroidManifest.xml inside an APK -> {package, version_name, ...}."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            try:
                data = zf.read("AndroidManifest.xml")
            except KeyError:
                raise EmulatorError("AndroidManifest.xml not found in %s" % os.path.basename(apk_path),
                                    code="bad_apk", hint="The APK is missing its manifest.")
    except zipfile.BadZipFile as exc:
        raise EmulatorError("not a valid APK/zip: %s (%s)" % (apk_path, exc), code="bad_apk",
                            hint="Re-download the bundle — the file is corrupt.")
    return parse_axml_manifest(data)


# ====================================================================== bundle manifest (XAPK/APK/APKM/APKS)
def _bundle_kind(archive: str, manifest_file: str | None, apk_members: list[str],
                 has_root_manifest: bool) -> str:
    ext = os.path.splitext(archive)[1].lower()
    if has_root_manifest and not apk_members:
        return "APK"
    if manifest_file == "info.json":
        return "APKM"
    if manifest_file == "manifest.json":
        return "XAPK"
    if ext == ".apks" or any(n.lower().startswith("splits/") for n in apk_members):
        return "APKS"
    if apk_members:
        return "XAPK"
    return ext.lstrip(".").upper() or "ZIP"


def _split_id_from_member(member: str) -> str:
    stem = os.path.splitext(os.path.basename(member))[0]
    return "base" if stem.lower() in ("base", "base-master") else stem


def _manifest_from_base_member(zf: zipfile.ZipFile, member: str) -> dict:
    """Read AndroidManifest.xml out of a nested APK member (via temp file)."""
    tmpdir = tempfile.mkdtemp(prefix="phantom_emu_axml_")
    try:
        dst = os.path.join(tmpdir, "base.apk")
        with zf.open(member) as src, open(dst, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
        try:
            return apk_package(dst)
        except EmulatorError:
            return {}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def read_bundle_manifest(archive: str) -> dict:
    """Bundle metadata for install: package, version, kind, splits [{file, id}].
    Reads manifest.json / info.json when present, else the base APK's binary
    AndroidManifest.xml; plain APKs become a single 'base' split."""
    if not archive or not os.path.isfile(archive):
        raise EmulatorError("bundle not found: %s" % (archive or "?"), code="bundle_missing",
                            hint="Pick an .apk / .xapk / .apkm / .apks file.")
    try:
        zf = zipfile.ZipFile(archive, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise EmulatorError("cannot open %s as an APK/XAPK archive: %s" % (
            os.path.basename(archive), exc), code="bad_bundle",
            hint="The file is not a valid zip/APK/XAPK bundle.")
    with zf:
        names = zf.namelist()
        lower = {n.lower(): n for n in names if not n.endswith("/")}
        manifest = None
        manifest_file = None
        for cand in ("manifest.json", "info.json"):
            if cand in lower:
                try:
                    manifest = json.loads(zf.read(lower[cand]).decode("utf-8", "replace"))
                    manifest_file = lower[cand]
                except Exception as exc:
                    raise EmulatorError("cannot parse %s in %s: %s" % (
                        cand, os.path.basename(archive), exc), code="bad_manifest",
                        hint="The bundle manifest.json / info.json is corrupt.")
                break
        apk_members = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
        has_root_manifest = "androidmanifest.xml" in lower
        kind = _bundle_kind(archive, manifest_file, apk_members, has_root_manifest)
        pkg = vname = vcode = ""
        splits: list[dict] = []
        if manifest is not None and isinstance(manifest, dict):
            pkg = str(manifest.get("package_name") or manifest.get("package")
                      or manifest.get("pname") or "")
            vname = str(manifest.get("version_name") or manifest.get("versionname")
                        or manifest.get("versionName") or "")
            vcode = str(manifest.get("version_code") or manifest.get("versioncode")
                        or manifest.get("versionCode") or "")
            raw_splits = manifest.get("split_apks") or manifest.get("splits") or []
            member_by_base = {os.path.basename(n).lower(): n for n in apk_members}
            if isinstance(raw_splits, list):
                for sp in raw_splits:
                    if isinstance(sp, dict):
                        f = sp.get("file") or sp.get("path") or ""
                        sid = sp.get("id") or sp.get("split") or ""
                    else:
                        f, sid = str(sp), ""
                    if not f:
                        continue
                    member = f if f in names else member_by_base.get(os.path.basename(f).lower(), "")
                    if member:
                        splits.append({"file": member,
                                       "id": sid or _split_id_from_member(member)})
                    else:
                        splits.append({"file": f, "id": sid or _split_id_from_member(f)})
            listed = {s["file"].lower() for s in splits}
            for m in apk_members:
                if m.lower() not in listed and os.path.basename(m).lower() not in \
                        {os.path.basename(s["file"]).lower() for s in splits}:
                    splits.append({"file": m, "id": _split_id_from_member(m)})
        if not splits and apk_members:
            splits = [{"file": m, "id": _split_id_from_member(m)} for m in apk_members]
        if kind == "APK":
            splits = [{"file": os.path.basename(archive), "id": "base"}]
            info = apk_package(archive)
            pkg = pkg or info.get("package", "")
            vname = vname or info.get("version_name", "")
            vcode = vcode or info.get("version_code", "")
        elif not pkg or not vname:
            base_member = None
            for s in splits:
                if classify_split(s["id"]) == "base":
                    base_member = s["file"]
                    break
            if base_member is None and apk_members:
                base_member = next((m for m in apk_members
                                    if "base" in os.path.basename(m).lower()), apk_members[0])
            if base_member and base_member in names:
                info = _manifest_from_base_member(zf, base_member)
                pkg = pkg or info.get("package", "")
                vname = vname or info.get("version_name", "")
                vcode = vcode or info.get("version_code", "")
    return {"path": os.path.abspath(archive), "kind": kind, "package": pkg,
            "version_name": vname, "version_code": vcode, "splits": splits,
            "manifest_file": manifest_file, "size": os.path.getsize(archive)}
# ====================================================================== ADB process memory
def _wrap_root(command: str, mode: str) -> str:
    if mode == "su":
        return "su -c '%s'" % command.replace("'", "'\\''")
    return command


class AdbProcessMemory:
    """Process memory view over ADB: /proc/<pid>/maps for the layout and
    /proc/<pid>/mem read through `adb exec-out dd` (binary safe, no PTY).
    `root_mode` is 'adb' (adbd already root) or 'su' (commands wrapped in su -c).
    Reads of at least `bulk_threshold` bytes use on-device dd + gzip -1 + `adb
    pull` (exec-out dd runs ~0.8 MB/s, pull runs ~9 MB/s) and fall back to
    direct exec-out dd on any failure."""
    scan_step = 16 << 20
    bulk_threshold = 1 << 20
    bulk_step = 64 << 20
    dump_chunk = 64 << 20
    PAGE = 4096
    DD_RE = re.compile(r"dd if=/proc/\d+/mem bs=(\d+) skip=(\d+) count=(\d+)")
    BULK_RE = re.compile(
        r"dd if=/proc/\d+/mem bs=(\d+) skip=(\d+) count=(\d+) of=(\S+) 2>/dev/null; "
        r"gzip -1 -c \S+ > (\S+) 2>/dev/null; rm -f \S+; wc -c < \S+")

    def __init__(self, adb, serial: str, pid: int, root_mode: str = "adb", log=None):
        self.adb = adb
        self.serial = serial
        self.pid = int(pid)
        self.root_mode = root_mode
        self.say = log or (lambda *a: None)
        self._maps = None
        self._ranges = None
        self._modules = None
        self._regions = None

    def refresh(self):
        self._maps = None
        self._ranges = None
        self._modules = None
        self._regions = None

    def _exec(self, command: str, timeout: float = 60):
        return self.adb.exec_out(self.serial, _wrap_root(command, self.root_mode), timeout=timeout)

    def maps(self, refresh: bool = False) -> list[dict]:
        if self._maps is not None and not refresh:
            return self._maps
        rc, out, err = self._exec("cat /proc/%d/maps" % self.pid, timeout=30)
        text = out.decode("utf-8", "replace")
        if rc != 0 or not text.strip():
            msg = (err or text or "").strip()
            raise EmulatorError("cannot read /proc/%d/maps: %s" % (
                self.pid, " ".join(msg.split())[:200] or "empty output"),
                code="maps_failed",
                hint="The app process may have exited, or root is unavailable on this emulator.")
        self._maps = parse_maps(text)
        return self._maps

    def modules(self) -> list[dict]:
        if self._modules is None:
            self._modules = maps_to_modules(self.maps())
        return self._modules

    def regions(self, refresh: bool = False) -> list[dict]:
        if self._regions is None or refresh:
            self._regions = maps_to_regions(self.maps())
        return self._regions

    def _readable_ranges(self) -> list[tuple[int, int]]:
        if self._ranges is None:
            rows = [r for r in self.maps() if "r" in r["perms"]]
            rows.sort(key=lambda r: r["start"])
            merged: list[list[int]] = []
            for r in rows:
                if merged and r["start"] <= merged[-1][1]:
                    if r["end"] > merged[-1][1]:
                        merged[-1][1] = r["end"]
                else:
                    merged.append([r["start"], r["end"]])
            self._ranges = [(a, b) for a, b in merged]
        return self._ranges

    def _read_pages_direct(self, page_start: int, npages: int) -> bytes:
        """dd `npages` pages of /proc/<pid>/mem starting at page index `page_start`."""
        out = bytearray()
        max_pages = max(1, self.scan_step // self.PAGE)
        done = 0
        while done < npages:
            n = min(max_pages, npages - done)
            cmd = "dd if=/proc/%d/mem bs=%d skip=%d count=%d 2>/dev/null" % (
                self.pid, self.PAGE, page_start + done, n)
            rc, data, err = self._exec(cmd, timeout=max(60, int(n * self.PAGE / (2 << 20)) + 30))
            want = n * self.PAGE
            if len(data) < want:
                out += data[:want]
                out += b"\x00" * (want - len(data))
                break
            out += data[:want]
            done += n
        return bytes(out)

    def _bulk_chunk(self, page_start: int, npages: int):
        """On-device dd -> gzip -1 -> wc -c, `adb pull` the .gz, decompress
        locally. Returns the decompressed bytes (possibly short at an
        unreadable page) or None on any operational failure."""
        want = npages * self.PAGE
        token = "pd_%d_%d_%d_%d" % (self.pid, page_start, npages,
                                    int(time.time() * 1000) & 0xFFFFFF)
        remote_bin = "/data/local/tmp/%s.bin" % token
        remote_gz = "/data/local/tmp/%s.gz" % token
        local_gz = None
        try:
            cmd = ("dd if=/proc/%d/mem bs=%d skip=%d count=%d of=%s 2>/dev/null; "
                   "gzip -1 -c %s > %s 2>/dev/null; rm -f %s; wc -c < %s" % (
                       self.pid, self.PAGE, page_start, npages, remote_bin,
                       remote_bin, remote_gz, remote_bin, remote_gz))
            rc, out, err = self._exec(cmd, timeout=max(180, int(want / (1 << 20)) + 120))
            txt = out.decode("ascii", "replace").strip().split()
            if rc != 0 or not txt:
                return None
            try:
                gz_size = int(txt[-1])
            except ValueError:
                return None
            if gz_size <= 0:
                return None
            fd, local_gz = tempfile.mkstemp(prefix="phantom_bulk_", suffix=".gz")
            os.close(fd)
            self.adb.pull(self.serial, remote_gz, local_gz,
                          timeout=max(180, int(want / (2 << 20)) + 120))
            with open(local_gz, "rb") as fh:
                raw = fh.read()
            if len(raw) != gz_size:
                return None
            data = gzip.decompress(raw)
            if len(data) > want:
                data = data[:want]
            return data
        except Exception as exc:
            self.say("[!] bulk read failed (%s) — falling back to direct dd" % exc)
            return None
        finally:
            try:
                self._exec("rm -f %s %s" % (remote_bin, remote_gz), timeout=15)
            except Exception:
                pass
            if local_gz:
                try:
                    os.remove(local_gz)
                except OSError:
                    pass

    def _read_pages(self, page_start: int, npages: int) -> bytes:
        if npages <= 0:
            return b""
        want = npages * self.PAGE
        if want < self.bulk_threshold:
            return self._read_pages_direct(page_start, npages)
        out = bytearray()
        done = 0
        step_pages = max(1, self.bulk_step // self.PAGE)
        while done < npages:
            n = min(step_pages, npages - done)
            chunk = self._bulk_chunk(page_start + done, n)
            if chunk is None:
                out += self._read_pages_direct(page_start + done, npages - done)
                done = npages
                break
            if len(chunk) < n * self.PAGE:
                out += chunk
                out += b"\x00" * (n * self.PAGE - len(chunk))
                done = npages
                break
            out += chunk
            done += n
        return bytes(out)

    def metadata_file_sizes(self) -> list[tuple[str, int]]:
        """(path, size) for metadata-like files open in /proc/<pid>/fd. Used
        as the expected size for a decrypted in-memory metadata buffer."""
        rc, out, err = self._exec("ls -l /proc/%d/fd 2>/dev/null" % self.pid, timeout=30)
        if rc != 0 or not out:
            return []
        paths = []
        for ln in out.decode("utf-8", "replace").splitlines():
            if "->" not in ln:
                continue
            path = _clean_map_path(ln.split("->", 1)[1])
            low = path.lower()
            if "global-metadata" not in low and "/metadata" not in low:
                continue
            if path not in paths:
                paths.append(path)
        res = []
        for path in paths[:4]:
            rc2, out2, _ = self._exec("wc -c < %s" % shlex.quote(path), timeout=20)
            if rc2 != 0:
                continue
            txt = out2.decode("ascii", "replace").strip().split()
            if txt and txt[0].isdigit():
                res.append((path, int(txt[0])))
        return res

    def _read_range(self, addr: int, size: int) -> bytes:
        if size <= 0:
            return b""
        P = self.PAGE
        pstart = addr & ~(P - 1)
        pend = (addr + size + P - 1) & ~(P - 1)
        raw = self._read_pages(pstart // P, (pend - pstart) // P)
        head = addr - pstart
        chunk = raw[head:head + size]
        if len(chunk) < size:
            chunk += b"\x00" * (size - len(chunk))
        return chunk

    def _read_impl(self, addr: int, size: int):
        """(bytes, gap_byte_count): unreadable/unmapped parts are zero-filled."""
        if size <= 0:
            return b"", 0
        addr = int(addr)
        out = bytearray(size)
        gaps = 0
        pos = addr
        end = addr + size
        ranges = self._readable_ranges()
        i = bisect.bisect_right(ranges, (pos, 1 << 64)) - 1
        if i < 0:
            i = 0
        while pos < end:
            while i < len(ranges) and ranges[i][1] <= pos:
                i += 1
            if i >= len(ranges) or ranges[i][0] >= end:
                gaps += end - pos
                break
            ra, rb = ranges[i]
            if ra > pos:
                gap = min(ra, end) - pos
                gaps += gap
                pos += gap
                if pos >= end:
                    break
            take_end = min(rb, end)
            n = take_end - pos
            data = self._read_range(pos, n)
            if len(data) < n:
                data += b"\x00" * (n - len(data))
            out[pos - addr:pos - addr + n] = data
            pos = take_end
            i += 1
        return bytes(out), gaps

    def read(self, addr: int, size: int) -> bytes:
        return self._read_impl(addr, size)[0]

    def read_filled(self, addr: int, size: int):
        return self._read_impl(addr, size)


class _RegionView:
    """Memory shim restricted to a subset of regions (metadata scan groups)."""

    def __init__(self, mem, regions: list[dict]):
        self.mem = mem
        self._regs = list(regions)
        self.scan_step = getattr(mem, "scan_step", 4 << 20)

    def regions(self) -> list[dict]:
        return self._regs

    def read(self, addr: int, size: int) -> bytes:
        return self.mem.read(addr, size)


_MD_SKIP_PREFIXES = ("/system", "/vendor", "/apex", "/product", "/odm", "/proc", "/sys",
                     "/memfd:", "/data/misc")
_MD_SKIP_SUFFIXES = (".so", ".oat", ".vdex", ".art", ".odex", ".apk")


def _metadata_regions_from_maps(mem) -> list[dict]:
    """Readable mappings that can hold global-metadata.dat: file-backed paths
    (including `/dev/zero (deleted)` shared buffers) plus anonymous regions.
    Built from raw `maps()` rows because `maps_to_regions` drops `/dev`."""
    try:
        rows = mem.maps()
    except Exception:
        rows = []
    if rows:
        out = []
        for r in rows:
            if "r" not in (r.get("perms") or ""):
                continue
            p = _clean_map_path(r.get("path") or "")
            low = p.lower()
            if p.startswith("/"):
                if any(low.startswith(pre) for pre in _MD_SKIP_PREFIXES):
                    continue
                if any(low.endswith(sfx) for sfx in _MD_SKIP_SUFFIXES):
                    continue
            elif p:
                p = ""   # [heap] / [anon:...] / [stack] count as anonymous
            out.append({"base": int(r["start"]), "size": int(r["end"]) - int(r["start"]),
                        "perms": r.get("perms") or "", "path": p})
        return out
    return [dict(r) for r in mem.regions()]


def _find_metadata_memory(mem, log=None):
    """Locate global-metadata.dat in process memory:
      1. named mappings whose path contains 'metadata' (lenient start probe,
         then a magic scan of that region);
      2. on-device metadata file sizes from /proc/<pid>/fd matched against a
         lenient header probe (decrypted buffers whose size equals the file);
      3. lenient start probe over all candidate regions (named metadata,
         /dev/zero or shared, writable, other);
      4. magic scan of file-backed then anonymous regions.
    Returns the largest hit or None."""
    say = log or (lambda *a: None)
    regs = _metadata_regions_from_maps(mem)

    def named(rs):
        return [r for r in rs if "metadata" in (r.get("path") or "").lower()]

    named_regs = named(regs)
    if named_regs:
        say("[*] Metadata scan: %d named metadata mapping(s)" % len(named_regs))
        view = _RegionView(mem, named_regs)
        hits = memdump.scan_metadata_starts(view, say)
        if hits:
            return hits[0]
        hits = memdump.scan_metadata(view, say)
        if hits:
            return hits[0]

    sizes_fn = getattr(mem, "metadata_file_sizes", None)
    if callable(sizes_fn):
        try:
            fds = sizes_fn()
        except Exception:
            fds = []
        for path, fsize in fds:
            say("[*] Metadata fd: %s (%d bytes)" % (path, fsize))
            hits = memdump.scan_metadata_starts(_RegionView(mem, regs), say,
                                                expected_size=fsize)
            if hits:
                return hits[0]

    def rank(r):
        p = (r.get("path") or "").lower()
        perms = r.get("perms") or ""
        if "metadata" in p:
            return 0
        if p == "/dev/zero" or "s" in perms:
            return 1
        if "w" in perms:
            return 2
        return 3

    ordered = sorted(regs, key=rank)
    if ordered:
        say("[*] Metadata start probe: %d candidate region(s)" % len(ordered))
        hits = memdump.scan_metadata_starts(_RegionView(mem, ordered), say)
        if hits:
            return hits[0]
    file_backed = [r for r in ordered if (r.get("path") or "").startswith("/")]
    anon = [r for r in ordered if not (r.get("path") or "").startswith("/")]
    for label, group in (("file-backed", file_backed), ("anonymous", anon)):
        if not group:
            continue
        say("[*] Metadata scan: %d %s region(s)" % (len(group), label))
        hits = memdump.scan_metadata(_RegionView(mem, group), say)
        if hits:
            return hits[0]
    return None
# ====================================================================== emulator session
class EmulatorSession:
    """Attached emulator/device: props, root, install, launch, runtime dump."""

    def __init__(self, adb, serial: str, profile: str | None = None, log=None):
        self.adb = adb
        self.serial = serial
        self.say = log or (lambda *a: None)
        self._props = None
        self._root_mode = None
        self._profile = profile
        self._device = None

    # ---------------------------------------------------------------- attach
    @classmethod
    def attach(cls, serial: str | None = None, adb=None, log=None, probe: bool = True,
               auto_start: bool = False, emulator_exe: str | None = None,
               wait_timeout: float = 90.0, start_hooks=None):
        """Attach to an online device. With `auto_start=True` and no online
        match, an installed emulator launcher is started and waited for; a host
        without any installed emulator logs the hint and falls through to the
        regular structured errors (no_device / device_not_found)."""
        say = log or (lambda *a: None)
        cli = adb if (adb is not None and not isinstance(adb, str)) else Adb(adb)
        devs = cli.devices()
        if auto_start:
            online = [d for d in devs if d.get("state") == "device"]
            have = any(d["serial"] == serial for d in devs) if serial else bool(online)
            if not have:
                hooks = dict(start_hooks or {})
                prof = profile_for_endpoint(serial) if serial else None
                try:
                    ensure_device(cli, serial=None, profile=prof or None, log=say,
                                  auto_start=True, exe=emulator_exe,
                                  wait_timeout=wait_timeout, **hooks)
                except EmulatorError as exc:
                    if exc.code != "emulator_not_installed":
                        raise
                    say("[!] %s" % exc)
                    if exc.hint:
                        say("    hint: %s" % exc.hint)
                devs = cli.devices()
        match = None
        if serial:
            match = next((d for d in devs if d["serial"] == serial), None)
            if match is None and ":" in serial:
                ok, blob = cli.connect(serial, timeout=5)
                if ok:
                    devs = cli.devices()
                    match = next((d for d in devs if d["serial"] == serial), None)
            if match is None:
                known = ", ".join(d["serial"] for d in devs) or "none"
                raise EmulatorError("emulator %s not found (adb devices: %s)" % (serial, known),
                                    hint="Start the emulator, wait for it to boot, then Scan again. "
                                         "For LDPlayer / BlueStacks / MuMu / Nox / MEmu enable ADB "
                                         "debugging in the emulator settings.",
                                    code="device_not_found")
        else:
            online = [d for d in devs if d.get("state") == "device"]
            if not online:
                if devs:
                    d0 = describe_device(devs[0])
                    raise EmulatorError("emulator %s is %s" % (d0["serial"], d0["state"]),
                                        hint=d0.get("state_hint") or "Bring the device online and retry.",
                                        code="device_" + d0["state"])
                raise EmulatorError("no emulator/device found by adb",
                                    hint="Start an emulator (LDPlayer, BlueStacks, MuMu, Nox, MEmu, "
                                         "Genymotion, Waydroid or an AVD) with ADB debugging enabled, "
                                         "then Scan.",
                                    code="no_device")
            match = online[0]
        d = describe_device(match)
        if d["state"] != "device":
            raise EmulatorError("emulator %s is %s" % (d["serial"], d["state"]),
                                hint=d.get("state_hint") or "Bring the device online and retry.",
                                code="device_" + d["state"])
        sess = cls(cli, d["serial"], profile=d.get("profile"), log=say)
        sess._device = d
        say("[+] Attached to %s" % format_device(d))
        return sess

    # ---------------------------------------------------------------- props
    def props(self, refresh: bool = False) -> dict:
        if self._props is None or refresh:
            out = self.adb.shell(self.serial, "getprop", timeout=30, check=False)
            self._props = parse_getprop(out)
            if not self._props:
                raise EmulatorError("getprop returned nothing on %s" % self.serial,
                                    code="getprop_failed",
                                    hint="The device may be offline — run `adb devices`.")
        return self._props

    def profile(self) -> str:
        if not self._profile or self._profile in ("Unknown", "Android device"):
            try:
                self._profile = profile_from_props(self.props())
            except (AdbError, EmulatorError):
                self._profile = self._profile or "Unknown"
        return self._profile

    def abis(self) -> list[str]:
        abis = device_abis(self.props())
        if not abis:
            out = self.adb.shell(self.serial, "getprop ro.product.cpu.abi", timeout=15, check=False)
            if out.strip():
                abis = [out.strip()]
        return abis

    def density(self):
        p = self.props()
        raw = p.get("ro.sf.lcd_density") or p.get("qemu.sf.lcd_density") or ""
        try:
            v = int(str(raw).strip())
            return v if v > 0 else None
        except ValueError:
            return None

    def native_bridge(self) -> bool:
        return has_native_bridge(self.props())

    def device_info(self) -> dict:
        p = self.props()
        try:
            adb_ver = self.adb.version()
        except Exception:
            adb_ver = ""
        return {
            "serial": self.serial,
            "profile": self.profile(),
            "state": (self._device or {}).get("state", "device"),
            "model": p.get("ro.product.model") or (self._device or {}).get("model") or "",
            "manufacturer": p.get("ro.product.manufacturer", ""),
            "android": p.get("ro.build.version.release", ""),
            "sdk": p.get("ro.build.version.sdk", ""),
            "abi": p.get("ro.product.cpu.abi", ""),
            "abilist": p.get("ro.product.cpu.abilist", ""),
            "abis": device_abis(p),
            "native_bridge": has_native_bridge(p),
            "density": self.density() or 0,
            "fingerprint": p.get("ro.build.fingerprint", ""),
            "adb": getattr(self.adb, "path", ""),
            "adb_version": adb_ver,
        }

    # ---------------------------------------------------------------- root
    @staticmethod
    def _is_root_id(out: str) -> bool:
        return bool(re.search(r"uid=0\b", out or ""))

    def _shell_quiet(self, command: str, timeout: float = 15) -> str:
        try:
            return self.adb.shell(self.serial, command, timeout=timeout, check=False) or ""
        except AdbError:
            return ""

    def ensure_root(self) -> str:
        """'adb' (adbd runs as root) or 'su' (commands wrapped in su -c)."""
        if self._root_mode:
            return self._root_mode
        if self._is_root_id(self._shell_quiet("id")):
            self._root_mode = "adb"
            return "adb"
        proc = self.adb.run(["root"], serial=self.serial, timeout=10, check=False)
        blob = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        low = blob.lower()
        if "restarting adbd as root" in low or "already running as root" in low:
            self.adb.run(["wait-for-device"], serial=self.serial, timeout=30, check=False)
            time.sleep(0.5)
            if self._is_root_id(self._shell_quiet("id")):
                self._root_mode = "adb"
                return "adb"
        if self._is_root_id(self._shell_quiet("su -c id")):
            self._root_mode = "su"
            return "su"
        if self._is_root_id(self._shell_quiet("su 0 id")):
            self._root_mode = "su"
            return "su"
        raise EmulatorError(
            "root access is not available on %s — the memory dump needs root" % self.serial,
            hint="Use a rooted / adb-root emulator (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, "
                 "Waydroid or an AVD without Google Play), or switch the dump mode to 'installed' "
                 "which pulls the installed APK splits without root.",
            code="root_denied")

    # ---------------------------------------------------------------- pids
    def app_pids(self, package: str) -> list[int]:
        pkg = (package or "").strip()
        if not pkg:
            return []
        out = self._shell_quiet("pidof %s" % pkg)
        pids = [int(x) for x in out.split() if x.isdigit()]
        if pids:
            return pids
        for cmd in ("ps -A", "ps"):
            out = self._shell_quiet(cmd)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[-1] == pkg and parts[1].isdigit():
                    pids.append(int(parts[1]))
            if pids:
                break
        return pids

    def find_app_pid(self, package: str):
        pids = self.app_pids(package)
        return pids[0] if pids else None

    def package_from_pid(self, pid: int) -> str:
        rc, out, err = self.adb.exec_out(self.serial, "cat /proc/%d/cmdline" % int(pid), timeout=15)
        txt = out.decode("utf-8", "replace").replace("\x00", " ").strip()
        return txt.split()[0] if txt else ""

    def find_il2cpp_pid(self) -> list[int]:
        """Root-side fallback: every pid whose maps contain libil2cpp."""
        mode = self.ensure_root()
        cmd = ("for d in /proc/[0-9]*; do grep -q libil2cpp \"$d/maps\" 2>/dev/null "
               "&& echo ${d#/proc/}; done")
        rc, out, err = self.adb.exec_out(self.serial, _wrap_root(cmd, mode), timeout=60)
        pids = [int(x) for x in out.decode("utf-8", "replace").split() if x.isdigit()]
        return sorted(set(pids))


def format_device_info(info: dict) -> str:
    lines = [
        "Serial        : %s" % info.get("serial", ""),
        "Profile       : %s" % info.get("profile", ""),
        "State         : %s" % info.get("state", ""),
        "Model         : %s (%s)" % (info.get("model") or "?", info.get("manufacturer") or "?"),
        "Android       : %s (SDK %s)" % (info.get("android") or "?", info.get("sdk") or "?"),
        "ABI           : %s" % (info.get("abi") or "?"),
        "ABI list      : %s" % (info.get("abilist") or "?"),
        "Native bridge : %s" % ("yes" if info.get("native_bridge") else "no"),
        "Density       : %s" % (info.get("density") or "?"),
        "Fingerprint   : %s" % (info.get("fingerprint") or "?"),
        "ADB           : %s (%s)" % (info.get("adb", ""), info.get("adb_version", "")),
    ]
    return "\n".join(lines)


# ====================================================================== install / launch
def _find_member(members_lower: dict, name: str) -> str:
    base = os.path.basename(name).lower()
    return members_lower.get(name.lower()) or members_lower.get(base) or ""


def _run_install(session, verb: str, files: list[str], say, timeout: float = 900) -> dict:
    flags = ["-r", "-d"]

    def attempt(fl):
        say("[*] adb %s %s %s" % (verb, " ".join(fl), " ".join(os.path.basename(f) for f in files)))
        if verb == "install-multiple":
            proc = session.adb.install_multiple(session.serial, files, fl, timeout=timeout)
        else:
            proc = session.adb.install(session.serial, files[0], fl, timeout=timeout)
        out = proc.stdout if isinstance(proc.stdout, str) else (proc.stdout or "").decode("utf-8", "replace")
        err = proc.stderr if isinstance(proc.stderr, str) else (proc.stderr or "").decode("utf-8", "replace")
        blob = (out + "\n" + err).strip()
        return parse_install_output(blob, proc.returncode), blob

    t0 = time.time()
    res, blob = attempt(flags)
    if not res["ok"] and res.get("code") == "INSTALL_FAILED_TEST_ONLY":
        say("[!] APK is testOnly — retrying with -t")
        res, blob = attempt(flags + ["-t"])
    res["output"] = blob
    dt = time.time() - t0
    if res["ok"]:
        say("[+] %s ok (%.1fs)" % (verb, dt))
    else:
        say("[!] %s failed: %s" % (verb, res.get("message") or res.get("code") or "unknown error"))
        if res.get("hint"):
            say("    hint: %s" % res["hint"])
    return res


def install_bundle(session, archive: str, log=None, timeout: float = 900) -> dict:
    """Install an APK / XAPK / APKM / APKS onto the attached emulator: bundle
    manifest read, split selection by device ABI / native bridge / density,
    plain `adb install` for APKs, `adb install-multiple` for split bundles."""
    say = log or (lambda *a: None)
    man = read_bundle_manifest(archive)
    pkg = man["package"]
    say("[*] Bundle: %s (%s)  package=%s  version=%s (%s)" % (
        os.path.basename(archive), man["kind"], pkg or "?",
        man["version_name"] or "?", man["version_code"] or "?"))
    abis = session.abis()
    nb = session.native_bridge()
    density = session.density()
    kind = man["kind"]
    files: list[str] = []
    splits_used: list[dict] = []
    tmpdir = None
    try:
        if kind == "APK":
            files = [os.path.abspath(archive)]
            splits_used = [{"file": os.path.basename(archive), "id": "base"}]
            res = _run_install(session, "install", files, say, timeout)
        else:
            selected = select_splits(man["splits"], abis, native_bridge=nb, density=density)
            say("[*] Splits: %d of %d selected (abis=%s%s, density=%s)" % (
                len(selected), len(man["splits"]), ",".join(abis) or "?",
                ", native-bridge" if nb else "", density or "?"))
            tmpdir = tempfile.mkdtemp(prefix="phantom_emu_install_")
            with zipfile.ZipFile(archive, "r") as zf:
                members = {n.lower(): n for n in zf.namelist() if not n.endswith("/")}
                for sp in selected:
                    member = _find_member(members, sp["file"])
                    if not member:
                        raise EmulatorError("split %s not found inside %s" % (
                            sp["file"], os.path.basename(archive)), code="split_missing",
                            hint="The bundle manifest lists a split that is missing from the archive — "
                                 "re-download the bundle.")
                    dst = os.path.join(tmpdir, os.path.basename(member))
                    with zf.open(member) as src, open(dst, "wb") as out:
                        shutil.copyfileobj(src, out, 1 << 20)
                    files.append(dst)
                    splits_used.append({"file": member, "id": sp["id"]})
            verb = "install" if len(files) == 1 else "install-multiple"
            res = _run_install(session, verb, files, say, timeout)
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
    if not res["ok"]:
        raise EmulatorError("install failed: %s" % (res.get("message") or res.get("code") or "unknown error"),
                            hint=res.get("hint"), code=res.get("code") or "install_failed")
    say("[+] Installed %s %s (%s)" % (pkg or "package", man["version_name"] or "?", kind))
    return {"ok": True, "package": pkg, "version_name": man["version_name"],
            "version_code": man["version_code"], "kind": kind, "splits": splits_used,
            "files": [os.path.basename(f) for f in files], "output": res.get("output", ""),
            "abis": abis}


def launch_app(session, package: str, log=None, activity: str | None = None,
               timeout: float = 30) -> dict:
    """Start the app: launcher intent via monkey (or explicit am start -n)."""
    say = log or (lambda *a: None)
    pkg = (package or "").strip()
    if not pkg:
        raise EmulatorError("no package name to launch", code="no_package",
                            hint="Install a bundle first (its package is read from the manifest) "
                                 "or type the package name.")
    if activity:
        cmd = "am start -n %s/%s" % (pkg, activity)
    else:
        cmd = "monkey -p %s -c android.intent.category.LAUNCHER 1" % pkg
    say("[*] Launching %s" % pkg)
    out = session.adb.shell(session.serial, cmd, timeout=timeout, check=False) or ""
    low = out.lower()
    bad = ("no activities found", "monkey aborted", "error type", "does not exist",
           "unable to resolve intent", "exception")
    if any(b in low for b in bad):
        raise EmulatorError("launch failed for %s: %s" % (pkg, " ".join(out.split())[:300]),
                            hint="The package may not be installed, or it has no launcher activity — "
                                 "install the bundle first or check the package name.",
                            code="launch_failed")
    say("[+] Launched %s" % pkg)
    return {"ok": True, "package": pkg, "activity": activity or "", "output": out.strip()}
# ====================================================================== runtime dump
def _dump_memory(session, package: str, pid, outdir: str, log=None) -> dict:
    """Root memory dump: /proc/<pid>/maps + /proc/<pid>/mem -> flat ELF + metadata."""
    say = log or (lambda *a: None)
    mode = session.ensure_root()
    say("[*] Root mode: %s" % ("adb root" if mode == "adb" else "su"))
    if not pid:
        pids = session.app_pids(package) if package else []
        if not pids:
            pids = session.find_il2cpp_pid()
            if pids and not package:
                package = session.package_from_pid(pids[0])
        if not pids:
            raise EmulatorError("app %s is not running" % (package or "?"), code="not_running",
                                hint="Launch the app first (or tick 'Launch before dump'), wait until "
                                     "it passes the loading screen, then dump again.")
        pid = pids[0]
    mem = AdbProcessMemory(session.adb, session.serial, int(pid), root_mode=mode, log=say)
    rows = mem.maps()
    say("[*] /proc/%d/maps: %d mappings (%d readable)" % (
        int(pid), len(rows), sum(1 for r in rows if "r" in r["perms"])))
    img = memdump.find_elf_image(mem, say)
    if not img:
        raise EmulatorError("libil2cpp image not found in process %d" % int(pid), code="no_image",
                            hint="The app may still be loading, or this is not a Unity IL2CPP build.")
    md = _find_metadata_memory(mem, say)
    if not md:
        raise EmulatorError("global-metadata.dat header (0xFAB11BAF) not found in process %d" % int(pid),
                            code="no_metadata",
                            hint="The app may still be loading — wait until the game reaches its main "
                                 "screen and retry, or use dump mode 'installed' (reads the installed "
                                 "APK splits, no memory scan).")
    base = img["base"]
    so_path = os.path.join(outdir, memdump.so_name(base, img.get("soname") or "libil2cpp.so"))
    md_path = os.path.join(outdir, memdump.md_name(base, md["version"]))
    so = memdump.dump_elf_image(mem, base, img["span"], so_path, say)
    dat = memdump.dump_metadata(mem, md["addr"], md["size"], md["version"], md_path, say)
    return {"mode": "memory", "pid": int(pid), "package": package or "", "base": base,
            "so": so, "metadata": dat, "soname": img.get("soname", "libil2cpp.so"),
            "root": mode, "elf_class": img.get("class")}


def _dump_installed(session, package: str, outdir: str, log=None) -> dict:
    """No-root dump: pull the installed APK splits via `pm path` into a temp
    XAPK and extract libil2cpp.so + global-metadata.dat with core.xapk."""
    say = log or (lambda *a: None)
    pkg = (package or "").strip()
    if not pkg:
        raise EmulatorError("no package name for installed-mode dump", code="no_package",
                            hint="Install a bundle first or type the package name "
                                 "(e.g. com.dts.freefiremax).")
    out = session.adb.shell(session.serial, "pm path %s" % pkg, timeout=30, check=False) or ""
    paths = parse_pm_paths(out)
    if not paths:
        raise EmulatorError("package %s is not installed on %s" % (pkg, session.serial),
                            code="not_installed",
                            hint="Install the APK/XAPK first (Install button) or check the package name.")
    say("[*] %s has %d installed APK(s)" % (pkg, len(paths)))
    os.makedirs(outdir, exist_ok=True)
    tmpdir = tempfile.mkdtemp(prefix="phantom_emu_pull_")
    try:
        bundle = os.path.join(tmpdir, "%s.xapk" % pkg)
        splits: list[str] = []
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as zf:
            for i, remote in enumerate(paths):
                base = os.path.basename(remote)
                if not base.endswith(".apk"):
                    base = "split_%d.apk" % i
                local = os.path.join(tmpdir, base)
                say("[*] Pulling %s ..." % remote)
                session.adb.pull(session.serial, remote, local, timeout=1800)
                zf.write(local, base)
                splits.append(base)
                try:
                    os.remove(local)
                except OSError:
                    pass
            zf.writestr("manifest.json", json.dumps({
                "package_name": pkg,
                "split_apks": [{"file": s, "id": os.path.splitext(s)[0]} for s in splits],
            }, indent=2))
        say("[*] Extracting libil2cpp.so + global-metadata.dat from the installed splits ...")
        dest = os.path.join(outdir, "installed_%s" % pkg.replace(".", "_"))
        res = xapk.extract(bundle, dest_dir=dest, progress=say)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return {"mode": "installed", "package": pkg, "split_paths": paths, "dest": dest, "xapk": res}


def run_static_pipeline(elf_path: str, md_path: str, outdir: str, va_base=None,
                        label: str | None = None, log=None) -> dict:
    """Elf -> Metadata -> Il2Cpp -> dump.cs / script.json / stringliteral.json /
    il2cpp.h / Offsets.hpp for a dumped (or installed) pair."""
    say = log or (lambda *a: None)
    from .elf import Elf
    from .metadata import Metadata
    from .il2cpp import Il2Cpp
    from .dumpers import write_all_static, DEFAULT_VA_BASE
    tools_dir = os.path.join(ROOT, "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import build_offsets
    os.makedirs(outdir, exist_ok=True)
    va = DEFAULT_VA_BASE if va_base is None else int(va_base)
    t0 = time.time()
    say("[*] Static pipeline: Elf -> Metadata -> Il2Cpp ...")
    e = Elf(elf_path)
    try:
        if not getattr(e, "is_elf", False):
            raise EmulatorError("dumped image is not a valid ELF: %s" % elf_path, code="bad_elf",
                                hint="The memory dump may be truncated — retry the dump.")
        md = Metadata(md_path)
        ic = Il2Cpp(e, md)
        say("[*] Loaded %d types, %d methods (metadata v%d, ELF%d) in %.1fs" % (
            len(md.type_defs), len(md.methods), md.version,
            32 if e.ptr_size == 4 else 64, time.time() - t0))
        res = write_all_static(ic, outdir, va, log=say)
        off_path, off_hash = build_offsets.build_for(
            ic, os.path.join(outdir, "Offsets.hpp"), label=label, verbose=False)
        res["offsets"] = {"path": off_path, "sha256": off_hash, "mode": "generic"}
        say("[+] Offsets.hpp: %s (sha256 %s)" % (off_path, off_hash))
    finally:
        try:
            e.close()
        except Exception:
            pass
    return res


def _finish_runtime(session, res: dict, outdir: str, say, pipeline: bool = False,
                    va_base=None) -> dict:
    out = dict(res)
    if res.get("mode") == "installed":
        xr = res["xapk"]
        elf_path = xr["so_path"]
        md_path = xr["md_path"]
        out.update({
            "so": {"path": elf_path, "bytes": xr.get("so_size"), "sha256": xr.get("so_sha256")},
            "metadata": {"path": md_path, "bytes": xr.get("md_size"),
                         "sha256": xr.get("md_sha256"), "version": xr.get("metadata_version")},
            "soname": "libil2cpp.so",
            "abis": xr.get("abis", []),
            "warnings": xr.get("warnings", []),
            "dest": res.get("dest") or xr.get("dest_dir"),
        })
        label = "installed %s" % (res.get("package") or "")
    else:
        elf_path = res["so"]["path"]
        md_path = res["metadata"]["path"]
        label = "runtime %s" % (res.get("soname") or "libil2cpp.so")
        out["warnings"] = []
    out["elf_path"] = elf_path
    out["md_path"] = md_path
    out["outdir"] = outdir
    out["label"] = label
    if pipeline:
        say("[*] Running static pipeline into %s ..." % outdir)
        pres = run_static_pipeline(elf_path, md_path, outdir, va_base=va_base, label=label, log=say)
        out["pipeline"] = pres
        out["offsets"] = pres.get("offsets")
    return out


def dump_runtime(session, package: str | None = None, outdir: str | None = None,
                 mode: str = "auto", log=None, launch: bool = False, wait: float = 20.0,
                 pipeline: bool = False, va_base=None) -> dict:
    """Runtime dump from the attached emulator.
    mode=memory: root /proc/<pid>/mem dump of libil2cpp + metadata.
    mode=installed: pull installed APK splits + extract (no root).
    mode=auto: memory first, installed fallback."""
    say = log or (lambda *a: None)
    if mode not in ("auto", "memory", "installed"):
        raise EmulatorError("unknown runtime dump mode: %s" % mode, code="bad_mode",
                            hint="Use auto, memory or installed.")
    if outdir is None:
        outdir = DEFAULT_OUT
    os.makedirs(outdir, exist_ok=True)
    pkg = (package or "").strip()
    if launch:
        launch_app(session, pkg, log=say)
        if wait and wait > 0:
            say("[*] Waiting up to %.0fs for %s to start ..." % (float(wait), pkg))
            deadline = time.time() + float(wait)
            while time.time() < deadline:
                if session.app_pids(pkg):
                    break
                time.sleep(0.5)
    res = None
    if mode in ("auto", "memory"):
        try:
            res = _dump_memory(session, pkg, None, outdir, say)
        except (EmulatorError, AdbError, memdump.MemDumpError) as exc:
            if mode == "memory":
                raise
            say("[!] Memory dump unavailable (%s) — falling back to installed-split extraction" % exc)
            res = None
    if res is None:
        res = _dump_installed(session, pkg, outdir, say)
    return _finish_runtime(session, res, outdir, say, pipeline=pipeline, va_base=va_base)
# ====================================================================== selftest doubles / synthetic fixtures
def _make_elf32(span: int = 0x120000, soname: str = "libil2cpp.so", machine: int = 40) -> bytes:
    buf = bytearray(span)
    buf[0:16] = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into("<HHIIIIIHHHHHH", buf, 16,
                     3, machine, 1, 0, 52, 0, 0x5000000, 52, 32, 2, 40, 0, 0)
    struct.pack_into("<IIIIIIII", buf, 52, 1, 0, 0, 0, span, span, 5, 0x1000)      # PT_LOAD
    struct.pack_into("<IIIIIIII", buf, 84, 2, 0x1000, 0x1000, 0x1000, 0x40, 0x40, 6, 4)  # PT_DYNAMIC
    struct.pack_into("<II", buf, 0x1000, 5, 0x1100)     # DT_STRTAB
    struct.pack_into("<II", buf, 0x1008, 14, 0)         # DT_SONAME
    struct.pack_into("<II", buf, 0x1010, 0, 0)          # DT_NULL
    sb = soname.encode("ascii") + b"\x00"
    buf[0x1100:0x1100 + len(sb)] = sb
    return bytes(buf)


def _make_elf64(span: int = 0x120000, soname: str = "libil2cpp.so", machine: int = 183) -> bytes:
    buf = bytearray(span)
    buf[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16,
                     3, machine, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, span, span, 0x1000)      # PT_LOAD
    struct.pack_into("<IIQQQQQQ", buf, 120, 2, 6, 0x1000, 0x1000, 0x1000, 0x40, 0x40, 8)  # PT_DYNAMIC
    struct.pack_into("<QQ", buf, 0x1000, 5, 0x1100)     # DT_STRTAB
    struct.pack_into("<QQ", buf, 0x1010, 14, 0)         # DT_SONAME
    struct.pack_into("<QQ", buf, 0x1020, 0, 0)          # DT_NULL
    sb = soname.encode("ascii") + b"\x00"
    buf[0x1100:0x1100 + len(sb)] = sb
    return bytes(buf)


def _make_metadata(version: int = 29) -> bytes:
    """Minimal valid metadata header: magic + version + one (offset,size) pair
    spanning 0x110100 bytes (parse_metadata_header accepts it)."""
    vals = [0] * 64
    vals[0] = 0x100
    vals[1] = 0x110000
    hdr = struct.pack("<Ii", memdump.MD_MAGIC, version) + struct.pack("<64i", *vals)
    total = 0x110100
    return hdr + b"\x00" * (total - len(hdr))


def _make_axml(package: str, version_name: str, version_code) -> bytes:
    """Binary AndroidManifest.xml (AXML) with <manifest package versionName versionCode>."""
    strings = ["manifest", "package", "versionName", "versionCode", package, version_name]
    idx = {s: i for i, s in enumerate(strings)}
    sdata = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(sdata))
        raw = s.encode("utf-8")
        sdata += bytes([len(s), len(raw)]) + raw + b"\x00"
    hdr_size = 28
    strings_start = hdr_size + 4 * len(strings)
    pool_size = strings_start + len(sdata)
    pool = struct.pack("<HHIIIIII", 0x0001, hdr_size, pool_size, len(strings), 0,
                       0x100, strings_start, 0)
    pool += b"".join(struct.pack("<I", o) for o in offsets) + bytes(sdata)
    attrs = [
        (idx["package"], 0x03, idx[package]),
        (idx["versionName"], 0x03, idx[version_name]),
        (idx["versionCode"], 0x10, int(version_code)),
    ]
    el_size = 36 + 20 * len(attrs)
    el = struct.pack("<HHIIIIIHHHHHH", 0x0102, 16, el_size, 1, 0xFFFFFFFF,
                     0xFFFFFFFF, idx["manifest"], 20, 20, len(attrs), 0, 0, 0)
    for name_idx, dtype, data in attrs:
        el += struct.pack("<IIIHBBI", 0xFFFFFFFF, name_idx, 0xFFFFFFFF, 8, 0, dtype, data)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(el)) + pool + el


def _make_fake_xapk(path: str, package: str = "com.test.game",
                    version_name: str = "1.2.3", version_code: int = 45) -> str:
    span = 0x120000
    md = _make_metadata(29)

    def apk_bytes(members: dict) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in members.items():
                zf.writestr(name, data)
        return buf.getvalue()

    base = apk_bytes({
        "AndroidManifest.xml": _make_axml(package, version_name, version_code),
        "assets/bin/Data/Managed/Metadata/global-metadata.dat": md,
    })
    arm64 = apk_bytes({"lib/arm64-v8a/libil2cpp.so": _make_elf64(span=span)})
    armv7 = apk_bytes({"lib/armeabi-v7a/libil2cpp.so": _make_elf32(span=span)})
    xhdpi = apk_bytes({"res/drawable-xhdpi/icon.png": b"\x89PNG\r\n\x1a\n"})
    manifest = {
        "package_name": package, "version_name": version_name,
        "version_code": str(version_code),
        "split_apks": [
            {"file": "base.apk", "id": "base"},
            {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"},
            {"file": "config.armeabi_v7a.apk", "id": "config.armeabi_v7a"},
            {"file": "config.xhdpi.apk", "id": "config.xhdpi"},
        ],
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("base.apk", base)
        zf.writestr("config.arm64_v8a.apk", arm64)
        zf.writestr("config.armeabi_v7a.apk", armv7)
        zf.writestr("config.xhdpi.apk", xhdpi)
    return path


class _FakeProc:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeProcMemory:
    """Synthetic /proc/<pid> memory image: readable chunks + maps lines."""

    def __init__(self):
        self.chunks: list[tuple] = []   # (start, data, perms, offset, path)

    def add(self, start: int, data: bytes, perms: str = "r-xp", offset: int = 0, path: str = ""):
        self.chunks.append((start, bytes(data), perms, offset, path))

    def maps_text(self) -> str:
        lines = []
        for start, data, perms, offset, path in self.chunks:
            lines.append("%08x-%08x %s %08x 00:00 0 %s" % (
                start, start + len(data), perms, offset, path))
        return "\n".join(lines) + "\n"

    def read_pages(self, bs: int, skip: int, count: int) -> bytes:
        out = bytearray(count * bs)
        lo, hi = skip * bs, skip * bs + count * bs
        for start, data, perms, offset, path in self.chunks:
            if "r" not in perms:
                continue
            a = max(lo, start)
            b = min(hi, start + len(data))
            if a < b:
                out[a - lo:b - lo] = data[a - start:b - start]
        return bytes(out)


def _fake_process_memory(elf_base: int = 0xE0000000, md_base: int = 0x90000000,
                         span: int = 0x120000, md_version: int = 29) -> _FakeProcMemory:
    mem = _FakeProcMemory()
    mem.add(0x71000000, b"\x00" * 0x20000, "r--p", 0,
            "/data/app/~~abc/com.test.game-xyz/base.apk")
    mem.add(0x70000000, b"\x00" * 0x10000, "r-xp", 0, "/system/lib/libc.so")
    mem.add(elf_base, _make_elf32(span=span), "r-xp", 0,
            "/data/app/~~abc/com.test.game-xyz/lib/arm/libil2cpp.so")
    md = _make_metadata(md_version)
    pad = ((len(md) + 0xFFF) & ~0xFFF) - len(md)
    mem.add(md_base, md + b"\x00" * pad, "rw-p", 0, "")
    return mem


class _FakeAdb:
    """In-memory adb double for the emulator selftest / unit tests."""

    def __init__(self, mem: _FakeProcMemory | None = None, pid: int = 4321,
                 package: str = "com.test.game", root: str = "su", running: bool = True):
        self.path = "fake-adb"
        self.mem = mem
        self.pid = pid
        self.package = package
        self.root = root
        self._running = running
        self.device_list: list[dict] = []
        self.connectable: set[str] = set()
        self.installed: dict[str, dict] = {}
        self.fail_install: str | None = None
        self.launched: list[str] = []
        self.installs: list[dict] = []
        self.calls: list[list] = []
        self._remote_files: dict[str, bytes] = {}
        self.bulk_reads = 0
        self.direct_reads = 0
        self.fail_bulk = False
        self.props = {
            "ro.product.model": "Fake Phone",
            "ro.product.manufacturer": "Phantom",
            "ro.build.version.release": "13",
            "ro.build.version.sdk": "33",
            "ro.product.cpu.abi": "x86_64",
            "ro.product.cpu.abilist": "x86_64,arm64-v8a,armeabi-v7a,armeabi",
            "ro.dalvik.vm.native.bridge": "libndk_translation.so",
            "ro.sf.lcd_density": "320",
            "ro.build.fingerprint": "phantom/fake/fake:13/TP1A/1:userdebug/test-keys",
        }

    # ---------------------------------------------------------------- adb surface
    def devices(self, timeout: float = 20) -> list[dict]:
        return [dict(d) for d in self.device_list]

    def connect(self, hostport: str, timeout: float = 5):
        if hostport in self.connectable:
            if not any(d["serial"] == hostport for d in self.device_list):
                self.device_list.append({"serial": hostport, "state": "device", "details": {},
                                         "model": "", "device": "", "product": "",
                                         "transport_id": ""})
            return True, "connected to %s" % hostport
        return False, "cannot connect to %s" % hostport

    def disconnect(self, hostport: str, timeout: float = 5) -> None:
        self.device_list = [d for d in self.device_list if d["serial"] != hostport]

    def version(self) -> str:
        return "Android Debug Bridge version 1.0.41 (fake)"

    def run(self, args: list, serial: str | None = None, timeout: float = 30,
            binary: bool = False, check: bool = True, stdin_bytes=None):
        self.calls.append(list(args))
        op = args[0] if args else ""
        if op == "root":
            if self.root == "adb":
                return _FakeProc(0, "restarting adbd as root\n", "")
            return _FakeProc(1, "", "adbd cannot run as root in production builds\n")
        return _FakeProc(0, "", "")

    @staticmethod
    def _unwrap(command: str) -> str:
        c = command
        if c.startswith("su -c '") and c.endswith("'"):
            c = c[7:-1].replace("'\\''", "'")
        return c

    def shell(self, serial: str, command: str, timeout: float = 30, check: bool = True) -> str:
        cmd = self._unwrap(command)
        if cmd == "getprop":
            return "\n".join("[%s]: [%s]" % (k, v) for k, v in self.props.items()) + "\n"
        if cmd == "id":
            if self.root == "adb":
                return "uid=0(root) gid=0(root) groups=0(root)\n"
            return "uid=2000(shell) gid=2000(shell) groups=2000(shell)\n"
        if cmd in ("su -c id", "su 0 id"):
            if self.root == "su":
                return "uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0\n"
            return "su: not found\n"
        if cmd.startswith("pidof "):
            pkg = cmd.split(None, 1)[1].strip()
            return ("%d\n" % self.pid) if (self._running and pkg == self.package) else ""
        if cmd.startswith("ps"):
            if self._running:
                return ("USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
                        "u0_a123 %d 1 100 50 0 0 S %s\n" % (self.pid, self.package))
            return "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
        if cmd.startswith("pm path "):
            inst = self.installed.get(cmd.split()[2])
            if not inst:
                return ""
            return "".join("package:%s\n" % r for r in inst["files"].keys())
        if cmd.startswith("monkey "):
            pkg = cmd.split()[2]
            if pkg not in self.installed:
                return "** No activities found to run, monkey aborted.\n"
            self.launched.append(pkg)
            return "Events injected: 1\n## Network stats: elapsed time=12ms\n"
        if cmd.startswith("am start "):
            self.launched.append(cmd.split()[3].split("/")[0])
            return "Starting: Intent { cmp=%s }\n" % cmd.split()[3]
        return ""

    def exec_out(self, serial: str, command: str, timeout: float = 30):
        cmd = self._unwrap(command)
        if cmd.startswith("cat /proc/") and cmd.endswith("/maps"):
            pid = int(cmd.split("/")[2])
            if not self._running or pid != self.pid or self.mem is None:
                return 1, b"", "cat: %s: No such file or directory" % cmd[4:]
            return 0, self.mem.maps_text().encode("utf-8"), b""
        if cmd.startswith("cat /proc/") and cmd.endswith("/cmdline"):
            pid = int(cmd.split("/")[2])
            if not self._running or pid != self.pid:
                return 1, b"", "No such file or directory"
            return 0, (self.package + "\x00").encode("utf-8"), b""
        mb = AdbProcessMemory.BULK_RE.match(cmd)
        if mb:
            if self.fail_bulk:
                return 1, b"", "dd: /proc/%d/mem: I/O error" % self.pid
            if self.mem is None:
                return 1, b"", "dd: /proc/%d/mem: Permission denied" % self.pid
            self.bulk_reads += 1
            bs, skip, count = int(mb.group(1)), int(mb.group(2)), int(mb.group(3))
            gz_path = mb.group(5)
            data = self.mem.read_pages(bs, skip, count)
            gz = gzip.compress(data, compresslevel=1)
            self._remote_files[gz_path] = gz
            return 0, ("%d\n" % len(gz)).encode("ascii"), b""
        if cmd.startswith("rm -f "):
            for p in cmd.split()[2:]:
                self._remote_files.pop(p, None)
            return 0, b"", b""
        m = AdbProcessMemory.DD_RE.match(cmd)
        if m:
            if self.mem is None:
                return 1, b"", "dd: /proc/%d/mem: Permission denied" % self.pid
            self.direct_reads += 1
            bs, skip, count = int(m.group(1)), int(m.group(2)), int(m.group(3))
            return 0, self.mem.read_pages(bs, skip, count), b""
        if cmd.startswith("for d in /proc/[0-9]*"):
            if self._running and self.mem is not None:
                return 0, ("%d\n" % self.pid).encode("utf-8"), b""
            return 0, b"", b""
        return 0, b"", b""

    def pull(self, serial: str, remote: str, local: str, timeout: float = 600) -> str:
        data = None
        for inst in self.installed.values():
            if remote in inst["files"]:
                data = inst["files"][remote]
                break
        if data is None:
            data = self._remote_files.get(remote)
        if data is None:
            raise AdbError("adb pull %s failed: no such file" % remote, code="pull_failed")
        with open(local, "wb") as fh:
            fh.write(data)
        return "1 file pulled"

    def push(self, serial: str, local: str, remote: str, timeout: float = 600) -> str:
        return "1 file pushed"

    def _do_install(self, files: list[str], flags):
        self.installs.append({"files": list(files), "flags": list(flags or [])})
        if self.fail_install:
            return _FakeProc(1, "Performing Streamed Install\nFailure [%s]\n" % self.fail_install, "")
        pkg = vname = vcode = ""
        blobs: list[tuple[str, bytes]] = []
        for f in files:
            try:
                with open(f, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            blobs.append((f, raw))
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    if "AndroidManifest.xml" in zf.namelist():
                        info = parse_axml_manifest(zf.read("AndroidManifest.xml"))
                        pkg = info.get("package") or pkg
                        vname = info.get("version_name") or vname
                        vcode = info.get("version_code") or vcode
            except zipfile.BadZipFile:
                pass
        if not pkg:
            return _FakeProc(1, "Failure [INSTALL_PARSE_FAILED_NOT_APK]\n", "")
        inst = self.installed.setdefault(pkg, {"version_name": vname, "version_code": vcode,
                                               "files": {}})
        inst["version_name"] = vname or inst["version_name"]
        inst["version_code"] = vcode or inst["version_code"]
        for f, raw in blobs:
            inst["files"]["/data/app/%s-1/%s" % (pkg, os.path.basename(f))] = raw
        return _FakeProc(0, "Performing Streamed Install\nSuccess\n", "")

    def install(self, serial: str, apk_path: str, flags=None, timeout: float = 900):
        return self._do_install([apk_path], flags)

    def install_multiple(self, serial: str, apk_paths: list[str], flags=None, timeout: float = 900):
        return self._do_install(list(apk_paths), flags)
# ====================================================================== selftest
def _selftest(verbose: bool = False) -> int:
    checks: list[tuple[bool, str]] = []

    def check(cond, msg):
        checks.append((bool(cond), msg))
        if verbose or not cond:
            print(("  [ok]   " if cond else "  [FAIL] ") + msg, flush=True)

    tmp = tempfile.mkdtemp(prefix="phantom_emu_selftest_")
    try:
        # ---- endpoint table
        cands = endpoint_candidates()
        eps = [c["endpoint"] for c in cands]
        check(len(eps) == len(set(eps)) and len(eps) == 32,
              "endpoint_candidates: %d unique endpoints" % len(eps))
        check(cands[0]["endpoint"] == "127.0.0.1:5555" and cands[0]["profile"] == "LDPlayer",
              "first endpoint: %s (%s)" % (cands[0]["endpoint"], cands[0]["profile"]))

        # ---- maps parsing
        maps_txt = ("71000000-71020000 r--p 00000000 00:00 0 /data/app/x/base.apk\n"
                    "e0000000-e0120000 r-xp 00000000 00:00 0 /data/app/x/lib/arm/libil2cpp.so\n"
                    "70000000-70010000 r-xp 00000000 00:00 0 /system/lib/libc.so\n"
                    "90000000-90111000 rw-p 00000000 00:00 0 \n")
        rows = parse_maps(maps_txt)
        mods = maps_to_modules(rows)
        regs = maps_to_regions(rows)
        il2 = next((m for m in mods if m["name"] == "libil2cpp.so"), None)
        check(len(rows) == 4 and il2 is not None and il2["base"] == 0xE0000000
              and len(mods) == 2,
              "parse_maps/maps_to_modules: %s @ 0x%X" % (
                  il2["name"] if il2 else "?", il2["base"] if il2 else 0))
        check([r["base"] for r in regs] == [0x71000000, 0x90000000],
              "maps_to_regions keeps base.apk + anon, drops .so/system")

        # ---- profile detection
        ok_prof = all(profile_from_props({"ro.build.fingerprint": fp}) == name for fp, name in (
            ("ldplayer/x86", "LDPlayer"), ("bluestacks/bst", "BlueStacks"),
            ("mumu/netease", "MuMu"), ("nox/7.0", "Nox"), ("memu/microvirt", "MEmu"),
            ("genymotion/vbox86", "Genymotion"), ("waydroid/lineage", "Waydroid"),
            ("sdk_gphone64_x86_64/goldfish", "Android AVD")))
        check(ok_prof, "profile_from_props: all 8 emulator markers identified")

        # ---- split selection
        splits = [{"file": "base.apk", "id": "base"},
                  {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"},
                  {"file": "config.armeabi_v7a.apk", "id": "config.armeabi_v7a"},
                  {"file": "config.x86.apk", "id": "config.x86"},
                  {"file": "config.hdpi.apk", "id": "config.hdpi"},
                  {"file": "config.xhdpi.apk", "id": "config.xhdpi"},
                  {"file": "config.xxhdpi.apk", "id": "config.xxhdpi"},
                  {"file": "config.anydpi.apk", "id": "config.anydpi"},
                  {"file": "config.en.apk", "id": "config.en"}]
        sel = [s["id"] for s in select_splits(splits, ["x86"], native_bridge=False, density=320)]
        check(sel == ["base", "config.en", "config.x86", "config.anydpi", "config.xhdpi"],
              "select_splits x86/320: " + ", ".join(sel))
        sel_nb = [s["id"] for s in select_splits(splits, ["x86"], native_bridge=True, density=480)]
        check(sel_nb == ["base", "config.en", "config.arm64_v8a", "config.armeabi_v7a",
                         "config.x86", "config.anydpi", "config.xxhdpi"],
              "select_splits native-bridge: " + ", ".join(sel_nb))
        raised = None
        try:
            select_splits(splits, ["x86_64"], native_bridge=False)
        except EmulatorError as exc:
            raised = exc.code
        check(raised == "no_matching_abi", "select_splits raises no_matching_abi on ABI mismatch")

        # ---- AXML + bundle manifest
        axml = _make_axml("com.test.game", "1.2.3", 45)
        am = parse_axml_manifest(axml)
        check(am["package"] == "com.test.game" and am["version_name"] == "1.2.3"
              and am["version_code"] == "45",
              "parse_axml_manifest: %s %s (%s)" % (am["package"], am["version_name"], am["version_code"]))
        xapk_path = _make_fake_xapk(os.path.join(tmp, "com.test.game.xapk"))
        man = read_bundle_manifest(xapk_path)
        check(man["kind"] == "XAPK" and man["package"] == "com.test.game"
              and man["version_name"] == "1.2.3" and len(man["splits"]) == 4,
              "read_bundle_manifest XAPK: %s %s splits=%d" % (
                  man["kind"], man["package"], len(man["splits"])))
        plain = os.path.join(tmp, "plain.apk")
        with zipfile.ZipFile(plain, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
        pman = read_bundle_manifest(plain)
        check(pman["kind"] == "APK" and pman["package"] == "com.test.game"
              and len(pman["splits"]) == 1,
              "read_bundle_manifest APK: %s %s" % (pman["kind"], pman["package"]))

        # ---- install output parsing
        r_ok = parse_install_output("Performing Streamed Install\nSuccess\n", 0)
        r_bad = parse_install_output("Failure [INSTALL_FAILED_VERSION_DOWNGRADE: Downgrade]\n", 1)
        check(r_ok["ok"] and not r_bad["ok"]
              and r_bad["code"] == "INSTALL_FAILED_VERSION_DOWNGRADE" and bool(r_bad["hint"]),
              "parse_install_output: Success + version-downgrade hint")

        # ---- discover (TCP pre-check + adb connect)
        mem = _fake_process_memory()
        fake = _FakeAdb(mem=mem)
        fake.device_list = [{"serial": "127.0.0.1:5555", "state": "device", "details": {},
                             "model": "LDPlayer", "device": "", "product": "", "transport_id": ""}]
        fake.connectable = {"127.0.0.1:5557"}
        open_ports = {("127.0.0.1", 5555), ("127.0.0.1", 5557)}
        found = discover(fake, probe_tcp=True, tcp_check=lambda h, p: (h, p) in open_ports)
        serials = [d["serial"] for d in found]
        check(serials == ["127.0.0.1:5555", "127.0.0.1:5557"]
              and found[1]["profile"] == "LDPlayer",
              "discover: " + ", ".join(serials))

        # ---- attach + device info + root
        sess = EmulatorSession.attach(serial="127.0.0.1:5555", adb=fake)
        info = sess.device_info()
        check(sess.serial == "127.0.0.1:5555" and info["profile"] == "LDPlayer"
              and info["native_bridge"] and info["density"] == 320
              and "arm64-v8a" in info["abis"],
              "attach + device_info: %s / %s / bridge=%s" % (
                  info["serial"], info["profile"], info["native_bridge"]))
        check(sess.ensure_root() == "su", "ensure_root falls back to su on production builds")

        # ---- install bundle + launch
        res_i = install_bundle(sess, xapk_path)
        ids = [s["id"] for s in res_i["splits"]]
        check(res_i["ok"] and res_i["package"] == "com.test.game"
              and "config.arm64_v8a" in ids and "config.armeabi_v7a" in ids
              and "config.xhdpi" in ids and "config.xxhdpi" not in ids,
              "install_bundle: %s files=%d" % (res_i["package"], len(res_i["files"])))
        res_l = launch_app(sess, "com.test.game")
        check(res_l["ok"] and "com.test.game" in fake.launched, "launch_app: monkey start recorded")

        # ---- runtime dump: memory mode (ELF32 image + metadata in fake /proc)
        out_mem = os.path.join(tmp, "out_mem")
        res_m = dump_runtime(sess, package="com.test.game", outdir=out_mem, mode="memory")
        so_p, md_p = res_m["elf_path"], res_m["md_path"]
        with open(so_p, "rb") as fh:
            hdr = fh.read(64)
        with open(md_p, "rb") as fh:
            md_bytes = fh.read()
        patched = (struct.unpack_from("<I", hdr, 0x20)[0] == 0
                   and struct.unpack_from("<I", hdr, 56)[0] == 0)
        check(res_m["mode"] == "memory" and res_m["soname"] == "libil2cpp.so"
              and hdr[:4] == b"\x7fELF" and hdr[4] == 1 and patched
              and md_bytes == _make_metadata(29),
              "dump_runtime memory: ELF32 %s, metadata %d bytes" % (
                  os.path.basename(so_p), len(md_bytes)))

        # ---- duplicate r--p mmap + zero-magic /dev/zero metadata + bulk path
        elf_rw = bytearray(_make_elf64(span=0x120000))
        struct.pack_into("<H", elf_rw, 56, 3)  # e_phnum = 3
        struct.pack_into("<IIQQQQQQ", elf_rw, 176, 1, 6, 0x100000, 0x100000,
                         0x100000, 0x1000, 0x20000, 0x1000)  # writable PT_LOAD
        mem_dup = _FakeProcMemory()
        wrong_base, real_base = 0x80000000, 0xE0000000
        so_map_path = "/data/app/~~abc/com.test.game-xyz/lib/arm64/libil2cpp.so"
        mem_dup.add(wrong_base, bytes(elf_rw), "r--p", 0, so_map_path)
        mem_dup.add(real_base, bytes(elf_rw[:0x100000]), "r-xp", 0, so_map_path)
        mem_dup.add(real_base + 0x100000, b"\x00" * 0x20000, "rw-p", 0, so_map_path)
        md_zero = bytearray(_make_metadata(29))
        struct.pack_into("<I", md_zero, 0, 0)
        md_pad = ((len(md_zero) + 0xFFF) & ~0xFFF) - len(md_zero)
        mem_dup.add(0x90000000, bytes(md_zero) + b"\x00" * md_pad, "rw-s", 0,
                    "/dev/zero (deleted)")
        fake_dup = _FakeAdb(mem=mem_dup)
        fake_dup.device_list = [dict(fake.device_list[0])]
        sess_dup = EmulatorSession.attach(serial="127.0.0.1:5555", adb=fake_dup)
        res_dup = dump_runtime(sess_dup, package="com.test.game",
                               outdir=os.path.join(tmp, "out_dup"), mode="memory")
        with open(res_dup["md_path"], "rb") as fh:
            md_dup = fh.read()
        check(res_dup["base"] == real_base and res_dup["metadata"]["magic_patched"]
              and md_dup == _make_metadata(29) and fake_dup.bulk_reads >= 1,
              "dup r--p mmap rejected -> 0x%X; zero-magic metadata patched; bulk reads=%d" % (
                  res_dup["base"], fake_dup.bulk_reads))

        # ---- bulk read failure -> direct dd fallback
        fake_fb = _FakeAdb(mem=_fake_process_memory())
        fake_fb.fail_bulk = True
        amem = AdbProcessMemory(fake_fb, "127.0.0.1:5555", fake_fb.pid, root_mode="su")
        want_pages = 256
        skip_pages = 0xE0000000 // AdbProcessMemory.PAGE
        got_fb = amem._read_pages(skip_pages, want_pages)
        exp_fb = fake_fb.mem.read_pages(AdbProcessMemory.PAGE, skip_pages, want_pages)
        check(got_fb == exp_fb and fake_fb.bulk_reads == 0 and fake_fb.direct_reads >= 1,
              "bulk read failure falls back to direct dd (%d pages)" % want_pages)

        # ---- runtime dump: auto -> installed fallback (no /proc access)
        fake2 = _FakeAdb(mem=None)
        fake2.device_list = [dict(fake.device_list[0])]
        fake2.installed = fake.installed
        sess2 = EmulatorSession.attach(serial="127.0.0.1:5555", adb=fake2)
        out_inst = os.path.join(tmp, "out_inst")
        res_a = dump_runtime(sess2, package="com.test.game", outdir=out_inst, mode="auto")
        with open(res_a["elf_path"], "rb") as fh:
            hdr2 = fh.read(64)
        with open(res_a["md_path"], "rb") as fh:
            md2 = fh.read()
        check(res_a["mode"] == "installed" and hdr2[:4] == b"\x7fELF" and hdr2[4] == 2
              and md2 == _make_metadata(29) and res_a["metadata"]["version"] == 29
              and len(res_a["split_paths"]) == 4,
              "dump_runtime auto->installed: ELF64 + metadata v%d from %d splits" % (
                  res_a["metadata"]["version"] or 0, len(res_a["split_paths"])))

        # ---- structured install failure
        fake3 = _FakeAdb(mem=None)
        fake3.device_list = [dict(fake.device_list[0])]
        fake3.fail_install = "INSTALL_FAILED_INSUFFICIENT_STORAGE"
        sess3 = EmulatorSession.attach(serial="127.0.0.1:5555", adb=fake3)
        err = None
        try:
            install_bundle(sess3, plain)
        except EmulatorError as exc:
            err = exc
        check(err is not None and err.code == "INSTALL_FAILED_INSUFFICIENT_STORAGE"
              and bool(err.hint),
              "install failure -> EmulatorError(%s) with hint" % (err.code if err else "none"))

        # ---- host emulator launcher (injected spawn/list/clock — no real process)
        fake_progs = [
            {"profile": "BlueStacks", "name": "BlueStacks 5", "path": r"C:\emu\HD-Player.exe", "args": []},
            {"profile": "LDPlayer", "name": "LDPlayer 9", "path": r"C:\emu\dnplayer.exe", "args": []},
            {"profile": "Android AVD", "name": "Pixel_7", "path": r"C:\emu\emulator.exe",
             "args": ["-avd", "Pixel_7"]},
        ]
        fe = find_emulator
        check(fe("LDPlayer", fake_progs)["path"].endswith("dnplayer.exe")
              and fe("ldplayer", fake_progs)["profile"] == "LDPlayer"
              and fe("AVD", fake_progs)["name"] == "Pixel_7"
              and fe("Nox", fake_progs) is None
              and fe(None, fake_progs)["profile"] == "BlueStacks",
              "find_emulator: exact, substring, missing, first")

        clock = {"t": 100.0}

        def tick(dt):
            clock["t"] += dt

        spawned = []

        class _LiveProc:
            pid = 4242

            def poll(self):
                return None

        def spawn_ok(cmd, cwd=None):
            spawned.append((cmd, cwd))
            return _LiveProc()

        polls = {"n": 0}

        def list_late(cli):
            polls["n"] += 1
            if polls["n"] < 2:
                return []
            return [{"serial": "127.0.0.1:5555", "state": "device", "profile": "LDPlayer"}]

        res_s = start_emulator(profile="LDPlayer", adb=fake, candidates=fake_progs,
                               spawn=spawn_ok, list_fn=list_late, sleep_fn=tick,
                               clock_fn=lambda: clock["t"], wait_timeout=30, poll=2)
        check(res_s["ok"] and res_s["serial"] == "127.0.0.1:5555" and res_s["pid"] == 4242
              and spawned and spawned[0][0] == [fake_progs[1]["path"]],
              "start_emulator: spawn %s + wait -> %s" % (
                  os.path.basename(spawned[0][0][0]) if spawned else "?", res_s["serial"]))

        def start_err(**kw):
            try:
                start_emulator(adb=fake, candidates=fake_progs, spawn=spawn_ok,
                               list_fn=lambda c: [], sleep_fn=tick,
                               clock_fn=lambda: clock["t"], **kw)
            except EmulatorError as exc:
                return exc
            return None

        e_ni = start_err(profile="Nox")
        check(e_ni is not None and e_ni.code == "emulator_not_installed" and bool(e_ni.hint)
              and "Nox" in str(e_ni),
              "start_emulator: profile not installed -> emulator_not_installed + hint")
        e_exe = start_err(exe=os.path.join(tmp, "missing_dnplayer.exe"))
        check(e_exe is not None and e_exe.code == "emulator_not_installed" and bool(e_exe.hint),
              "start_emulator: explicit exe missing -> emulator_not_installed")

        class _DeadProc:
            pid = 4343

            def poll(self):
                return 1

        e_early = None
        try:
            start_emulator(profile="LDPlayer", adb=fake, candidates=fake_progs,
                           spawn=lambda cmd, cwd=None: _DeadProc(), list_fn=lambda c: [],
                           sleep_fn=tick, clock_fn=lambda: clock["t"], wait_timeout=30)
        except EmulatorError as exc:
            e_early = exc
        check(e_early is not None and e_early.code == "emulator_start_failed" and bool(e_early.hint),
              "start_emulator: early exit -> emulator_start_failed")

        clock2 = {"t": 0.0}

        def tick2(dt):
            clock2["t"] += dt

        e_to = None
        try:
            start_emulator(profile="LDPlayer", adb=fake, candidates=fake_progs,
                           spawn=spawn_ok, list_fn=lambda c: [], sleep_fn=tick2,
                           clock_fn=lambda: clock2["t"], wait_timeout=5, poll=2)
        except EmulatorError as exc:
            e_to = exc
        check(e_to is not None and e_to.code == "emulator_timeout" and clock2["t"] >= 5,
              "start_emulator: timeout after %.0fs -> emulator_timeout" % clock2["t"])

        none_dev = ensure_device(fake, profile="LDPlayer", auto_start=False,
                                 list_fn=lambda c: [])
        check(none_dev is None, "ensure_device(auto_start=False): no device -> None")

        class _BootAdb(_FakeAdb):
            def __init__(self, *a, **k):
                _FakeAdb.__init__(self, *a, **k)
                self.booted = False

            def devices(self, timeout: float = 20):
                if not self.booted:
                    return []
                return [{"serial": "127.0.0.1:5555", "state": "device", "details": {},
                         "model": "LDPlayer", "device": "", "product": "", "transport_id": ""}]

        boot = _BootAdb(mem=mem)

        def spawn_boot(cmd, cwd=None):
            boot.booted = True
            return _LiveProc()

        clock3 = {"t": 0.0}

        def tick3(dt):
            clock3["t"] += dt

        hooks = {"candidates": fake_progs, "spawn": spawn_boot,
                 "list_fn": lambda c: [describe_device(d) for d in c.devices()],
                 "sleep_fn": tick3, "clock_fn": lambda: clock3["t"]}
        sess_b = EmulatorSession.attach(serial="127.0.0.1:5555", adb=boot, log=lambda *a: None,
                                        auto_start=True, start_hooks=hooks)
        check(boot.booted and sess_b.serial == "127.0.0.1:5555"
              and sess_b.profile() == "LDPlayer",
              "attach(auto_start=True): started launcher -> attached %s" % sess_b.serial)

        logs = []
        e_nd = None
        try:
            EmulatorSession.attach(adb=_FakeAdb(mem=None), log=logs.append, auto_start=True,
                                   start_hooks={"candidates": [], "list_fn": lambda c: [],
                                                "sleep_fn": lambda dt: None})
        except EmulatorError as exc:
            e_nd = exc
        check(e_nd is not None and e_nd.code == "no_device"
              and any("no installed emulator" in ln for ln in logs),
              "attach(auto_start, none installed): hint logged -> no_device")

        # ---- MEmu memuc hand-off: listvms parse + launcher exit while VM boots
        vms = _memu_vms("memuc.exe",
                        run_fn=lambda cmd: "0,Test_VM,0,0,0\n1,Second_VM,0,0,0\n")
        check(vms == ["Test_VM", "Second_VM"],
              "memuc listvms -> %s" % ", ".join(vms))

        class _HandoffProc:
            pid = 5151

            def poll(self):
                return 0

        memu_progs = [{"profile": "MEmu", "name": "MEmu Play", "path": r"C:\emu\memuc.exe",
                       "args": ["start", "-n", "MEmu"], "handoff": True}]
        clock4 = {"t": 0.0}

        def tick4(dt):
            clock4["t"] += dt

        steps = {"n": 0}

        def list_boot(cli):
            steps["n"] += 1
            if steps["n"] <= 4:
                return []
            if steps["n"] == 5:
                return [{"serial": "127.0.0.1:21503", "state": "offline", "profile": "MEmu"}]
            return [{"serial": "127.0.0.1:21503", "state": "device", "profile": "MEmu"}]

        res_m = start_emulator(profile="MEmu", adb=fake, candidates=memu_progs,
                               spawn=lambda cmd, cwd=None: _HandoffProc(), list_fn=list_boot,
                               sleep_fn=tick4, clock_fn=lambda: clock4["t"], wait_timeout=30,
                               poll=2)
        check(res_m["ok"] and res_m["serial"] == "127.0.0.1:21503"
              and clock4["t"] > EXIT_GRACE,
              "memuc hand-off: launcher exited, waited %.0fs past grace -> %s" % (
                  clock4["t"], res_m["serial"]))
    except Exception as exc:  # a crash in the selftest itself is a failure
        check(False, "selftest crashed: %s: %s" % (type(exc).__name__, exc))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    passed = sum(1 for ok, _ in checks if ok)
    total = len(checks)
    if passed == total:
        print("[ok] emulator selftest: %d/%d checks passed" % (passed, total), flush=True)
        return 0
    print("[FAIL] emulator selftest: %d/%d checks passed" % (passed, total), flush=True)
    return 1


# ====================================================================== CLI
def _print_program(pr: dict) -> str:
    extra = (" " + " ".join(pr.get("args") or [])) if pr.get("args") else ""
    return "  %-12s %-16s %s%s" % (pr.get("profile") or "?", pr.get("name") or "?",
                                   pr.get("path") or "?", extra)


def _attach_session(args, say):
    return EmulatorSession.attach(
        serial=getattr(args, "serial", None), adb=getattr(args, "adb", None), log=say,
        auto_start=not getattr(args, "no_start", False),
        emulator_exe=getattr(args, "emu_exe", None),
        wait_timeout=float(getattr(args, "boot_wait", 90.0)))


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--adb", default=argparse.SUPPRESS,
                        help="path to adb executable (default: auto-detect)")
    common.add_argument("--serial", default=argparse.SUPPRESS,
                        help="device serial (default: first online device)")
    attach = argparse.ArgumentParser(add_help=False)
    attach.add_argument("--no-start", action="store_true",
                        help="do not auto-start an installed emulator when no device is online")
    attach.add_argument("--emu-exe", default=None,
                        help="emulator launcher executable to start (default: auto-detect)")
    attach.add_argument("--boot-wait", type=float, default=90.0,
                        help="seconds to wait for a started emulator to come online (default: 90)")
    p = argparse.ArgumentParser(
        prog="python -m core.emulator", parents=[common],
        description="Emulator attach / APK-XAPK install / runtime dump for Phantom Dumper")
    sub = p.add_subparsers(dest="cmd")
    pv = sub.add_parser("devices", parents=[common], help="list discovered emulators/devices")
    pv.add_argument("--start", action="store_true",
                    help="start an installed emulator when no device is found")
    pv.add_argument("--profile", default=None,
                    help="emulator profile to start (LDPlayer, BlueStacks, MuMu, Nox, MEmu, "
                         "Genymotion, Android AVD, Waydroid)")
    pv.add_argument("--emu-exe", default=None, help="emulator launcher executable to start")
    pv.add_argument("--boot-wait", type=float, default=90.0)
    sub.add_parser("programs", parents=[common], help="list installed host emulator launchers")
    pst = sub.add_parser("start", parents=[common], help="start an installed emulator and wait for adb")
    pst.add_argument("--profile", default=None,
                     help="emulator profile (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, "
                          "Android AVD, Waydroid)")
    pst.add_argument("--emu-exe", default=None,
                     help="emulator launcher executable (overrides auto-detect)")
    pst.add_argument("--args", default=None, help="extra launcher arguments (shell-quoted)")
    pst.add_argument("--boot-wait", type=float, default=90.0)
    pst.add_argument("--poll", type=float, default=2.0)
    sub.add_parser("doctor", parents=[common], help="live host report: adb, emulator launchers, devices")
    sub.add_parser("info", parents=[common, attach], help="device properties + profile")
    pi = sub.add_parser("install", parents=[common, attach], help="install an APK / XAPK / APKM / APKS")
    pi.add_argument("archive")
    pi.add_argument("--launch", action="store_true", help="launch the app after install")
    pl = sub.add_parser("launch", parents=[common, attach], help="launch an installed package")
    pl.add_argument("package")
    pl.add_argument("--activity", default=None)
    pd = sub.add_parser("dump", parents=[common, attach], help="runtime dump (memory / installed / auto)")
    pd.add_argument("--package", default=None)
    pd.add_argument("--mode", default="auto", choices=["auto", "memory", "installed"])
    pd.add_argument("--out", default=None)
    pd.add_argument("--launch", action="store_true", help="launch the app before dumping")
    pd.add_argument("--wait", type=float, default=20.0)
    pd.add_argument("--pipeline", action="store_true", help="run the static pipeline on the pair")
    pd.add_argument("--va-base", default=None)
    ps = sub.add_parser("selftest", parents=[common], help="run the emulator selftest")
    ps.add_argument("--verbose", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    cmd = args.cmd or "devices"
    adb_path = getattr(args, "adb", None)
    say = lambda s: print(s, flush=True)
    try:
        if cmd == "selftest":
            return _selftest(verbose=bool(getattr(args, "verbose", False)))
        if cmd == "programs":
            progs = emulator_programs()
            if not progs:
                print("[!] no installed emulator launcher found (LDPlayer, BlueStacks, MuMu, Nox, "
                      "MEmu, Genymotion, Android AVD, Waydroid)", flush=True)
                return 1
            print("[*] %d installed emulator launcher(s):" % len(progs), flush=True)
            for pr in progs:
                print(_print_program(pr), flush=True)
            return 0
        if cmd == "doctor":
            ac = adb_candidates()
            print("[*] adb: %s" % (ac[0] if ac else "NOT FOUND"), flush=True)
            for c in ac[1:]:
                print("    alt: %s" % c, flush=True)
            progs = emulator_programs()
            print("[*] emulator launchers: %d" % len(progs), flush=True)
            for pr in progs:
                print(_print_program(pr), flush=True)
            if ac:
                cli = Adb(adb_path)
                print("[*] adb: %s (%s)" % (cli.path, cli.version()), flush=True)
                devs = discover(cli, log=say)
                print("[*] devices: %d" % len(devs), flush=True)
                for d in devs:
                    print("  " + format_device(d), flush=True)
                    if d.get("state_hint"):
                        print("      hint: " + d["state_hint"], flush=True)
            else:
                print("[!] adb not found — install Android platform-tools or an emulator with "
                      "bundled adb, or set ADB path", flush=True)
            return 0
        if cmd == "devices":
            cli = Adb(adb_path)
            print("[*] adb: %s (%s)" % (cli.path, cli.version()), flush=True)
            devs = discover(cli, log=say)
            if not devs and getattr(args, "start", False):
                res = start_emulator(profile=args.profile, exe=args.emu_exe, adb=cli, log=say,
                                     wait_timeout=args.boot_wait)
                devs = [res["device"]]
            if not devs:
                print("[!] no emulators/devices found — `python -m core.emulator start` launches an "
                      "installed one", flush=True)
                return 1
            for d in devs:
                print("  " + format_device(d), flush=True)
                if d.get("state_hint"):
                    print("      hint: " + d["state_hint"], flush=True)
            return 0
        if cmd == "start":
            extra = shlex.split(args.args) if args.args else None
            res = start_emulator(profile=args.profile, exe=args.emu_exe, args=extra,
                                 adb=adb_path, log=say, wait_timeout=args.boot_wait,
                                 poll=args.poll)
            slim = {k: v for k, v in res.items() if k != "device"}
            print(json.dumps(slim, indent=1, default=str), flush=True)
            print("  " + format_device(res["device"]), flush=True)
            return 0
        if cmd == "info":
            sess = _attach_session(args, say)
            print(format_device_info(sess.device_info()), flush=True)
            return 0
        if cmd == "install":
            sess = _attach_session(args, say)
            res = install_bundle(sess, args.archive, log=say)
            print(json.dumps(res, indent=1), flush=True)
            if getattr(args, "launch", False) and res.get("package"):
                launch_app(sess, res["package"], log=say)
            return 0
        if cmd == "launch":
            sess = _attach_session(args, say)
            launch_app(sess, args.package, log=say, activity=args.activity)
            return 0
        if cmd == "dump":
            sess = _attach_session(args, say)
            va = int(args.va_base, 0) if args.va_base else None
            res = dump_runtime(sess, package=args.package, outdir=args.out, mode=args.mode,
                               log=say, launch=args.launch, wait=args.wait,
                               pipeline=args.pipeline, va_base=va)
            slim = {k: v for k, v in res.items() if k != "pipeline"}
            print(json.dumps(slim, indent=1, default=str), flush=True)
            return 0
    except (AdbError, EmulatorError, xapk.XapkError, memdump.MemDumpError) as exc:
        print("[!] %s" % exc, flush=True)
        hint = getattr(exc, "hint", None)
        if hint:
            print("    hint: %s" % hint, flush=True)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

