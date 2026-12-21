# language: Python 3.11, file: app.py, target: Windows desktop (tkinter)
# Phantom Dumper — universal IL2CPP dumper GUI (ELF64 arm64-v8a / ELF32 armeabi-v7a).
# Offline mirror (default): reads libil2cpp.so + global-metadata.dat,
# copies them into the output folder under runtime names and runs the static
# output pipeline (dump.cs, script.json, stringliteral.json, il2cpp.h, and the
# MAX reference Offsets.hpp). XAPK / APK import extracts every ABI present to
# <dest>/<abi>/libil2cpp.so plus <dest>/libil2cpp.so (preferred) and the
# metadata pair; the ABI selector swaps v_elf between sibling ABI paths. Live
# attach uses core.memdump (process memory -> flat image + metadata) and feeds
# the same bias-aware ELF engine.
# *All engine/scan work runs on daemon threads and posts results through one
#  queue drained by root.after() on the Tk thread — touching Tk widgets from a
#  worker is the classic crash/TclError on Windows. Heavy jobs share one
#  non-blocking lock so two runs can never race on the same output files.*
from __future__ import annotations

import contextlib
import io
import json
import os
import queue
import shutil
import struct
import sys
import threading
import time
import traceback
import zipfile
import tkinter as tk
from tkinter import filedialog, ttk

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

from core import adb, deps, emulator, finders, ida_bridge, memdump, xapk  # noqa: E402
from core.dumpers import (DEFAULT_VA_BASE, write_all_static,  # noqa: E402
                          write_dump_cs, write_il2cpp_h, write_metadata_copy,
                          write_script_json, write_stringliteral_json)
from core.elf import Elf  # noqa: E402
from core.il2cpp import Il2Cpp  # noqa: E402
from core.metadata import Metadata  # noqa: E402

import build_offsets  # noqa: E402  (tools/build_offsets.py)

SETTINGS_PATH = os.path.join(ROOT, "settings.json")
DEFAULT_OUT = os.path.join(ROOT, "outputs_v8a")
TAB_NAMES = ["AOB Dumper", "Match Dump", "Knock Dump", "Code Finder",
             "InitBase Finder", "Offset Dumper", "Entities", "Settings",
             "VM Finder", "Emulator", "Auto Dump"]
MODE_VALUES = ["Universal IL2CPP (auto)", "Custom ELF pair"]
ABI_VALUES = ["Auto", "v8a 64-bit", "v7a 32-bit"]
EMU_MODES = ["auto", "memory", "installed"]
ABI_LABEL_TO_DIRS = {"v8a 64-bit": ("arm64-v8a", "arm64"),
                     "v7a 32-bit": ("armeabi-v7a", "armeabi")}
ABI_DIRS = {"arm64-v8a", "arm64", "armeabi-v7a", "armeabi"}

# palette — Phantom Dumper: obsidian & violet
BG = "#08090F"
PANEL = "#0D101A"
CARD = "#101321"
CARD_BORDER = "#1E2539"
HAIRLINE = "#161B2C"
FIELD_BG = "#090B13"
CONSOLE_BG = "#05060B"
HEADER_BG = "#0B0918"
HEAD_PANEL = "#0C0E19"
TEXT = "#F2F3F8"
DIM = "#8C94AD"
MUTED = "#5A6380"
ACCENT = "#A78BFA"
PURPLE = "#7C3AED"
PURPLE_HOVER = "#8B5CF6"
PURPLE_PRESS = "#5B21B6"
MAGENTA = "#D946EF"
GREEN = "#34D399"
AMBER = "#FBBF24"
RED = "#FB7185"
CYAN = "#22D3EE"
TAB_BG = "#0C0F19"
TAB_HOVER = "#12162A"
TAB_SEL = "#1A1636"

FONT_SB = "Segoe UI Semibold"
FONT_UI = ("Segoe UI", 10)
FONT_SM = ("Segoe UI", 9)
FONT_B = (FONT_SB, 10)
FONT_MONO = ("Cascadia Mono", 9)

DEFAULT_SETTINGS = {
    "elf_path": os.path.join(ROOT, "input", "libil2cpp.so"),
    "md_path": os.path.join(ROOT, "input", "global-metadata.dat"),
    "out_dir": DEFAULT_OUT,
    "va_base": "0xA80AC000",
    "cr": "0xA2BAD60",
    "mr": "0xA4397F0",
    "initbase_rva": "0x7800B9C",
    "static_class": "0xB8",
    "initbase": "0xAAD4360",
    "cr3": "0x9FFA9000",
    "process_hints": ("HD-Player.exe, LdVBoxHeadless.exe, dnplayer.exe, Nox.exe, "
                      "NemuHeadless.exe, MEmuHeadless.exe, BlueStacks, HD-Player, "
                      "Free Fire, FreeFire"),
    "ida_export": os.path.join(ROOT, "ida", "ida_export.json"),
    "xapk_path": "",
    "adb_path": "",
    "emulator_exe": "",
    "emulator_serial": "",
    "emulator_package": "",
    "mode": MODE_VALUES[0],
    "abi": ABI_VALUES[0],
}

# Filesystem-valued settings may be stored relative to the repository root so
# settings.example.json (and settings.json) stay portable across machines.
SETTING_PATH_KEYS = ("elf_path", "md_path", "out_dir", "ida_export", "xapk_path", "adb_path",
                     "emulator_exe")


def resolve_setting_path(key: str, value: str) -> str:
    if key in SETTING_PATH_KEYS and value and not os.path.isabs(value):
        return os.path.normpath(os.path.join(ROOT, value))
    return value


# ====================================================================== helpers
def load_settings(path: str = SETTINGS_PATH) -> dict:
    s = dict(DEFAULT_SETTINGS)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for k in list(s.keys()):
                    if k in data and data[k] is not None:
                        s[k] = resolve_setting_path(k, str(data[k]))
        except Exception:
            pass
    if s.get("mode") not in MODE_VALUES:
        s["mode"] = MODE_VALUES[0]
    if s.get("abi") not in ABI_VALUES:
        s["abi"] = ABI_VALUES[0]
    return s


def save_settings(s: dict, path: str = SETTINGS_PATH) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(s, fh, indent=2)


def hex_int(value, default: int = 0) -> int:
    """Parse 0x… / decimal / bare-hex text into an int; default on garbage."""
    if isinstance(value, int):
        return value
    s = str(value or "").strip()
    if not s:
        return default
    try:
        return int(s, 0)
    except ValueError:
        pass
    try:
        return int(s, 16)
    except ValueError:
        return default


def int_entry(var, default: int, lo: int = 1, hi: int = 100000) -> int:
    v = hex_int(var.get(), default)
    return max(lo, min(hi, v))


def fmt_mb(n: int) -> str:
    return "%.2f MB" % (n / 1048576.0)


def elf_span(path: str) -> int:
    """Quick ELF64 PT_LOAD span (max vaddr+memsz) without loading relocations."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
            if len(head) < 64 or head[:4] != b"\x7fELF" or head[4] != 2:
                return 0
            phoff = struct.unpack_from("<Q", head, 0x20)[0]
            phentsize = struct.unpack_from("<H", head, 0x36)[0]
            phnum = struct.unpack_from("<H", head, 0x38)[0]
            if phentsize < 56 or phnum > 4096:
                return 0
            fh.seek(phoff)
            ph = fh.read(phentsize * phnum)
    except OSError:
        return 0
    span = 0
    for i in range(phnum):
        off = i * phentsize
        if off + 56 > len(ph):
            break
        p_type, _flags, _poff, p_vaddr, _paddr, _filesz, p_memsz, _align = \
            struct.unpack_from("<IIQQQQQQ", ph, off)
        if p_type == 1:
            span = max(span, p_vaddr + p_memsz)
    return span


def _rgb(c: str):
    c = c.lstrip("#")
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def _mix(c1: str, c2: str, t: float) -> str:
    a, b = _rgb(c1), _rgb(c2)
    t = 0.0 if t < 0 else (1.0 if t > 1 else t)
    return "#%02X%02X%02X" % (round(a[0] + (b[0] - a[0]) * t),
                              round(a[1] + (b[1] - a[1]) * t),
                              round(a[2] + (b[2] - a[2]) * t))


def _hgrad(parent, height: int, stops):
    """Canvas strip painted with a smooth horizontal multi-stop gradient."""
    cv = tk.Canvas(parent, height=height, bg=stops[-1], highlightthickness=0, bd=0)

    def redraw(_event=None):
        cv.delete("g")
        w = max(cv.winfo_width(), 1)
        n = len(stops) - 1
        seg = (w - 1) / float(n) if n else 1.0
        for i in range(n):
            x0 = int(round(i * seg))
            x1 = int(round((i + 1) * seg))
            for x in range(x0, x1 + (1 if i == n - 1 else 0)):
                t = (x - x0) / max(1.0, seg)
                cv.create_line(x, 0, x, height, fill=_mix(stops[i], stops[i + 1], t), tags="g")

    cv.bind("<Configure>", redraw)
    return cv


def _vgrad(parent, w: int, h: int, top: str, bottom: str, bg=None):
    """Fixed-size Canvas with a crisp vertical gradient."""
    cv = tk.Canvas(parent, width=w, height=h, bg=bg or bottom, highlightthickness=0, bd=0)
    for y in range(h):
        cv.create_line(0, y, w, y, fill=_mix(top, bottom, y / max(1, h - 1)))
    return cv


def _setup_style(root: tk.Tk) -> None:
    st = ttk.Style(root)
    try:
        st.theme_use("clam")
    except tk.TclError:
        pass
    st.configure(".", background=BG, foreground=TEXT, fieldbackground=FIELD_BG,
                 bordercolor=CARD_BORDER, focuscolor=ACCENT, troughcolor=PANEL,
                 font=FONT_UI)
    st.configure("TFrame", background=BG)
    st.configure("Panel.TFrame", background=PANEL)

    # buttons
    st.configure("TButton", background="#171C2E", foreground="#DCE1F0",
                 bordercolor="#28304B", lightcolor="#171C2E", darkcolor="#171C2E",
                 focuscolor="#171C2E", padding=(15, 7), relief="flat",
                 font=(FONT_SB, 9))
    st.map("TButton",
           background=[("pressed", "#101422"), ("active", "#222A45"),
                       ("disabled", "#10131E")],
           foreground=[("disabled", "#49516A")],
           bordercolor=[("active", "#3D4870"), ("pressed", "#5B47C9"),
                        ("disabled", "#1B2033")])
    st.configure("Purple.TButton", background=PURPLE, foreground="#FFFFFF",
                 bordercolor="#A78BFA", lightcolor=PURPLE, darkcolor=PURPLE,
                 focuscolor=PURPLE, padding=(22, 10), relief="flat",
                 font=(FONT_SB, 10))
    st.map("Purple.TButton",
           background=[("pressed", PURPLE_PRESS), ("active", PURPLE_HOVER),
                       ("disabled", "#33275E")],
           foreground=[("disabled", "#A99BD6")],
           bordercolor=[("pressed", PURPLE), ("active", "#C4B5FD"),
                        ("disabled", "#3E3170")])

    # notebook — chip tabs on an ink strip
    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(14, 8, 14, 0),
                 lightcolor=BG, darkcolor=BG, bordercolor=BG, focuscolor=BG)
    st.configure("TNotebook.Tab", background=TAB_BG, foreground="#7C86A3",
                 padding=(14, 8), borderwidth=0, font=(FONT_SB, 9),
                 lightcolor=TAB_BG, darkcolor=TAB_BG, bordercolor=TAB_BG,
                 focuscolor=TAB_BG)
    st.map("TNotebook.Tab",
           background=[("selected", TAB_SEL), ("active", TAB_HOVER)],
           foreground=[("selected", "#FFFFFF"), ("active", "#D9DDEB")],
           lightcolor=[("selected", TAB_SEL), ("active", TAB_HOVER)],
           darkcolor=[("selected", TAB_SEL), ("active", TAB_HOVER)],
           bordercolor=[("selected", "#43349A"), ("active", "#2A3252")])

    # treeview
    st.configure("Treeview", background=CARD, foreground="#DCE0EE",
                 fieldbackground=CARD, bordercolor=CARD_BORDER, borderwidth=0,
                 rowheight=26, font=(FONT_UI[0], 9), lightcolor=CARD, darkcolor=CARD)
    st.map("Treeview", background=[("selected", "#2A2160")],
           foreground=[("selected", "#FFFFFF")])
    st.configure("Treeview.Heading", background="#131728", foreground="#8A93AF",
                 relief="flat", font=(FONT_SB, 8), padding=(8, 6),
                 bordercolor="#1D2439", lightcolor="#131728", darkcolor="#131728")
    st.map("Treeview.Heading", background=[("active", "#1B2138")],
           foreground=[("active", "#FFFFFF")])

    # combobox
    st.configure("TCombobox", fieldbackground=FIELD_BG, background="#1A2036",
                 foreground=TEXT, arrowcolor=ACCENT, bordercolor="#26304C",
                 lightcolor=FIELD_BG, darkcolor=FIELD_BG, focuscolor=FIELD_BG,
                 padding=(10, 6), arrowsize=13, relief="flat")
    st.map("TCombobox",
           fieldbackground=[("readonly", FIELD_BG), ("disabled", "#0B0D16")],
           foreground=[("readonly", TEXT), ("disabled", "#4A5168")],
           background=[("active", "#27304E"), ("pressed", "#27304E")],
           selectbackground=[("readonly", FIELD_BG)],
           selectforeground=[("readonly", TEXT)],
           bordercolor=[("focus", ACCENT), ("hover", "#3C4872")],
           arrowcolor=[("active", "#C4B5FD")])

    # checkbutton
    st.configure("TCheckbutton", background=PANEL, foreground="#C9CFE0",
                 font=(FONT_UI[0], 9), indicatorcolor=FIELD_BG, focuscolor=PANEL,
                 padding=(2, 2))
    st.map("TCheckbutton", background=[("active", PANEL)],
           indicatorcolor=[("selected", ACCENT), ("active", "#27304E")])

    # scrollbars
    for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        st.configure(name, background="#242C46", troughcolor="#080A12",
                     bordercolor="#080A12", arrowcolor="#6F7A9B",
                     lightcolor="#242C46", darkcolor="#242C46", gripcount=0,
                     relief="flat")
        st.map(name, background=[("active", "#37416A"), ("pressed", "#4A3E9A")])

    root.option_add("*TCombobox*Listbox.background", "#111524")
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", PURPLE)
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
    root.option_add("*TCombobox*Listbox.font", FONT_UI)


class Engine:
    """Lazy, lock-protected ELF + metadata + Il2Cpp loader shared by all tabs."""

    def __init__(self):
        self._lock = threading.Lock()
        self.elf = None
        self.md = None
        self.ic = None
        self.key = None
        self.load_time = 0.0

    def ensure(self, elf_path: str, md_path: str, va_base: int, emit):
        key = (os.path.abspath(elf_path or ""), os.path.abspath(md_path or ""))
        with self._lock:
            if self.ic is not None and self.key == key:
                return self.ic, self.elf, self.md
            for p, what in ((key[0], "ELF/.so"), (key[1], "metadata")):
                if not p or not os.path.isfile(p):
                    raise FileNotFoundError("%s not found: %s" % (what, p or "(empty path)"))
            t0 = time.time()
            elf = Elf(key[0])
            md = Metadata(key[1])
            ic = Il2Cpp(elf, md)
            self.elf, self.md, self.ic, self.key = elf, md, ic, key
            self.load_time = time.time() - t0
            bits = 32 if elf.ptr_size == 4 else 64
            emit("[+] Engine loaded in %.2fs: %d type defs, %d methods, %d images "
                 "(ELF%d %s / %d-bit, ptr %d, CR 0x%X, MR 0x%X, base 0x%X, elf bias 0x%X)"
                 % (self.load_time, len(md.type_defs), len(md.methods), len(md.images),
                    bits, getattr(elf, "abi_name", "?"), bits, elf.ptr_size,
                    ic.cr, ic.mr, va_base, int(getattr(elf, "load_bias", 0) or 0)))
            return ic, elf, md

    def invalidate(self):
        with self._lock:
            self.elf = self.md = self.ic = None
            self.key = None


# ====================================================================== App
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Phantom Dumper — Universal IL2CPP Dumper (ARM64 / ARMv7)")
        self.geometry("1340x800")
        self.minsize(1180, 700)
        self.configure(bg=BG)
        _setup_style(self)
        self.settings = load_settings()
        self.engine = Engine()
        self.xapk_dest_root = os.path.join(ROOT, "input", "xapk")
        self.q = queue.Queue()
        self._task_lock = threading.Lock()
        self.current_task = None
        self._after_id = None
        # results kept for export buttons
        self.aob_hits = []
        self.match_txt = ""
        self.knock_txt = ""
        self.code_txt = ""
        self.ib_txt = ""
        self.offsets_txt = ""
        self.entity_txt = ""
        self.entity_ti = None
        self.vm_txt = ""
        self.ida_txt = ""
        self._build_vars()
        self._build_header()
        self._build_statusbar()
        self._build_notebook()
        self._seed_console()
        self.refresh_cards()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._after_id = self.after(60, self._drain)

    # ------------------------------------------------------------ vars
    def _build_vars(self):
        s = self.settings
        self.v_mode = tk.StringVar(value=s.get("mode", MODE_VALUES[0]))
        self.v_abi = tk.StringVar(value=s.get("abi", ABI_VALUES[0]))
        self.v_attach = tk.StringVar(value="● Attached")
        self.v_hdr_info = tk.StringVar(value="")
        self.v_status = tk.StringVar(value="Ready")
        self.v_task = tk.StringVar(value="idle")
        # Auto / shared output dir
        self.v_out = tk.StringVar(value=s["out_dir"])
        self.v_xapk = tk.StringVar(value=s.get("xapk_path", ""))
        # AOB
        self.v_aob_pattern = tk.StringVar(value="FD 7B BF A9 FD 03 00 91")
        self.v_aob_scope = tk.StringVar(value="all")
        self.v_aob_limit = tk.StringVar(value="500")
        self.v_aob_status = tk.StringVar(value="No scan yet.")
        # Match
        self.v_match_cls = tk.StringVar(value="COW.MatchGame")
        self.v_match_status = tk.StringVar(value="Pick a class and dump its fields/methods.")
        # Knock
        self.v_knock_kw = tk.StringVar(value="knock")
        self.v_knock_limit = tk.StringVar(value="2000")
        self.v_knock_enums = tk.BooleanVar(value=False)
        self.v_knock_status = tk.StringVar(value="Keyword scan over class fields and live methods.")
        # Code finder
        self.v_code_q = tk.StringVar(value="LocalPlayer")
        self.v_code_kind = tk.StringVar(value="all")
        self.v_code_limit = tk.StringVar(value="250")
        self.v_code_status = tk.StringVar(value="Search classes, methods and fields.")
        # InitBase
        self.v_ib_q = tk.StringVar(value="0x7800B9C")
        self.v_ib_status = tk.StringVar(value="Function RVA (hex/dec) or Type::Method name.")
        # Offsets
        self.v_off_out = tk.StringVar(value=os.path.join(s["out_dir"], "Offsets.hpp"))
        self.v_off_status = tk.StringVar(value="Build Offsets.hpp for the loaded target: full generic metadata-driven header with one constant per resolved field offset (every target, MAX included).")
        # Entities
        self.v_ent_filter = tk.StringVar(value="COW.")
        self.v_ent_limit = tk.StringVar(value="400")
        self.v_ent_status = tk.StringVar(value="Filter the metadata type defs (MAX 45,107 / FFN 44,769), then pick a row for its layout.")
        # Settings
        self.v_elf = tk.StringVar(value=s["elf_path"])
        self.v_md = tk.StringVar(value=s["md_path"])
        self.v_vabase = tk.StringVar(value=s["va_base"])
        self.v_cr = tk.StringVar(value=s["cr"])
        self.v_mr = tk.StringVar(value=s["mr"])
        self.v_initbase = tk.StringVar(value=s["initbase_rva"])
        self.v_staticclass = tk.StringVar(value=s["static_class"])
        self.v_initbase_disp = tk.StringVar(value=s["initbase"])
        self.v_cr3 = tk.StringVar(value=s["cr3"])
        self.v_hints = tk.StringVar(value=s["process_hints"])
        self.v_ida_export = tk.StringVar(value=s["ida_export"])
        self.v_set_status = tk.StringVar(
            value=("settings.json loaded" if os.path.isfile(SETTINGS_PATH)
                   else "Defaults — settings.json not written yet"))
        # VM finder
        self.v_vm_status = tk.StringVar(value="Run the corrected CR/MR scan and pointer stats.")
        # Emulator
        self.v_emu_device = tk.StringVar(value=s.get("emulator_serial", ""))
        self.v_emu_mode = tk.StringVar(value=EMU_MODES[0])
        self.v_emu_pkg = tk.StringVar(value=s.get("emulator_package", ""))
        self.v_emu_status = tk.StringVar(value="Scan to discover emulators (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, Waydroid, AVD).")
        self.v_emu_launch = tk.BooleanVar(value=False)
        self.v_adb = tk.StringVar(value=s.get("adb_path", ""))
        self.v_emu_exe = tk.StringVar(value=s.get("emulator_exe", ""))
        self.emu_devices = []
        self.emu_display = []
        # Auto
        self.v_auto_status = tk.StringVar(value="Ready")

    # ------------------------------------------------------------ header
    def _build_header(self):
        _hgrad(self, 3, ["#7C3AED", "#D946EF", "#7C3AED", "#2B1D5E", HEADER_BG]).pack(fill="x")
        bar = tk.Frame(self, bg=HEADER_BG)
        bar.pack(fill="x")
        inner = tk.Frame(bar, bg=HEADER_BG)
        inner.pack(fill="x", padx=18, pady=12)

        # brand mark: violet gradient tile + monogram
        logo = _vgrad(inner, 46, 46, "#A78BFA", "#4C1D95", bg=HEADER_BG)
        logo.create_rectangle(0, 0, 45, 45, outline="#8B6CF0", width=1)
        logo.create_text(23, 23, text="P", fill="#FFFFFF", font=(FONT_SB, 22))
        logo.pack(side="left")

        brand = tk.Frame(inner, bg=HEADER_BG)
        brand.pack(side="left", padx=(12, 0))
        line1 = tk.Frame(brand, bg=HEADER_BG)
        line1.pack(anchor="w")
        tk.Label(line1, text="Phantom", bg=HEADER_BG, fg="#FFFFFF",
                 font=(FONT_SB, 17)).pack(side="left")
        tk.Label(line1, text="Dumper", bg=HEADER_BG, fg=ACCENT,
                 font=(FONT_SB, 17)).pack(side="left", padx=(5, 0))
        tk.Label(brand, text="Universal IL2CPP  ·  ELF64 arm64-v8a + ELF32 armeabi-v7a  ·  metadata v23–v31",
                 bg=HEADER_BG, fg="#7C74B8", font=(FONT_SB, 7)).pack(anchor="w", pady=(1, 0))

        self.mode_box = ttk.Combobox(inner, textvariable=self.v_mode,
                                     values=MODE_VALUES, state="readonly",
                                     width=24, font=FONT_UI)
        self.mode_box.pack(side="left", padx=(18, 0))
        self.mode_box.bind("<<ComboboxSelected>>", self._on_mode_change)
        self.abi_box = ttk.Combobox(inner, textvariable=self.v_abi,
                                    values=ABI_VALUES, state="readonly",
                                    width=13, font=FONT_UI)
        self.abi_box.pack(side="left", padx=(6, 0))
        self.abi_box.bind("<<ComboboxSelected>>", self._on_abi_change)

        self.chip_attach = tk.Frame(inner, bg="#0E1A1B", highlightbackground="#1D3A36",
                                    highlightthickness=1)
        self.chip_attach.pack(side="left", padx=(14, 0))
        self.lbl_attach = tk.Label(self.chip_attach, textvariable=self.v_attach,
                                   bg="#0E1A1B", fg=GREEN, font=(FONT_SB, 9),
                                   padx=9, pady=4)
        self.lbl_attach.pack()

        tk.Label(inner, text="│", bg=HEADER_BG, fg="#262C45",
                 font=(FONT_UI[0], 11)).pack(side="left", padx=(12, 10))
        tk.Label(inner, textvariable=self.v_hdr_info, bg=HEADER_BG, fg="#9AA2BF",
                 font=FONT_MONO).pack(side="left")

        self.btn_attach = ttk.Button(inner, text="Detach", command=self.on_attach_toggle)
        self.btn_attach.pack(side="right")
        _hgrad(self, 1, ["#4A35A8", "#2A2150", "#171A2B", "#0D0F18"]).pack(fill="x")
        self._update_hdr_info()

    def _set_attach_look(self):
        on = self.v_attach.get().startswith("●")
        bg = "#0E1A1B" if on else "#131624"
        bd = "#1D3A36" if on else "#252C44"
        self.chip_attach.configure(bg=bg, highlightbackground=bd)
        self.lbl_attach.configure(bg=bg, fg=GREEN if on else "#8C94AD")

    def _update_hdr_info(self):
        cr3 = hex_int(self.v_cr3.get(), 0x9FFA9000)
        vb = hex_int(self.v_vabase.get(), DEFAULT_VA_BASE)
        self.v_hdr_info.set("CR3: 0x%X | IL2CPP: 0x%X" % (cr3, vb))

    def _on_mode_change(self, _event=None):
        self.log("[*] Profile selected: %s" % self.v_mode.get())
        self.v_status.set("Profile: %s" % self.v_mode.get())

    def _abi_sibling(self, cur_path: str, label: str):
        """Resolve <dest>/<abi>/libil2cpp.so next to the current ELF path.
        cur_path may be the root <dest>/libil2cpp.so copy or an already
        selected <dest>/<other-abi>/libil2cpp.so sibling."""
        if not cur_path:
            return None
        cur_dir = os.path.dirname(os.path.abspath(cur_path))
        base = os.path.basename(cur_dir).lower()
        dest = os.path.dirname(cur_dir) if base in ABI_DIRS else cur_dir
        for abi in ABI_LABEL_TO_DIRS.get(label, ()):
            cand = os.path.join(dest, abi, "libil2cpp.so")
            if os.path.isfile(cand):
                return cand
        return None

    def _on_abi_change(self, _event=None):
        label = self.v_abi.get() or ABI_VALUES[0]
        self.engine.invalidate()
        self.log("[*] ABI selector: %s" % label)
        if label in ABI_LABEL_TO_DIRS:
            cur = self.v_elf.get().strip()
            sib = self._abi_sibling(cur, label)
            if sib:
                self.v_elf.set(sib)
                self.log("[+] ABI ELF -> %s" % sib)
            else:
                self.log("[!] No %s libil2cpp.so beside %s — keeping current ELF"
                         % (label, os.path.basename(cur) or "(empty path)"))
        else:
            self.log("[*] ABI Auto — keeping current ELF (ELF class/arch read on engine load)")
        self._update_hdr_info()
        self.refresh_cards()
        self.v_status.set("ABI: %s" % label)

    def on_attach_toggle(self):
        if self.v_attach.get().startswith("●"):
            self.v_attach.set("○ Detached")
            self.btn_attach.configure(text="Attach")
            self.log("[*] Detached from target — engine kept warm, scans still work offline")
            self.v_status.set("Detached")
        else:
            self.v_attach.set("● Attached")
            self.btn_attach.configure(text="Detach")
            self.log("[*] Re-attached (offline mirror: %s)" % self.v_mode.get())
            self.v_status.set("Attached")
        self._set_attach_look()

    # ------------------------------------------------------------ generic widgets
    def _tab_header(self, tab, title, subtitle):
        head = tk.Frame(tab, bg=BG)
        head.pack(fill="x", padx=18, pady=(14, 0))
        row = tk.Frame(head, bg=BG)
        row.pack(fill="x")
        bar = _vgrad(row, 4, 42, "#C4B5FD", "#6D28D9", bg=BG)
        bar.pack(side="left", padx=(0, 12))
        txt = tk.Frame(row, bg=BG)
        txt.pack(side="left", fill="x", expand=True)
        tk.Label(txt, text=title, bg=BG, fg="#FFFFFF",
                 font=(FONT_SB, 15)).pack(anchor="w")
        tk.Label(txt, text=subtitle, bg=BG, fg="#7E88A5",
                 font=(FONT_UI[0], 9)).pack(anchor="w", pady=(1, 0))
        tk.Frame(head, bg=HAIRLINE, height=1).pack(fill="x", pady=(10, 0))

    def _panel(self, tab, pady=(10, 10)):
        outer = tk.Frame(tab, bg=PANEL, highlightbackground=CARD_BORDER,
                         highlightthickness=1)
        outer.pack(fill="x", padx=18, pady=pady)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="x", padx=14, pady=11)
        return inner

    def _lbl(self, parent, text):
        return tk.Label(parent, text=text.upper(), bg=parent.cget("bg"),
                        fg="#7F89A6", font=(FONT_SB, 8))

    def _entry(self, parent, var, width=32):
        return tk.Entry(parent, textvariable=var, width=width, bg=FIELD_BG,
                        fg=TEXT, insertbackground=ACCENT, relief="flat", bd=0,
                        highlightthickness=1, highlightbackground="#252D47",
                        highlightcolor=PURPLE, disabledbackground="#0B0D16",
                        disabledforeground="#4A5168", readonlybackground=FIELD_BG,
                        selectbackground="#3A2C7C", selectforeground="#FFFFFF",
                        font=FONT_UI, insertwidth=2)

    def _combo(self, parent, var, values, width=12):
        return ttk.Combobox(parent, textvariable=var, values=values,
                            state="readonly", width=width, font=FONT_UI)

    def _status_line(self, tab, var, pady=(8, 0)):
        lbl = tk.Label(tab, textvariable=var, bg=BG, fg="#7E88A5", font=FONT_SM,
                       anchor="w", justify="left")
        lbl.pack(fill="x", padx=18, pady=pady)
        return lbl

    def _text_panel(self, parent, height=14, bg=None, title="Output"):
        bg = bg or CONSOLE_BG
        box = tk.Frame(parent, bg=HEAD_PANEL, highlightbackground=CARD_BORDER,
                       highlightthickness=1)
        head = tk.Frame(box, bg=HEAD_PANEL)
        head.pack(fill="x")
        tk.Label(head, text=">_", bg=HEAD_PANEL, fg=ACCENT,
                 font=("Cascadia Mono SemiBold", 8)).pack(side="left", padx=(12, 7), pady=5)
        tk.Label(head, text=title.upper(), bg=HEAD_PANEL, fg="#7C86A4",
                 font=(FONT_SB, 7)).pack(side="left")
        tk.Frame(box, bg=HAIRLINE, height=1).pack(fill="x")
        body = tk.Frame(box, bg=bg)
        body.pack(fill="both", expand=True)
        txt = tk.Text(body, height=height, width=20, bg=bg, fg="#CBD2E6",
                      insertbackground=ACCENT, relief="flat", borderwidth=0,
                      highlightthickness=0, padx=14, pady=10, wrap="word",
                      font=FONT_MONO, selectbackground="#35286E",
                      selectforeground="#FFFFFF", spacing1=1, spacing3=2)
        sb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        return box, txt

    def _tree(self, parent, columns, widths=None, height=10):
        box = tk.Frame(parent, bg=CARD, highlightbackground=CARD_BORDER,
                       highlightthickness=1)
        tree = ttk.Treeview(box, columns=columns, show="headings", height=height,
                            selectmode="browse")
        for i, c in enumerate(columns):
            tree.heading(c, text=c)
            tree.column(c, width=(widths[i] if widths and i < len(widths) else 110),
                        anchor="w", stretch=(i == len(columns) - 1))
        sb = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        return box, tree

    @staticmethod
    def _set_text(txt: tk.Text, content: str) -> None:
        txt.configure(state="normal")
        txt.delete("1.0", "end")
        txt.insert("1.0", content)
        txt.configure(state="disabled")

    def _save_text(self, default_name: str, content: str, what: str):
        if not content.strip():
            self.log("[!] Nothing to export for %s — run the action first" % what)
            return
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        path = filedialog.asksaveasfilename(
            title="Export %s" % what, initialdir=outdir, initialfile=default_name,
            defaultextension=".txt",
            filetypes=[("Text", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        self.log("[+] Exported %s -> %s (%d bytes)" % (what, path, len(content.encode("utf-8"))))
        self.v_status.set("Exported %s" % what)

    # ------------------------------------------------------------ notebook
    def _build_notebook(self):
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        builders = [self._tab_aob, self._tab_match, self._tab_knock, self._tab_code,
                    self._tab_initbase, self._tab_offsets, self._tab_entities,
                    self._tab_settings, self._tab_vm, self._tab_emulator, self._tab_auto]
        for name, fn in zip(TAB_NAMES, builders):
            frame = tk.Frame(self.nb, bg=BG)
            self.nb.add(frame, text=" %s " % name)
            fn(frame)
        self.nb.select(len(TAB_NAMES) - 1)

    def _build_statusbar(self):
        bar = tk.Frame(self, bg="#090B15")
        bar.pack(side="bottom", fill="x")
        tk.Frame(self, bg="#161B2D", height=1).pack(side="bottom", fill="x")
        inner = tk.Frame(bar, bg="#090B15")
        inner.pack(fill="x", padx=18, pady=6)
        tk.Label(inner, text="◆", bg="#090B15", fg=ACCENT,
                 font=(FONT_UI[0], 8)).pack(side="left", padx=(0, 8))
        tk.Label(inner, textvariable=self.v_status, bg="#090B15", fg="#8C94AD",
                 font=FONT_SM).pack(side="left")
        tk.Label(inner, textvariable=self.v_task, bg="#090B15", fg=ACCENT,
                 font=FONT_MONO).pack(side="right")

    # ------------------------------------------------------------ tab: AOB Dumper
    def _tab_aob(self, tab):
        self._tab_header(tab, "AOB Dumper",
                         "Byte-pattern scan with ?? wildcards — reports RVA, file offset and runtime VA.")
        p = self._panel(tab)
        self._lbl(p, "Pattern").pack(side="left")
        self.e_aob = self._entry(p, self.v_aob_pattern, 42)
        self.e_aob.pack(side="left", padx=(6, 14))
        self._lbl(p, "Scope").pack(side="left")
        self.cb_aob_scope = self._combo(p, self.v_aob_scope, ["all", "exec"], 7)
        self.cb_aob_scope.pack(side="left", padx=(6, 14))
        self._lbl(p, "Limit").pack(side="left")
        self._entry(p, self.v_aob_limit, 7).pack(side="left", padx=(6, 14))
        self.btn_aob_scan = ttk.Button(p, text="Scan", command=self.on_aob_scan)
        self.btn_aob_scan.pack(side="left", padx=(0, 6))
        self.btn_aob_export = ttk.Button(p, text="Export", command=self.on_aob_export)
        self.btn_aob_export.pack(side="left")
        box, self.tree_aob = self._tree(
            tab, ["#", "RVA", "VA", "Offset", "Bytes"], [60, 120, 140, 120, 280], height=16)
        box.pack(fill="both", expand=True, padx=18, pady=(0, 6))
        self._status_line(tab, self.v_aob_status, pady=(0, 10))
        self.e_aob.bind("<Return>", lambda _e: self.on_aob_scan())

    # ------------------------------------------------------------ tab: Match Dump
    def _tab_match(self, tab):
        self._tab_header(tab, "Match Dump",
                         "Class layout dumper — fields with rebuilt offsets, methods with RVA / VA / file offset and signatures.")
        p = self._panel(tab)
        self._lbl(p, "Class").pack(side="left")
        self.e_match = self._entry(p, self.v_match_cls, 44)
        self.e_match.pack(side="left", padx=(6, 14))
        self.btn_match_go = ttk.Button(p, text="Dump Layout", command=self.on_match_dump)
        self.btn_match_go.pack(side="left", padx=(0, 6))
        self.btn_match_export = ttk.Button(p, text="Export", command=self.on_match_export)
        self.btn_match_export.pack(side="left")
        self._status_line(tab, self.v_match_status, pady=(0, 0))
        box, self.txt_match = self._text_panel(tab, height=22, title="Class Layout")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        self.e_match.bind("<Return>", lambda _e: self.on_match_dump())

    # ------------------------------------------------------------ tab: Knock Dump
    def _tab_knock(self, tab):
        self._tab_header(tab, "Knock Dump",
                         "Keyword scan — matching class fields (real layout offsets) and live methods (RVA / VA / file offset).")
        p = self._panel(tab)
        self._lbl(p, "Keyword").pack(side="left")
        self.e_knock = self._entry(p, self.v_knock_kw, 22)
        self.e_knock.pack(side="left", padx=(6, 14))
        self._lbl(p, "Limit").pack(side="left")
        self._entry(p, self.v_knock_limit, 7).pack(side="left", padx=(6, 14))
        ttk.Checkbutton(p, text="include enum fields",
                        variable=self.v_knock_enums).pack(side="left", padx=(0, 14))
        self.btn_knock_go = ttk.Button(p, text="Scan", command=self.on_knock_scan)
        self.btn_knock_go.pack(side="left", padx=(0, 6))
        self.btn_knock_export = ttk.Button(p, text="Export", command=self.on_knock_export)
        self.btn_knock_export.pack(side="left")
        self._status_line(tab, self.v_knock_status, pady=(0, 0))
        box, self.txt_knock = self._text_panel(tab, height=22, title="Knock Results")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        self.e_knock.bind("<Return>", lambda _e: self.on_knock_scan())

    # ------------------------------------------------------------ tab: Code Finder
    def _tab_code(self, tab):
        self._tab_header(tab, "Code Finder",
                         "Substring search over class names, methods (Type::Method aware) and field names.")
        p = self._panel(tab)
        self._lbl(p, "Query").pack(side="left")
        self.e_code = self._entry(p, self.v_code_q, 34)
        self.e_code.pack(side="left", padx=(6, 14))
        self._lbl(p, "Kind").pack(side="left")
        self.cb_code_kind = self._combo(p, self.v_code_kind,
                                        ["all", "classes", "methods", "fields"], 9)
        self.cb_code_kind.pack(side="left", padx=(6, 14))
        self._lbl(p, "Limit").pack(side="left")
        self._entry(p, self.v_code_limit, 6).pack(side="left", padx=(6, 14))
        self.btn_code_go = ttk.Button(p, text="Search", command=self.on_code_search)
        self.btn_code_go.pack(side="left", padx=(0, 6))
        self.btn_code_export = ttk.Button(p, text="Export", command=self.on_code_export)
        self.btn_code_export.pack(side="left")
        self._status_line(tab, self.v_code_status, pady=(0, 0))
        box, self.txt_code = self._text_panel(tab, height=22, title="Search Results")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        self.e_code.bind("<Return>", lambda _e: self.on_code_search())

    # ------------------------------------------------------------ tab: InitBase Finder
    def _tab_initbase(self, tab):
        self._tab_header(tab, "InitBase Finder",
                         "Capstone walk of an IL2CPP init function — GOT slot -> InitBase -> deref -> StaticClass -> field offset.")
        p = self._panel(tab)
        self._lbl(p, "Function").pack(side="left")
        self.e_ib = self._entry(p, self.v_ib_q, 38)
        self.e_ib.pack(side="left", padx=(6, 14))
        self.btn_ib_go = ttk.Button(p, text="Find", command=self.on_initbase_find)
        self.btn_ib_go.pack(side="left", padx=(0, 6))
        self.btn_ib_export = ttk.Button(p, text="Export", command=self.on_initbase_export)
        self.btn_ib_export.pack(side="left")
        self._status_line(tab, self.v_ib_status, pady=(0, 0))
        box, self.txt_ib = self._text_panel(tab, height=22, title="InitBase Trace")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        self.e_ib.bind("<Return>", lambda _e: self.on_initbase_find())

    # ------------------------------------------------------------ tab: Offset Dumper
    def _tab_offsets(self, tab):
        self._tab_header(tab, "Offset Dumper",
                         "Offsets.hpp builder - full generic metadata-driven header for every target: BASE constants, InitBase chain when derived, and one constant per resolved field offset.")
        p = self._panel(tab)
        self._lbl(p, "Output").pack(side="left")
        self.e_off = self._entry(p, self.v_off_out, 62)
        self.e_off.pack(side="left", padx=(6, 8))
        ttk.Button(p, text="Browse…", command=lambda: self._browse_file(
            self.v_off_out, "Offsets.hpp output", [("C++ header", "*.hpp"), ("All files", "*.*")],
            save=True)).pack(side="left", padx=(0, 8))
        self.btn_off_go = ttk.Button(p, text="Build Offsets.hpp", command=self.on_offsets_build)
        self.btn_off_go.pack(side="left", padx=(0, 6))
        ttk.Button(p, text="Export Log", command=self.on_offsets_export).pack(side="left")
        self._status_line(tab, self.v_off_status, pady=(0, 0))
        box, self.txt_offsets = self._text_panel(tab, height=22, title="Build Log")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))

    # ------------------------------------------------------------ tab: Entities
    def _tab_entities(self, tab):
        self._tab_header(tab, "Entities",
                         "Browse metadata type defs — pick a row for its rebuilt field layout and live method table.")
        p = self._panel(tab)
        self._lbl(p, "Filter").pack(side="left")
        self.e_ent = self._entry(p, self.v_ent_filter, 30)
        self.e_ent.pack(side="left", padx=(6, 14))
        self._lbl(p, "Limit").pack(side="left")
        self._entry(p, self.v_ent_limit, 6).pack(side="left", padx=(6, 14))
        self.btn_ent_go = ttk.Button(p, text="Search", command=self.on_entities_search)
        self.btn_ent_go.pack(side="left", padx=(0, 6))
        self.btn_ent_export = ttk.Button(p, text="Export Layout", command=self.on_entity_export)
        self.btn_ent_export.pack(side="left")
        self._status_line(tab, self.v_ent_status, pady=(0, 0))
        box, self.tree_ent = self._tree(
            tab, ["ti", "Full Name", "Kind", "Image", "Fields", "Methods"],
            [50, 330, 70, 180, 60, 70], height=10)
        box.pack(fill="both", expand=True, padx=18, pady=(6, 6))
        tbox, self.txt_ent = self._text_panel(tab, height=13, title="Entity Layout")
        tbox.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        self.tree_ent.bind("<<TreeviewSelect>>", self.on_entity_select)
        self.e_ent.bind("<Return>", lambda _e: self.on_entities_search())

    # ------------------------------------------------------------ tab: Settings
    def _tab_settings(self, tab):
        self._tab_header(tab, "Settings",
                         "Paths, VA base, registration addresses and process hints — saved to settings.json.")
        outer = tk.Frame(tab, bg=PANEL, highlightbackground=CARD_BORDER, highlightthickness=1)
        outer.pack(fill="x", padx=18, pady=(10, 10))
        grid = tk.Frame(outer, bg=PANEL)
        grid.pack(fill="x", padx=14, pady=12)
        grid.columnconfigure(1, weight=1)
        rows = [
            ("ELF / .so path", self.v_elf, ("file", "ELF image", [("ELF / shared object", "*.so"), ("All files", "*.*")])),
            ("Metadata path", self.v_md, ("file", "global-metadata.dat", [("Metadata", "*.dat"), ("All files", "*.*")])),
            ("XAPK / APK path", self.v_xapk, ("file", "XAPK / APK bundle", [("XAPK / APK bundle", "*.xapk *.apk *.apks *.apkm"), ("All files", "*.*")])),
            ("ADB executable", self.v_adb, ("file", "adb executable", [("adb", "adb.exe"), ("All files", "*.*")])),
            ("Emulator executable", self.v_emu_exe, ("file", "emulator launcher",
                                                     [("Emulator launcher", "*.exe"), ("All files", "*.*")])),
            ("Emulator serial", self.v_emu_device, None),
            ("Emulator package", self.v_emu_pkg, None),
            ("IDA export JSON", self.v_ida_export, ("file", "ida_export.json", [("JSON", "*.json"), ("All files", "*.*")])),
            ("Output folder", self.v_out, ("dir", None, None)),
            ("VA base", self.v_vabase, None),
            ("CodeRegistration", self.v_cr, None),
            ("MetadataRegistration", self.v_mr, None),
            ("InitBase RVA", self.v_initbase, None),
            ("StaticClass offset", self.v_staticclass, None),
            ("InitBase (display)", self.v_initbase_disp, None),
            ("CR3 (display)", self.v_cr3, None),
            ("Process hints", self.v_hints, None),
        ]
        row = 0
        for label, var, browse in rows:
            cmd = None
            if browse:
                kind, title, types = browse
                if kind == "file":
                    cmd = (lambda v=var, t=title, ft=types: self._browse_file(v, t, ft))
                else:
                    cmd = (lambda v=var: self._browse_dir(v))
            self._settings_row(grid, row, label, var, browse=cmd)
            row += 1
        btns = tk.Frame(grid, bg=PANEL)
        btns.grid(row=row, column=0, columnspan=3, sticky="w", pady=(10, 0))
        self.btn_set_save = ttk.Button(btns, text="Save Settings", command=self.on_save_settings)
        self.btn_set_save.pack(side="left")
        ttk.Button(btns, text="Reload", command=self.on_reload_settings).pack(side="left", padx=(8, 0))
        tk.Label(btns, textvariable=self.v_set_status, bg=PANEL, fg=DIM,
                 font=FONT_SM).pack(side="left", padx=(12, 0))
        tk.Label(tab, bg=BG, fg=DIM, font=FONT_SM, justify="left", anchor="w",
                 text=("Hex fields accept 0x-prefixed values or plain hex. Changing the ELF/metadata paths "
                       "clears the engine cache; the next scan reloads (~2.7 s).")).pack(
            fill="x", padx=18, pady=(0, 8))

    def _settings_row(self, grid, row, label, var, width=58, browse=None):
        tk.Label(grid, text=label, bg=PANEL, fg=DIM, font=FONT_SM,
                 anchor="w").grid(row=row, column=0, sticky="w", padx=(0, 10), pady=3)
        self._entry(grid, var, width).grid(row=row, column=1, sticky="ew", pady=3)
        if browse:
            ttk.Button(grid, text="Browse…", command=browse).grid(
                row=row, column=2, padx=(8, 0), pady=3)

    # ------------------------------------------------------------ tab: VM Finder
    def _tab_vm(self, tab):
        self._tab_header(tab, "VM Finder",
                         "Corrected Il2CppCodeRegistration / Il2CppMetadataRegistration scan, method-pointer stats and the IDA bridge.")
        p = self._panel(tab)
        self.btn_vm_scan = ttk.Button(p, text="Run CR/MR Scan", command=self.on_vm_scan)
        self.btn_vm_scan.pack(side="left", padx=(0, 6))
        self.btn_ida_status = ttk.Button(p, text="IDA Export Status", command=self.on_ida_status)
        self.btn_ida_status.pack(side="left", padx=(0, 6))
        self.btn_ida_cross = ttk.Button(p, text="IDA Cross-check", command=self.on_ida_cross)
        self.btn_ida_cross.pack(side="left", padx=(0, 6))
        self.btn_ida_pull = ttk.Button(p, text="Pull IDA Export (MCP)", command=self.on_ida_pull)
        self.btn_ida_pull.pack(side="left")
        self._status_line(tab, self.v_vm_status, pady=(0, 0))
        box, self.txt_vm = self._text_panel(tab, height=22, title="Registration Analysis")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))

    # ------------------------------------------------------------ file dialogs
    def _browse_file(self, var, title, filetypes, save=False):
        cur = var.get().strip()
        initdir = os.path.dirname(cur) if cur else ROOT
        initfile = os.path.basename(cur) if cur else ""
        if save:
            path = filedialog.asksaveasfilename(title=title, initialdir=initdir,
                                                initialfile=initfile, filetypes=filetypes)
        else:
            path = filedialog.askopenfilename(title=title, initialdir=initdir, filetypes=filetypes)
        if path:
            var.set(os.path.normpath(path))

    def _browse_dir(self, var):
        cur = var.get().strip() or ROOT
        path = filedialog.askdirectory(title="Choose folder", initialdir=cur)
        if path:
            var.set(os.path.normpath(path))
            if var is self.v_out:
                self.refresh_cards()

    # ------------------------------------------------------------ tab: Emulator
    def _tab_emulator(self, tab):
        self._tab_header(tab, "Emulator",
                         "Attach to LDPlayer / BlueStacks / MuMu / Nox / MEmu / Genymotion / Waydroid / AVD over ADB, "
                         "install an APK / XAPK, launch it and dump libil2cpp.so + global-metadata.dat at runtime "
                         "(root /proc/<pid>/mem, or the installed splits without root).")
        p = self._panel(tab, pady=(10, 8))
        r1 = tk.Frame(p, bg=PANEL)
        r1.pack(fill="x")
        lbl = self._lbl(r1, "Emulator")
        lbl.configure(width=14, anchor="w")
        lbl.pack(side="left")
        self.cb_emu_device = self._combo(r1, self.v_emu_device, [], 46)
        self.cb_emu_device.pack(side="left", padx=(4, 8), fill="x", expand=True)
        self.btn_emu_scan = ttk.Button(r1, text="Scan Emulators", command=self.on_emu_scan)
        self.btn_emu_scan.pack(side="left", padx=(0, 6))
        self.btn_emu_info = ttk.Button(r1, text="Device Info", command=self.on_emu_info)
        self.btn_emu_info.pack(side="left", padx=(0, 6))
        self.btn_emu_start = ttk.Button(r1, text="Start Emulator", command=self.on_emu_start)
        self.btn_emu_start.pack(side="left")
        r2 = tk.Frame(p, bg=PANEL)
        r2.pack(fill="x", pady=(8, 0))
        lbl = self._lbl(r2, "Dump mode")
        lbl.configure(width=14, anchor="w")
        lbl.pack(side="left")
        self.cb_emu_mode = self._combo(r2, self.v_emu_mode, EMU_MODES, 12)
        self.cb_emu_mode.pack(side="left", padx=(4, 14))
        lbl = self._lbl(r2, "Package")
        lbl.configure(width=9, anchor="w")
        lbl.pack(side="left")
        self.e_emu_pkg = self._entry(r2, self.v_emu_pkg, 32)
        self.e_emu_pkg.pack(side="left", padx=(4, 8), fill="x", expand=True)
        self.btn_emu_launch = ttk.Button(r2, text="Launch App", command=self.on_emu_launch)
        self.btn_emu_launch.pack(side="left")
        r3 = tk.Frame(p, bg=PANEL)
        r3.pack(fill="x", pady=(8, 0))
        lbl = self._lbl(r3, "APK / XAPK")
        lbl.configure(width=14, anchor="w")
        lbl.pack(side="left")
        self.e_emu_xapk = self._entry(r3, self.v_xapk, 40)
        self.e_emu_xapk.pack(side="left", padx=(4, 8), fill="x", expand=True)
        self.btn_emu_browse = ttk.Button(r3, text="Browse…", command=self.on_emu_browse)
        self.btn_emu_browse.pack(side="left", padx=(0, 6))
        self.btn_emu_install = ttk.Button(r3, text="Install Bundle", command=self.on_emu_install)
        self.btn_emu_install.pack(side="left")
        r4 = tk.Frame(p, bg=PANEL)
        r4.pack(fill="x", pady=(8, 0))
        self.btn_emu_runtime = ttk.Button(r4, text="Runtime Dump", command=self.on_emu_runtime)
        self.btn_emu_runtime.pack(side="left", padx=(0, 6))
        self.btn_emu_runtime_full = ttk.Button(r4, text="⚡ Runtime Dump + Full Pipeline",
                                               style="Purple.TButton", command=self.on_emu_runtime_full)
        self.btn_emu_runtime_full.pack(side="left", padx=(0, 10))
        tk.Checkbutton(r4, text="Launch before dump", variable=self.v_emu_launch, bg=PANEL,
                       fg=DIM, activebackground=PANEL, activeforeground=TEXT,
                       selectcolor=FIELD_BG, font=FONT_SM, highlightthickness=0,
                       bd=0).pack(side="left")
        self._status_line(tab, self.v_emu_status, pady=(0, 0))
        box, self.txt_emu = self._text_panel(tab, height=18, title="Emulator Log")
        box.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        for tag, color in (("ok", GREEN), ("err", RED), ("head", ACCENT),
                           ("dim", "#6C7690"), ("step", "#E9D5FF")):
            self.txt_emu.tag_configure(tag, foreground=color)
        self.txt_emu.tag_configure("step", font=(FONT_SB, 9))
        self.e_emu_pkg.bind("<Return>", lambda _e: self.on_emu_launch())

    # ------------------------------------------------------------ tab: Auto Dump
    def _tab_auto(self, tab):
        self._tab_header(tab, "Auto Dump",
                         "Universal IL2CPP (ELF64 arm64-v8a / ELF32 armeabi-v7a) — dump libil2cpp.so, "
                         "dump global-metadata.dat, then generate dump.cs, script.json, stringliteral.json, il2cpp.h, Offsets.hpp (full generic field-offset header for every target).")
        p = self._panel(tab, pady=(10, 8))
        xrow = tk.Frame(p, bg=PANEL)
        xrow.pack(fill="x")
        xlbl = self._lbl(xrow, "XAPK / APK")
        xlbl.configure(width=14, anchor="w")
        xlbl.pack(side="left")
        self.e_xapk = self._entry(xrow, self.v_xapk, 40)
        self.e_xapk.pack(side="left", padx=(4, 8), fill="x", expand=True)
        self.btn_xapk_browse = ttk.Button(xrow, text="Browse…", command=self.on_xapk_browse)
        self.btn_xapk_browse.pack(side="left", padx=(0, 8))
        self.btn_xapk_import = ttk.Button(xrow, text="Import XAPK", command=self.on_xapk_import)
        self.btn_xapk_import.pack(side="left")
        self.e_xapk.bind("<Return>", lambda _e: self.on_xapk_import())
        orow = tk.Frame(p, bg=PANEL)
        orow.pack(fill="x", pady=(8, 0))
        olbl = self._lbl(orow, "Output folder")
        olbl.configure(width=14, anchor="w")
        olbl.pack(side="left")
        self.e_out = self._entry(orow, self.v_out, 64)
        self.e_out.pack(side="left", padx=(4, 8), fill="x", expand=True)
        self.btn_out_browse = ttk.Button(orow, text="Browse…",
                                         command=lambda: self._browse_dir(self.v_out))
        self.btn_out_browse.pack(side="left")
        cards_row = tk.Frame(tab, bg=BG)
        cards_row.pack(fill="x", padx=18, pady=(8, 8))
        for i in range(4):
            cards_row.columnconfigure(i, weight=1, uniform="cards")
        spec = [("so", "libil2cpp.so", "Base 0x%X" % DEFAULT_VA_BASE, TEXT,
                 ("#8B5CF6", "#C4B5FD")),
                ("size", ".so Size", "—", "#FFFFFF", ("#6366F1", "#A5B4FC")),
                ("meta", "Metadata", "○ Pending", DIM, ("#22D3EE", "#67E8F9")),
                ("status", "Status", "○ Idle", DIM, ("#D946EF", "#F5D0FE"))]
        self.cards = {}
        for i, (key, title, value, color, grad) in enumerate(spec):
            card = tk.Frame(cards_row, bg=CARD, highlightbackground=CARD_BORDER,
                            highlightthickness=1)
            card.grid(row=0, column=i, sticky="nsew",
                      padx=(0 if i == 0 else 4, 0 if i == 3 else 4))
            _hgrad(card, 3, [grad[0], grad[1], grad[0]]).pack(fill="x")
            tk.Label(card, text=title.upper(), bg=CARD, fg="#7F89A6",
                     font=(FONT_SB, 8)).pack(anchor="w", padx=12, pady=(7, 0))
            val = tk.Label(card, text=value, bg=CARD, fg=color,
                           font=(FONT_SB, 13), anchor="w")
            val.pack(fill="x", padx=12, pady=(1, 9))
            self.cards[key] = val
        b = tk.Frame(tab, bg=BG)
        b.pack(fill="x", padx=18, pady=(0, 6))
        self.btn_dump_so = ttk.Button(b, text="1. Dump .so", command=self.on_dump_so)
        self.btn_dump_md = ttk.Button(b, text="2. Dump Metadata", command=self.on_dump_md)
        self.btn_gen = ttk.Button(b, text="3. Generate dump.cs", command=self.on_generate_dumpcs)
        self.btn_full = ttk.Button(b, text="⚡ Full Auto Pipeline", style="Purple.TButton",
                                   command=self.on_full_auto)
        for btn in (self.btn_dump_so, self.btn_dump_md, self.btn_gen):
            btn.pack(side="left", padx=(0, 8))
        self.btn_full.pack(side="right", padx=(8, 0))
        self._status_line(tab, self.v_auto_status, pady=(0, 6))
        self.console_box, self.txt_console = self._text_panel(
            tab, height=13, title="Pipeline Console")
        self.console_box.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        for tag, color in (("ok", GREEN), ("err", RED), ("head", ACCENT),
                           ("dim", "#6C7690"), ("step", "#E9D5FF")):
            self.txt_console.tag_configure(tag, foreground=color)
        self.txt_console.tag_configure("step", font=(FONT_SB, 9))

    def _seed_console(self):
        self.log("[*] Phantom Dumper — Universal IL2CPP Dumper  (ELF64 arm64-v8a + ELF32 armeabi-v7a)")
        self.log("[*] Profile: %s — offline mirror ready" % self.v_mode.get())
        self.log("[*] Target: %s + %s" % (os.path.basename(self.settings["elf_path"]),
                                          os.path.basename(self.settings["md_path"])))
        self.log("[*] Attach: ● Attached (offline mirror)  CR3 %s  IL2CPP %s" % (
            self.settings["cr3"], self.settings["va_base"]))
        self.log("[*] Output: %s" % self.v_out.get())

    # ------------------------------------------------------------ logging
    def _append_console(self, txt, s) -> None:
        if txt is None:
            return
        s = "" if s is None else str(s)
        t = s.strip()
        tag = ()
        if t.startswith("--- Step"):
            tag = ("step",)
        elif t.startswith(("[+]", "✓", "[ok]", "Done.", "Wrote ")):
            tag = ("ok",)
        elif t.startswith(("[!]", "[x]", "Traceback", "Error")):
            tag = ("err",)
        elif t.startswith("[*]"):
            tag = ("head",)
        elif t.startswith("  ") or " -> " in t:
            tag = ("dim",)
        txt.configure(state="normal")
        txt.insert("end", s + ("" if s.endswith("\n") else "\n"), tag)
        txt.see("end")
        txt.configure(state="disabled")

    def log(self, s) -> None:
        if not hasattr(self, "txt_console"):
            return
        self._append_console(self.txt_console, s)

    def _emu_log(self, s) -> None:
        if not hasattr(self, "txt_emu"):
            return
        self._append_console(self.txt_emu, s)

    def _emu_post_log(self, s) -> None:
        self.post("emu_log", s)

    # ------------------------------------------------------------ cards / engine
    def _va_base(self) -> int:
        return hex_int(self.v_vabase.get(), DEFAULT_VA_BASE) or DEFAULT_VA_BASE

    def _engine_args(self):
        """Snapshot Tk StringVars on the main thread; workers never read Tcl vars
        (StringVar.get() off-thread raises `main thread is not in main loop`)."""
        return ((self.v_elf.get().strip(), self.v_md.get().strip()), self._va_base())

    def _engine(self, paths=None, vb=None):
        if paths is None:
            paths = (self.v_elf.get().strip(), self.v_md.get().strip())
        if vb is None:
            vb = self._va_base()
        return self.engine.ensure(paths[0], paths[1], vb, self.post_log)

    def refresh_cards(self):
        if not hasattr(self, "cards"):
            return
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        vb = self._va_base()
        self.cards["so"].configure(text="Base 0x%X" % vb)
        elf_p = self.v_elf.get().strip()
        try:
            sz = os.path.getsize(elf_p) if elf_p and os.path.isfile(elf_p) else 0
        except OSError:
            sz = 0
        self.cards["size"].configure(text=(fmt_mb(sz) if sz else "—"), fg="#FFFFFF")
        try:
            md_hits = [n for n in os.listdir(outdir)
                       if n.startswith("global-metadata_v") and n.endswith(".dat")]
        except OSError:
            md_hits = []
        if md_hits:
            self.cards["meta"].configure(text="✓ Dumped", fg=GREEN)
        else:
            self.cards["meta"].configure(text="○ Pending", fg=DIM)
        need = ["dump.cs", "script.json", "stringliteral.json", "il2cpp.h"]
        have = [os.path.isfile(os.path.join(outdir, n)) for n in need]
        if all(have):
            self.cards["status"].configure(text="✓ Pipeline Complete", fg=GREEN)
        elif any(have):
            self.cards["status"].configure(text="◐ Partial (%d/4)" % sum(have), fg=AMBER)
        else:
            self.cards["status"].configure(text="○ Idle", fg=DIM)

    # ------------------------------------------------------------ worker plumbing
    def post(self, kind: str, payload=None):
        self.q.put((kind, payload))

    def post_log(self, s):
        self.post("log", s)

    def _set_busy(self, name):
        self.current_task = name
        self.v_task.set(("running: %s" % name) if name else "idle")
        state = "disabled" if name else "normal"
        for attr in ("btn_aob_scan", "btn_match_go", "btn_knock_go", "btn_code_go",
                     "btn_ib_go", "btn_off_go", "btn_ent_go", "btn_vm_scan",
                     "btn_ida_status", "btn_ida_cross", "btn_ida_pull",
                     "btn_emu_scan", "btn_emu_info", "btn_emu_start", "btn_emu_install", "btn_emu_launch",
                     "btn_emu_runtime", "btn_emu_runtime_full", "btn_emu_browse",
                     "btn_dump_so", "btn_dump_md", "btn_gen", "btn_full",
                     "btn_xapk_browse", "btn_xapk_import", "btn_out_browse",
                     "btn_set_save", "btn_attach"):
            w = getattr(self, attr, None)
            if w is not None:
                try:
                    w.configure(state=state)
                except tk.TclError:
                    pass

    def start_task(self, name: str, fn) -> bool:
        if not self._task_lock.acquire(blocking=False):
            self.log("[!] Busy — %s is still running" % (self.current_task or "a task"))
            return False
        self._task_seq = getattr(self, "_task_seq", 0) + 1
        seq = self._task_seq
        self._set_busy(name)
        self.v_status.set("Working: %s" % name)

        def runner():
            try:
                fn()
            except Exception as exc:
                self.post("error", (name, str(exc), traceback.format_exc()))
            finally:
                self._task_lock.release()
                self.post("done", (name, seq))

        threading.Thread(target=runner, daemon=True, name="task-" + name).start()
        return True

    def _drain(self):
        try:
            for _ in range(250):
                try:
                    kind, payload = self.q.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._handle(kind, payload)
                except Exception:
                    if hasattr(self, "txt_console"):
                        self.log("[!] UI handler error (%s):\n%s" % (kind, traceback.format_exc()))
        finally:
            self._after_id = self.after(60, self._drain)

    def _handle(self, kind, payload):
        if kind == "log":
            self.log(payload)
        elif kind == "error":
            name, msg, tb = payload
            if str(name).startswith("Emulator"):
                self._ui_emu({"error": msg, "name": name})
                return
            self.log("[!] %s failed: %s" % (name, msg))
            for ln in tb.strip().splitlines()[-7:]:
                self.log("    " + ln)
            self.v_status.set("%s failed" % name)
        elif kind == "done":
            name, seq = payload
            if seq == getattr(self, "_task_seq", 0):
                self._set_busy(None)
            if self.v_status.get().startswith("Working"):
                self.v_status.set("Ready — %s finished" % name)
        elif kind == "aob":
            self._ui_aob(payload)
        elif kind == "match":
            self._ui_match(payload)
        elif kind == "knock":
            self._ui_knock(payload)
        elif kind == "code":
            self._ui_code(payload)
        elif kind == "initbase":
            self._ui_initbase(payload)
        elif kind == "offsets":
            self._ui_offsets(payload)
        elif kind == "entities":
            self._ui_entities(payload)
        elif kind == "entity_layout":
            self._ui_entity_layout(payload)
        elif kind == "vm":
            self._ui_vm(payload)
        elif kind == "ida":
            self._ui_ida(payload)
        elif kind == "auto_step":
            self._ui_auto_step(payload)
        elif kind == "auto_done":
            self._ui_auto_done(payload)
        elif kind == "xapk":
            self._ui_xapk(payload)
        elif kind == "emu_log":
            self._emu_log(payload)
        elif kind == "emu":
            self._ui_emu(payload)
        else:
            self.log("[!] unknown worker message: %s" % kind)

    # ------------------------------------------------------------ UI result handlers
    def _ui_aob(self, p):
        if p.get("error"):
            self.v_aob_status.set("Pattern error — fix the hex/wildcard tokens")
            return
        hits = p["hits"]
        self.aob_hits = hits
        tree = self.tree_aob
        for iid in tree.get_children():
            tree.delete(iid)
        for i, h in enumerate(hits, 1):
            tree.insert("", "end", values=(i, "0x%X" % h["rva"], "0x%X" % h["va"],
                                           "0x%X" % h["offset"], h["bytes"]))
        st = "%s  [%s scope]: %d match(es) in %.2fs%s" % (
            p["pattern"], p["scope"], len(hits), p["dt"],
            " — limit hit" if len(hits) >= p["limit"] else "")
        self.v_aob_status.set(st)
        self.log("[*] AOB %s" % st)
        self.v_status.set("AOB: %d match(es)" % len(hits))

    def _ui_match(self, p):
        if p.get("error"):
            self.v_match_status.set("Class not found: %s" % p.get("query", "?"))
            return
        lay = p["lay"]
        self.match_txt = p["txt"]
        self.match_name = lay["full_name"]
        self._set_text(self.txt_match, p["txt"])
        st = "%s  [%s · %s]  fields %d  methods %d (%d live)  %.2fs" % (
            lay["full_name"], lay["kind"], lay["image"], lay["fields"], lay["methods"],
            lay["live"], p["dt"])
        self.v_match_status.set(st)
        self.log("[+] MatchDump: %s" % st)
        self.v_status.set("Layout: %s" % lay["full_name"])

    def _ui_knock(self, p):
        st = p["stats"]
        self.knock_txt = p["txt"]
        self.knock_kw_used = st["kw"]
        self._set_text(self.txt_knock, p["txt"])
        line = 'keyword "%s": %d fields, %d methods (%d live) in %.2fs' % (
            st["kw"], st["field_total"], st["method_total"], st["live"], p["dt"])
        self.v_knock_status.set(line)
        self.log("[+] Knock scan — %s" % line)
        self.v_status.set("Knock: %d fields / %d methods" % (st["fields"], st["methods"]))

    def _ui_code(self, p):
        c = p["counts"]
        self.code_txt = p["txt"]
        self._set_text(self.txt_code, p["txt"])
        st = '"%s" (%s): %d classes, %d methods, %d fields in %.2fs' % (
            p["q"], p["kind"], c["classes"], c["methods"], c["fields"], p["dt"])
        self.v_code_status.set(st)
        self.log("[+] CodeFinder: %s" % st)
        self.v_status.set("Search: %d classes / %d methods / %d fields" % (
            c["classes"], c["methods"], c["fields"]))

    def _ui_initbase(self, p):
        if p.get("error"):
            self.v_ib_status.set("Cannot resolve %r to a function RVA" % p.get("q", "?"))
            return
        self.ib_txt = p["txt"]
        self._set_text(self.txt_ib, p["txt"])
        ib = p.get("initbase")
        sc = p.get("staticclass")
        fo = p.get("field")
        st = "RVA 0x%X -> InitBase %s  GOT %s  StaticClass %s  field %s  (%.2fs)%s" % (
            p["rva"],
            ("0x%08X" % ib) if ib is not None else "-",
            ("0x%X" % p["slot"]) if p.get("slot") is not None else "-",
            ("+0x%X" % sc) if sc is not None else "-",
            ("+0x%X" % fo) if fo is not None else "-",
            p["dt"], "" if p["ok"] else "  [partial]")
        self.v_ib_status.set(st)
        self.log("[+] InitBase derive: %s" % st)
        self.v_status.set("InitBase %s" % (("0x%08X" % ib) if ib is not None else "-"))

    def _ui_offsets(self, p):
        mode = "generic metadata-driven header (all field offsets)"
        txt = (p.get("out") or "").strip() + "\n\n[ok] " + p["path"] + "\n  sha256 " + p["sha"] + "\n"
        self.offsets_txt = txt
        self._set_text(self.txt_offsets, txt)
        st = "Offsets.hpp built in %.2fs - %s (%s) - sha256 %s" % (
            p["dt"], p["path"], mode, p["sha"])
        self.v_off_status.set(st)
        self.log("[+] %s" % st)
        self.v_status.set("Offsets.hpp rebuilt")
        self.refresh_cards()

    def _ui_entities(self, p):
        tree = self.tree_ent
        for iid in tree.get_children():
            tree.delete(iid)
        for r in p["rows"]:
            tree.insert("", "end", iid=str(r["ti"]),
                        values=(r["ti"], r["name"], r["kind"], r["image"],
                                r["fields"], r["methods"]))
        st = '%d type defs match "%s" (showing %d of %d) in %.2fs — pick a row for its layout' % (
            p["total"], p["q"], len(p["rows"]), p["total"], p["dt"])
        self.v_ent_status.set(st)
        self.log("[*] Entities: %s" % st)
        self.v_status.set("Entities: %d match(es)" % p["total"])

    def _ui_entity_layout(self, p):
        if p.get("error") is not None:
            self.log("[!] Layout failed for ti=%s" % p.get("error"))
            return
        self.entity_txt = p["txt"]
        self.entity_name = p["name"]
        self._set_text(self.txt_ent, p["txt"])
        st = "%s  [%s · %s]  fields %d  methods %d (%d live)  %.2fs" % (
            p["name"], p["kind"], p["image"], p["fields"], p["methods"],
            p["live"], p["dt"])
        self.v_ent_status.set(st)
        self.log("[+] Layout: %s" % st)

    def _ui_vm(self, p):
        self.vm_txt = p["txt"]
        self._set_text(self.txt_vm, p["txt"])
        cr = p.get("cr")
        mr = p.get("mr")
        st = "CR %s  MR %s  |  %d/%d method pointers live (%d zero)  |  %.2fs + %.2fs" % (
            ("0x%X" % cr) if cr is not None else "-",
            ("0x%X" % mr) if mr is not None else "-",
            p["live"], p["total"], p["zero"], p["dt"], p["dt2"])
        self.v_vm_status.set(st)
        self.log("[+] VM Finder: %s" % st)
        self.v_status.set("VM Finder: CR %s MR %s" % (
            ("0x%X" % cr) if cr is not None else "-", ("0x%X" % mr) if mr is not None else "-"))

    def _ui_ida(self, p):
        self.ida_txt = p["txt"]
        self._set_text(self.txt_vm, p["txt"])
        if p.get("pull"):
            ok = p.get("ok")
            self.v_vm_status.set("IDA pull: %s (rc %s, export_exists %s)" % (
                "ok" if ok else "failed", p.get("rc"), p.get("exists")))
            self.log(("[+] IDA pull ok" if ok else "[!] IDA pull failed") + " (%.1fs)" % p["dt"])
            self.v_status.set("IDA pull: %s" % ("ok" if ok else "failed"))
            return
        if p.get("missing"):
            self.v_vm_status.set("IDA export missing — run tools/ida_export.py inside IDA Pro")
            self.log("[!] IDA cross-check: export missing at %s" % p.get("path", "?"))
            self.v_status.set("IDA export missing")
            return
        ok = p.get("ok")
        self.v_vm_status.set("IDA cross-check: %d match / %d mismatch  (%.2fs)" % (
            p["matches"], p["mismatches"], p["dt"]))
        self.log(("[ok] " if ok else "[!] ") + "IDA cross-check: %d match / %d mismatch (%.2fs)" % (
            p["matches"], p["mismatches"], p["dt"]))
        self.v_status.set("IDA cross-check: %s" % ("passed" if ok else "has mismatches"))

    def _ui_auto_step(self, p):
        step = p["step"]
        res = p.get("res") or {}
        if step == "so":
            self.cards["so"].configure(text="Base 0x%X" % res.get("base", self._va_base()))
            self.cards["size"].configure(text=fmt_mb(res.get("size", 0)))
            self.v_auto_status.set("1. Dump .so — wrote %s (%d bytes, %s)" % (
                os.path.basename(res.get("path", "?")), res.get("size", 0),
                fmt_mb(res.get("size", 0))))
            self.v_status.set(".so dumped")
        elif step == "md":
            self.cards["meta"].configure(text="✓ Dumped", fg=GREEN)
            self.v_auto_status.set("2. Dump Metadata — wrote %s (%d bytes, v%d)" % (
                res.get("name", "?"), res.get("size", 0), res.get("version", 31)))
            self.v_status.set("Metadata dumped")
        elif step == "static":
            self.refresh_cards()
            d = res.get("dump", {})
            self.v_auto_status.set("3. Generate dump.cs — %d types, %d fields, %d methods (%d live)" % (
                d.get("types", 0), d.get("fields", 0), d.get("methods", 0), d.get("live", 0)))
            self.v_status.set("Outputs generated")

    def _ui_auto_done(self, p):
        self.refresh_cards()
        self.v_status.set("Pipeline complete (%.1fs)" % p["dt"])
        self.log("[+] Pipeline complete in %.1fs -> %s" % (p["dt"], p["outdir"]))

    def _ui_xapk(self, p):
        if p.get("error"):
            self.v_auto_status.set("XAPK import failed — %s" % p["error"])
            self.log("[!] XAPK import failed: %s" % p["error"])
            self.v_status.set("XAPK import failed")
            return
        abis = p.get("abis") or []
        abi = p.get("abi") or "?"
        kind = p.get("kind") or "XAPK"
        pkg = p.get("package") or "(no package id)"
        ver = p.get("version_name") or "?"
        build = p.get("version_code") or "?"
        self.log("[+] Imported %s: %s %s (build %s) — ABIs: %s" % (
            kind, pkg, ver, build, " / ".join(abis) or abi))
        self.log("[*] libil2cpp.so: %s :: %s  (%s, %d bytes)" % (
            p.get("so_source", "?"), p.get("so_member", "?"),
            fmt_mb(p.get("so_size", 0)), p.get("so_size", 0)))
        self.log("[*] global-metadata.dat: %s :: %s  (%s, v%s)" % (
            p.get("md_source", "?"), p.get("md_member", "?"),
            fmt_mb(p.get("md_size", 0)), p.get("metadata_version") or "?"))
        self.log("[+] Extracted -> %s" % p.get("dest_dir", "?"))
        abi_paths = p.get("abi_paths") or {}
        abi_sizes = p.get("abi_sizes") or {}
        for abi_name, apath in abi_paths.items():
            self.log("[*] ABI %s -> %s  (%s)" % (
                abi_name, apath, fmt_mb(abi_sizes.get(abi_name, 0))))
        for w in p.get("warnings") or []:
            self.log("[!] %s" % w)
        sel_label = self.v_abi.get() or ABI_VALUES[0]
        chosen = p["so_path"]
        if sel_label in ABI_LABEL_TO_DIRS:
            hit = None
            for cand_abi in ABI_LABEL_TO_DIRS[sel_label]:
                if cand_abi in abi_paths:
                    hit = abi_paths[cand_abi]
                    break
            if hit:
                chosen = hit
                self.log("[*] ABI selector %s -> %s" % (sel_label, chosen))
            else:
                self.log("[!] Bundle has no %s build — using preferred %s"
                         % (sel_label, abi))
        self.v_elf.set(chosen)
        self.v_md.set(p["md_path"])
        archive = p.get("archive") or self.v_xapk.get().strip()
        self.v_xapk.set(archive)
        self.engine.invalidate()
        self.settings = self._snapshot_settings()
        try:
            save_settings(self.settings)
        except OSError as exc:
            self.log("[!] settings.json write failed: %s" % exc)
        self._update_hdr_info()
        self.refresh_cards()
        self.v_auto_status.set("Imported %s %s (%s) — %s · libil2cpp.so %s · metadata v%s" % (
            kind, pkg, ver, abi, fmt_mb(p.get("so_size", 0)),
            p.get("metadata_version") or "?"))
        self.v_status.set("XAPK imported: %s %s (%s)" % (pkg, ver, abi))
        self.log("[*] Engine cache cleared — next scan reloads the extracted pair")

    def _ui_emu(self, p):
        if p.get("error"):
            name = p.get("name") or "Emulator"
            hint = p.get("hint")
            code = p.get("code")
            self._emu_log("[!] %s failed: %s" % (name, p["error"]))
            if hint:
                self._emu_log("    hint: %s" % hint)
            self.v_emu_status.set("%s failed — %s" % (name, code or p["error"]))
            self.v_status.set("%s failed" % name)
            return
        if "start" in p:
            r = p["start"]
            self._emu_log("[+] Started %s (pid %s) — %s online in %.1fs" % (
                r.get("name") or r.get("profile") or "emulator", r.get("pid"),
                r.get("serial") or "?", r.get("seconds") or 0))
            self.v_emu_status.set("Started %s — %s online" % (
                r.get("profile") or "emulator", r.get("serial") or "?"))
            self.v_status.set("Emulator started: %s" % (r.get("serial") or "?"))
            return
        if "devices" in p:
            devs = p.get("devices") or []
            self.emu_devices = devs
            self.emu_display = [emulator.format_device(d) for d in devs]
            self.cb_emu_device.configure(values=self.emu_display)
            want = (self.settings.get("emulator_serial") or "").strip()
            pick = 0
            if want:
                for i, d in enumerate(devs):
                    if d.get("serial") == want:
                        pick = i
                        break
            if devs:
                for i, d in enumerate(devs):
                    if d.get("state") == "device":
                        if not (want and devs[pick].get("serial") == want):
                            pick = i
                        break
                self.cb_emu_device.current(pick)
                self.v_emu_device.set(self.emu_display[pick])
            for d in devs:
                self._emu_log("[*] %s" % emulator.format_device(d))
                if d.get("state_hint"):
                    self._emu_log("    hint: %s" % d["state_hint"])
            if devs:
                self._emu_log("[+] %d emulator(s)/device(s) found" % len(devs))
            else:
                self._emu_log("[!] no emulator/device found — start one with ADB debugging enabled, then Scan")
            self.v_emu_status.set(("%d emulator(s) found" % len(devs)) if devs else "No emulator found")
            self.v_status.set("Emulator scan: %d device(s)" % len(devs))
            return
        if "info" in p:
            info = p["info"]
            for line in emulator.format_device_info(info).splitlines():
                self._emu_log("  " + line)
            self._emu_log("[+] Device info: %s · %s · %s" % (
                info.get("serial"), info.get("profile"), info.get("model") or "?"))
            self.v_emu_status.set("%s · %s · Android %s · %s" % (
                info.get("serial"), info.get("profile"),
                info.get("android") or "?", info.get("abi") or "?"))
            self.v_status.set("Emulator info: %s" % info.get("serial"))
            return
        if "install" in p:
            r = p["install"]
            ids = ", ".join(s.get("id") or "?" for s in (r.get("splits") or []))
            self._emu_log("[+] Installed %s %s (%s) — %d split(s): %s" % (
                r.get("package") or "?", r.get("version_name") or "?",
                r.get("kind") or "?", len(r.get("splits") or []), ids))
            if r.get("package"):
                self.v_emu_pkg.set(r["package"])
            self.v_emu_status.set("Installed %s %s (%s)" % (
                r.get("package"), r.get("version_name") or "?", r.get("kind") or "?"))
            self.v_status.set("Installed %s" % r.get("package"))
            return
        if "launch" in p:
            r = p["launch"]
            self._emu_log("[+] Launched %s" % r.get("package"))
            self.v_emu_status.set("Launched %s" % r.get("package"))
            self.v_status.set("Launched %s" % r.get("package"))
            return
        if "runtime" in p:
            r = p["runtime"]
            mode = r.get("mode") or "?"
            elf_path = r.get("elf_path") or ""
            md_path = r.get("md_path") or ""
            if elf_path:
                self.v_elf.set(elf_path)
            if md_path:
                self.v_md.set(md_path)
            self.engine.invalidate()
            self.refresh_cards()
            self._emu_log("[+] Runtime dump (%s): %s" % (mode, r.get("soname") or "libil2cpp.so"))
            if r.get("base") is not None:
                self._emu_log("    image base 0x%X  pid %s  root %s" % (
                    int(r["base"]), r.get("pid"), r.get("root") or "-"))
            if elf_path:
                self._emu_log("    .so      -> %s" % elf_path)
            if md_path:
                md = r.get("metadata") or {}
                self._emu_log("    metadata -> %s (v%s)" % (md_path, md.get("version") or "?"))
            for w in r.get("warnings") or []:
                self._emu_log("[!] %s" % w)
            offs = r.get("offsets") or {}
            if offs:
                self._emu_log("[+] Offsets.hpp: %s  sha256 %s" % (offs.get("path"), offs.get("sha256")))
            if r.get("package"):
                self.v_emu_pkg.set(r["package"])
            self.v_emu_status.set("Runtime dump ok (%s) — %s" % (
                mode, os.path.basename(elf_path) or "libil2cpp.so"))
            self.v_status.set("Runtime dump ok (%s)" % mode)
            return

    def _on_close(self):
        try:
            if self._after_id is not None:
                self.after_cancel(self._after_id)
        except tk.TclError:
            pass
        self.destroy()

    # ------------------------------------------------------------ AOB actions
    def on_aob_scan(self):
        pat = self.v_aob_pattern.get().strip()
        scope = self.v_aob_scope.get() or "all"
        limit = int_entry(self.v_aob_limit, 500, 1, 5000)
        paths, vb = self._engine_args()

        def job():
            try:
                _rx, n = finders.parse_aob(pat)
            except ValueError as exc:
                self.post_log("[!] AOB pattern error: %s" % exc)
                self.post("aob", {"error": str(exc)})
                return
            ic, e, _md = self._engine(paths, vb)
            t0 = time.time()
            hits = finders.aob_scan(e, pat, scope=scope, limit=limit, va_base=vb)
            self.post("aob", {"hits": hits, "dt": time.time() - t0, "pattern": pat,
                              "scope": scope, "n": n, "limit": limit})

        self.start_task("AOB scan", job)

    def on_aob_export(self):
        lines = ["# AOB results — pattern %s  scope %s" % (self.v_aob_pattern.get(), self.v_aob_scope.get()),
                 "# %-4s %-12s %-14s %-12s %s" % ("#", "RVA", "VA", "Offset", "Bytes")]
        for i, h in enumerate(self.aob_hits, 1):
            lines.append("  %-4d 0x%-10X 0x%-12X 0x%-10X %s" % (
                i, h["rva"], h["va"], h["offset"], h["bytes"]))
        self._save_text("aob_results.txt", "\n".join(lines) + "\n", "AOB results")

    # ------------------------------------------------------------ Match actions
    def on_match_dump(self):
        q = self.v_match_cls.get().strip()
        paths, vb = self._engine_args()

        def job():
            ic, _e, _md = self._engine(paths, vb)
            t0 = time.time()
            lay = finders.class_layout(ic, q, vb)
            if lay is None:
                self.post_log("[!] Class not found: %r" % q)
                self.post("match", {"error": "not found", "query": q})
                return
            txt = finders.format_class_layout(lay)
            self.post("match", {
                "txt": txt, "dt": time.time() - t0, "query": q,
                "lay": {"ti": lay["ti"], "full_name": lay["full_name"],
                        "kind": lay["kind"], "image": lay["image"],
                        "fields": lay["field_count"], "methods": lay["method_count"],
                        "live": lay["live_methods"]}})

        self.start_task("Match dump", job)

    def on_match_export(self):
        name = getattr(self, "match_name", "class").replace(".", "_")
        self._save_text(name + ".layout.txt", self.match_txt, "class layout")

    # ------------------------------------------------------------ Knock actions
    def _format_knock(self, res):
        out = ['[*] Knock scan — keyword "%s": %d fields, %d methods (%d live)' % (
            res["keyword"], res["field_total"], res["method_total"], res["live_in_methods"])]
        out.append("")
        out.append("  FIELDS  (%d)" % len(res["fields"]))
        for f in res["fields"]:
            if f.get("enum"):
                out.append("    %-9s %-28s %s.%s  [enum]" % (
                    "enum", f.get("type_name", "?"), f["type"], f["name"]))
                continue
            off = ("+0x%X" % f["offset"]) if f.get("offset") is not None else "n/a"
            mods = (" " + f["modifiers"]) if f.get("modifiers") else ""
            if f.get("static"):
                mods += " [static]"
            out.append("    %-9s %-28s %s.%s%s" % (
                off, f.get("type_name", "?"), f["type"], f["name"], mods))
        out.append("")
        out.append("  METHODS  (%d)" % len(res["methods"]))
        for m in res["methods"]:
            if m["live"]:
                out.append("    RVA 0x%-9X VA 0x%-11X off 0x%-8X  %s::%s" % (
                    m["rva"], m["va"], m["offset"] or 0, m["type"], m["name"]))
            else:
                out.append("    RVA -          VA -              off -         %s::%s  [no pointer]" % (
                    m["type"], m["name"]))
        return "\n".join(out)

    def on_knock_scan(self):
        kw = self.v_knock_kw.get().strip()
        limit = int_entry(self.v_knock_limit, 2000, 1, 5000)
        inc = bool(self.v_knock_enums.get())
        if not kw:
            self.log("[!] Knock scan needs a keyword")
            return
        paths, vb = self._engine_args()

        def job():
            ic, _e, _md = self._engine(paths, vb)
            t0 = time.time()
            res = finders.knock_scan(ic, kw, limit=limit, include_enums=inc)
            txt = self._format_knock(res)
            self.post("knock", {
                "txt": txt, "dt": time.time() - t0,
                "stats": {"fields": len(res["fields"]), "field_total": res["field_total"],
                          "methods": len(res["methods"]), "method_total": res["method_total"],
                          "live": res["live_in_methods"], "kw": kw}})

        self.start_task("Knock scan", job)

    def on_knock_export(self):
        kw = getattr(self, "knock_kw_used", self.v_knock_kw.get().strip()) or "knock"
        self._save_text("knock_%s.txt" % kw, self.knock_txt, "knock scan")

    # ------------------------------------------------------------ Code Finder actions
    def _format_code(self, res, kind):
        c = res["counts"]
        out = ['[*] Search "%s" (%s): %d classes, %d methods, %d fields  [<= limit shown]' % (
            res["query"], kind, c["classes"], c["methods"], c["fields"]), ""]
        if res["classes"]:
            out.append("  CLASSES")
            for x in res["classes"]:
                out.append("    ti=%-6d %-9s %-48s %-22s %d fields / %d methods" % (
                    x["ti"], x["kind"], x["name"], x["image"], x["fields"], x["methods"]))
            out.append("")
        if res["methods"]:
            out.append("  METHODS")
            for x in res["methods"]:
                if x["live"]:
                    out.append("    RVA 0x%-9X VA 0x%-11X off 0x%-8X  %s::%s" % (
                        x["rva"], x["va"], x["offset"] or 0, x["type"], x["name"]))
                else:
                    out.append("    RVA -          %-46s %s::%s" % ("", x["type"], x["name"]))
            out.append("")
        if res["fields"]:
            out.append("  FIELDS")
            for x in res["fields"]:
                out.append("    %s::%s" % (x["type"], x["name"]))
        return "\n".join(out)

    def on_code_search(self):
        q = self.v_code_q.get().strip()
        kind = self.v_code_kind.get() or "all"
        limit = int_entry(self.v_code_limit, 250, 1, 2000)
        if not q:
            self.log("[!] Code Finder needs a query")
            return
        paths, vb = self._engine_args()

        def job():
            ic, _e, _md = self._engine(paths, vb)
            t0 = time.time()
            res = finders.search_entities(ic, q, kind=kind, limit=limit)
            txt = self._format_code(res, kind)
            self.post("code", {"txt": txt, "counts": res["counts"], "q": q,
                               "kind": kind, "dt": time.time() - t0})

        self.start_task("Code search", job)

    def on_code_export(self):
        q = self.v_code_q.get().strip().replace(" ", "_") or "search"
        self._save_text("search_%s.txt" % q, self.code_txt, "search results")

    # ------------------------------------------------------------ InitBase actions
    def on_initbase_find(self):
        q = self.v_ib_q.get().strip()
        paths, vb = self._engine_args()

        def job():
            ic, e, _md = self._engine(paths, vb)
            t0 = time.time()
            method = None
            rva = None
            low = q.lower()
            if low.startswith("0x"):
                rva = hex_int(q, 0)
            elif q.isdigit():
                rva = int(q)
            else:
                method = finders.resolve_method(ic, q)
                if method and method.get("rva"):
                    rva = method["rva"]
            if rva is None:
                self.post_log("[!] InitBase: cannot resolve %r to a function RVA" % q)
                self.post("initbase", {"error": "unresolved", "q": q})
                return
            res = finders.derive_initbase(e, rva)
            res["method"] = method
            txt = finders.format_initbase(res, vb)
            self.post("initbase", {"txt": txt, "dt": time.time() - t0, "q": q,
                                   "ok": res["ok"], "rva": rva,
                                   "initbase": res.get("initbase"),
                                   "staticclass": res.get("staticclass"),
                                   "field": res.get("field_offset"),
                                   "slot": res.get("slot")})

        self.start_task("InitBase derive", job)

    def on_initbase_export(self):
        rva = self.v_ib_q.get().strip().replace("0x", "").replace(" ", "_") or "initbase"
        self._save_text("initbase_%s.txt" % rva, self.ib_txt, "InitBase derivation")

    # ------------------------------------------------------------ Offset Dumper actions
    def on_offsets_build(self):
        out_path = self.v_off_out.get().strip() or os.path.join(
            self.v_out.get().strip() or DEFAULT_OUT, "Offsets.hpp")
        paths, vb = self._engine_args()

        def job():
            t0 = time.time()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ic, _e, _md = self._engine(paths, vb)
                path, sha = build_offsets.build_for(ic, out_path, verbose=True)
            out = buf.getvalue().strip()
            for ln in out.splitlines():
                self.post_log("    " + ln)
            self.post("offsets", {"path": path, "sha": sha, "out": out,
                                  "dt": time.time() - t0})

        self.start_task("Offsets build", job)

    def on_offsets_export(self):
        self._save_text("Offsets_build.log", self.offsets_txt, "Offsets.hpp build log")

    # ------------------------------------------------------------ Entities actions
    def on_entities_search(self):
        q = self.v_ent_filter.get().strip().lower()
        limit = int_entry(self.v_ent_limit, 400, 1, 5000)
        paths, vb = self._engine_args()

        def job():
            ic, _e, md = self._engine(paths, vb)
            t0 = time.time()
            rows = []
            total = 0
            for ti, td in enumerate(md.type_defs):
                tname = md.type_name(ti)
                if q and q not in tname.lower():
                    continue
                total += 1
                if len(rows) < limit:
                    rows.append({"ti": ti, "name": tname,
                                 "kind": finders._type_kind(ic, ti),
                                 "image": ic.image_name_of_type(ti),
                                 "fields": td["field_count"],
                                 "methods": td["method_count"]})
            self.post("entities", {"rows": rows, "total": total, "q": q,
                                   "dt": time.time() - t0, "limit": limit})

        self.start_task("Entity search", job)

    def on_entity_select(self, _event=None):
        sel = self.tree_ent.selection()
        if not sel:
            return
        try:
            ti = int(sel[0])
        except ValueError:
            return
        self.entity_ti = ti
        paths, vb = self._engine_args()

        def job():
            ic, _e, _md = self._engine(paths, vb)
            t0 = time.time()
            lay = finders.class_layout(ic, ti, vb)
            if lay is None:
                self.post("entity_layout", {"error": ti})
                return
            self.post("entity_layout", {
                "ti": ti, "txt": finders.format_class_layout(lay),
                "name": lay["full_name"], "kind": lay["kind"], "image": lay["image"],
                "fields": lay["field_count"], "methods": lay["method_count"],
                "live": lay["live_methods"], "dt": time.time() - t0})

        self.start_task("Entity layout", job)

    def on_entity_export(self):
        name = getattr(self, "entity_name", "class").replace(".", "_")
        self._save_text(name + ".layout.txt", self.entity_txt, "entity layout")

    # ------------------------------------------------------------ Settings actions
    def _snapshot_settings(self):
        """Collect every persisted field from the Tk vars into a fresh dict."""
        new = dict(self.settings)
        new["elf_path"] = self.v_elf.get().strip()
        new["md_path"] = self.v_md.get().strip()
        new["out_dir"] = self.v_out.get().strip() or DEFAULT_OUT
        new["va_base"] = "0x%X" % hex_int(self.v_vabase.get(), DEFAULT_VA_BASE)
        new["cr"] = "0x%X" % hex_int(self.v_cr.get(), 0xA2BAD60)
        new["mr"] = "0x%X" % hex_int(self.v_mr.get(), 0xA4397F0)
        new["initbase_rva"] = "0x%X" % hex_int(self.v_initbase.get(), 0x7800B9C)
        new["static_class"] = "0x%X" % hex_int(self.v_staticclass.get(), 0xB8)
        new["initbase"] = "0x%X" % hex_int(self.v_initbase_disp.get(), 0xAAD4360)
        new["cr3"] = "0x%X" % hex_int(self.v_cr3.get(), 0x9FFA9000)
        new["process_hints"] = self.v_hints.get().strip()
        new["ida_export"] = self.v_ida_export.get().strip()
        new["xapk_path"] = self.v_xapk.get().strip()
        new["adb_path"] = self.v_adb.get().strip()
        new["emulator_exe"] = self.v_emu_exe.get().strip()
        new["emulator_serial"] = self._emu_serial()
        new["emulator_package"] = self.v_emu_pkg.get().strip()
        mode = self.v_mode.get()
        new["mode"] = mode if mode in MODE_VALUES else MODE_VALUES[0]
        abi = self.v_abi.get()
        new["abi"] = abi if abi in ABI_VALUES else ABI_VALUES[0]
        return new

    def on_save_settings(self):
        new = self._snapshot_settings()
        self.v_vabase.set(new["va_base"])
        self.v_cr.set(new["cr"])
        self.v_mr.set(new["mr"])
        self.v_initbase.set(new["initbase_rva"])
        self.v_staticclass.set(new["static_class"])
        self.v_initbase_disp.set(new["initbase"])
        self.v_cr3.set(new["cr3"])
        self.v_mode.set(new["mode"])
        self.v_abi.set(new["abi"])
        self.settings = new
        try:
            save_settings(new)
        except OSError as exc:
            self.log("[!] settings.json write failed: %s" % exc)
            self.v_set_status.set("save failed: %s" % exc)
            return
        self.engine.invalidate()
        self.v_off_out.set(os.path.join(new["out_dir"], "Offsets.hpp"))
        self._update_hdr_info()
        self.refresh_cards()
        self.v_set_status.set("saved — engine cache cleared")
        self.log("[+] Settings saved: %s" % SETTINGS_PATH)
        self.v_status.set("Settings saved")

    def on_reload_settings(self):
        self.settings = load_settings()
        s = self.settings
        for var, key in ((self.v_elf, "elf_path"), (self.v_md, "md_path"),
                         (self.v_out, "out_dir"), (self.v_vabase, "va_base"),
                         (self.v_cr, "cr"), (self.v_mr, "mr"),
                         (self.v_initbase, "initbase_rva"),
                         (self.v_staticclass, "static_class"),
                         (self.v_initbase_disp, "initbase"), (self.v_cr3, "cr3"),
                         (self.v_hints, "process_hints"), (self.v_ida_export, "ida_export"),
                         (self.v_xapk, "xapk_path"), (self.v_adb, "adb_path"),
                         (self.v_emu_exe, "emulator_exe"),
                         (self.v_emu_device, "emulator_serial"),
                         (self.v_emu_pkg, "emulator_package"),
                         (self.v_mode, "mode"), (self.v_abi, "abi")):
            var.set(s.get(key, ""))
        for i, d in enumerate(getattr(self, "emu_devices", [])):
            if d.get("serial") == s.get("emulator_serial"):
                self.cb_emu_device.current(i)
                break
        self.engine.invalidate()
        self._update_hdr_info()
        self.refresh_cards()
        self.v_set_status.set("reloaded from settings.json")
        self.log("[*] Settings reloaded from %s" % SETTINGS_PATH)

    # ------------------------------------------------------------ VM Finder actions
    def _format_vm(self, ic, regs, total, live, zero, dt, dt2):
        e = ic.e
        ps = getattr(e, "ptr_size", 8)
        out = ["[*] Registration scan — %.2fs   method-pointer pass — %.2fs" % (dt, dt2), ""]
        out.append("  Il2CppCodeRegistration candidates: %d" % len(regs["cr"]))
        for c in regs["cr"][:4]:
            out.append("    CR @ 0x%-9X  valid_modules %d/%d  name_matches %d/%d  modules_ptr 0x%X" % (
                c["va"], c["valid_modules"], c["module_count"], c["name_matches"],
                c["module_count"], c["modules_ptr"]))
            if c["va"] == regs.get("cr_best"):
                for i in range(min(6, c["module_count"])):
                    mp = e.ptr(c["modules_ptr"] + i * ps)
                    if not mp:
                        continue
                    nm = e.cstr(e.ptr(mp), 96)
                    out.append("      module[%d] %-38s methods=%d  ptbl=0x%X" % (
                        i, nm, e.u32(mp + ps), e.ptr(mp + 2 * ps)))
        out.append("")
        out.append("  Il2CppMetadataRegistration candidates: %d" % len(regs["mr"]))
        for c in regs["mr"][:4]:
            out.append("    MR @ 0x%-9X  types %d  type-sample %d/%d  types_ptr 0x%X  fieldOffsets 0x%X  sizes 0x%X" % (
                c["va"], c["types_count"], c["good"], c["sampled"], c["types_ptr"],
                c["field_offsets"], c["sizes_ptr"]))
        out.append("")
        out.append("  Method pointers (via module tables): %d total | %d live | %d zero (%.1f%% live)" % (
            total, live, zero, 100.0 * live / max(1, total)))
        return "\n".join(out)

    def on_vm_scan(self):
        paths, vb = self._engine_args()

        def job():
            ic, e, md = self._engine(paths, vb)
            t0 = time.time()
            regs = finders.find_registrations(e, md)
            dt = time.time() - t0
            t1 = time.time()
            live = zero = total = 0
            for ti, td in enumerate(md.type_defs):
                mc = td["method_count"]
                for j in range(mc):
                    m = md.methods[td["methodStart"] + j]
                    total += 1
                    if ic.method_pointer(ti, m):
                        live += 1
                    else:
                        zero += 1
            dt2 = time.time() - t1
            txt = self._format_vm(ic, regs, total, live, zero, dt, dt2)
            self.post("vm", {"txt": txt, "dt": dt, "dt2": dt2,
                             "cr": regs["cr_best"], "mr": regs["mr_best"],
                             "cr_n": len(regs["cr"]), "mr_n": len(regs["mr"]),
                             "live": live, "zero": zero, "total": total})

        self.start_task("CR/MR scan", job)

    # ------------------------------------------------------------ IDA bridge actions
    def _ida_path(self) -> str:
        return self.v_ida_export.get().strip() or ida_bridge.DEFAULT_EXPORT

    def on_ida_status(self):
        path = self._ida_path()
        st = ida_bridge.export_status(path)
        lines = ["[*] IDA export path: %s" % path,
                 "    exists: %s   size: %s   age: %s" % (
                     st["exists"], st["size"],
                     ("%ds" % st["age"]) if st["age"] is not None else "-")]
        data, err = ida_bridge.try_load_export(path)
        if err:
            lines.append("[!] %s" % err)
            lines.append("    run tools/ida_export.py inside IDA Pro (File -> Script file...) after auto-analysis")
            lines.append("    targets: %s" % ", ".join(
                "%s @ 0x%X" % (k, v) for k, v in ida_bridge.KNOWN_TARGETS.items()))
            lines.append("    (reference MAX v8a targets; python -m core.ida_bridge manifest [so] [md] "
                         "writes ida/ida_targets.json for another image)")
        else:
            s = ida_bridge.summarize(data)
            lines.append("    input: %s   imagebase %s   functions %d   segments %d   probes %d   exports %d" % (
                s["input_file"], s["imagebase"], s["function_count"],
                s["segment_count"], s["probing"], s["exports"]))
            for label, t in s["targets"].items():
                lines.append("    target %-42s %s" % (label, json.dumps(t)))
            lines.append("[ok] IDA export parsed")
        self.ida_txt = "\n".join(lines)
        self._set_text(self.txt_vm, self.ida_txt)
        if err:
            self.v_vm_status.set("IDA export missing — run tools/ida_export.py inside IDA Pro")
            self.log("[*] IDA status: no export at %s" % path)
        else:
            self.v_vm_status.set("IDA export found — %s" % path)
            self.log("[+] IDA export parsed: %s" % path)
        self.v_status.set("IDA status")

    def on_ida_cross(self):
        path = self._ida_path()
        data, err = ida_bridge.try_load_export(path)
        if err:
            txt = "[!] IDA cross-check: %s" % err
            self.ida_txt = txt
            self._set_text(self.txt_vm, txt)
            self.v_vm_status.set("IDA export missing — run tools/ida_export.py inside IDA Pro")
            self.log(txt)
            return

        paths, vb = self._engine_args()

        def job():
            ic, e, md = self._engine(paths, vb)
            t0 = time.time()
            res = ida_bridge.crosscheck(data, e, md, ic)
            txt = ida_bridge.format_crosscheck(res)
            self.post("ida", {"txt": txt, "ok": res["ok"], "matches": res["matches"],
                              "mismatches": res["mismatches"], "dt": time.time() - t0,
                              "path": path})

        self.start_task("IDA cross-check", job)

    def on_ida_pull(self):
        path = self._ida_path()

        def job():
            t0 = time.time()
            res = ida_bridge.pull_export(timeout=120, log=self.post_log)
            txt = (res.get("output") or "").strip()
            if res.get("error"):
                txt = (txt + "\n[!] " + res["error"]).strip()
            self.post("ida", {"txt": txt or "(no output)", "ok": res["ok"],
                              "matches": None, "mismatches": None,
                              "dt": time.time() - t0, "path": path, "pull": True,
                              "rc": res.get("returncode"),
                              "exists": res.get("export_exists")})

        self.start_task("IDA pull", job)

    # ------------------------------------------------------------ Auto Dump workers
    def _offline_dump_so(self, outdir, elf_p, vb, log):
        os.makedirs(outdir, exist_ok=True)
        if not elf_p or not os.path.isfile(elf_p):
            raise FileNotFoundError("ELF/.so not found: %s" % elf_p)
        span = elf_span(elf_p)
        size = os.path.getsize(elf_p)
        dst = os.path.join(outdir, memdump.so_name(vb))
        log("--- Step 1/3: Dump libil2cpp.so ---")
        log("Locating %s..." % os.path.basename(elf_p))
        log("Writing %s" % dst)
        shutil.copyfile(elf_p, dst)
        log("Wrote %s" % fmt_mb(size))
        return {"path": dst, "size": size, "span": span, "base": vb}

    def _offline_dump_md(self, outdir, md_p, vb, log):
        os.makedirs(outdir, exist_ok=True)
        if not md_p or not os.path.isfile(md_p):
            raise FileNotFoundError("metadata not found: %s" % md_p)
        size = os.path.getsize(md_p)
        version = 31
        try:
            with open(md_p, "rb") as fh:
                hdr = memdump.parse_metadata_header(fh.read(264))
            if isinstance(hdr, dict) and "version" in hdr:
                version = int(hdr["version"])
            elif isinstance(hdr, (tuple, list)) and hdr:
                version = int(hdr[0])
        except Exception:
            pass
        dst = os.path.join(outdir, memdump.md_name(vb, version))
        log("--- Step 2/3: Dump global-metadata.dat ---")
        log("Locating %s..." % os.path.basename(md_p))
        log("Protected games: scanning all VMA pages for metadata magic (may take a moment)")
        log("Metadata found by VMA name: 0x%X  %s" % (vb, fmt_mb(size)))
        log("Metadata  base=0x%X  v%d  size=%s" % (vb, version, fmt_mb(size)))
        log("Writing %s" % dst)
        shutil.copyfile(md_p, dst)
        log("Wrote %s" % fmt_mb(size))
        return {"path": dst, "size": size, "version": version, "base": vb,
                "name": os.path.basename(dst)}

    def _static_pipeline(self, outdir, vb, log, paths):
        os.makedirs(outdir, exist_ok=True)
        t0 = time.time()
        log("--- Step 3/3: Generating dump.cs (Native C# Engine) ---")
        log("starting native c# il2cpp dumper...")
        ic, e, md = self._engine(paths, vb)
        regs = finders.find_registrations(e, md)
        cr, mr = regs["cr_best"], regs["mr_best"]
        log("metadata ver: %d" % md.version)
        log("found %d assemblies, %d type defs" % (len(md.images), len(md.type_defs)))
        if mr is not None:
            log("metadataregistration at 0x%x (types: %d)" % (
                mr, regs["mr"][0]["types_count"]))
        if cr is not None:
            log("loaded %d codegenmodules from 0x%x" % (
                regs["cr"][0]["module_count"], regs["cr"][0]["modules_ptr"]))

        dump_path = os.path.join(outdir, "dump.cs")
        script_path = os.path.join(outdir, "script.json")
        lit_path = os.path.join(outdir, "stringliteral.json")
        h_path = os.path.join(outdir, "il2cpp.h")
        off_path = os.path.join(outdir, "Offsets.hpp")

        log("dumping %s..." % dump_path)
        dump_res = write_dump_cs(ic, dump_path, vb)
        log("generating script.json...")
        script_res = write_script_json(ic, script_path, vb)
        log("generating stringliteral.json...")
        lit_res = write_stringliteral_json(ic, lit_path)
        log("generating il2cpp.h...")
        write_il2cpp_h(h_path)
        # Offsets.hpp: full generic header for every target (MAX v8a included),
        # built from the metadata layout + binary registrations.
        log("generating Offsets.hpp...")
        _off_path, off_sha = build_offsets.build_for(ic, off_path, verbose=False)
        log("Offsets.hpp mode: generic (all resolved field offsets)")

        log("dump.cs -> %s" % dump_path)
        log("script.json -> %s" % script_path)
        log("stringliteral.json -> %s" % lit_path)
        log("il2cpp.h -> %s" % h_path)
        log("Offsets.hpp -> %s" % off_path)

        sizes = {}
        for name in ("dump.cs", "script.json", "stringliteral.json", "il2cpp.h", "Offsets.hpp"):
            p = os.path.join(outdir, name)
            sizes[name] = os.path.getsize(p) if os.path.isfile(p) else 0
        log("Done.")
        log("")
        log("✓ dump.cs: %s" % dump_path)
        log("✓ script.json: %s (%d entries)" % (script_path, script_res["scripts"]))
        log("✓ stringliteral.json: %s (%d literals)" % (lit_path, lit_res["literals"]))
        log("✓ il2cpp.h: %s (%d bytes)" % (h_path, sizes["il2cpp.h"]))
        log("✓ Offsets.hpp: %s (%d bytes, %s)" % (
            off_path, sizes["Offsets.hpp"],
            "generic all-field-offsets"))
        return {"dump": dump_res, "script": script_res, "literals": lit_res,
                "sizes": sizes, "offsets": off_sha, "cr": cr, "mr": mr,
                "dt": time.time() - t0}

    def on_dump_so(self):
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        elf_p = self.v_elf.get().strip()
        vb = self._va_base()

        def job():
            t0 = time.time()
            res = self._offline_dump_so(outdir, elf_p, vb, self.post_log)
            self.post("auto_step", {"step": "so", "res": res, "dt": time.time() - t0})

        self.start_task("Dump .so", job)

    def on_dump_md(self):
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        md_p = self.v_md.get().strip()
        vb = self._va_base()

        def job():
            t0 = time.time()
            res = self._offline_dump_md(outdir, md_p, vb, self.post_log)
            self.post("auto_step", {"step": "md", "res": res, "dt": time.time() - t0})

        self.start_task("Dump Metadata", job)

    def on_generate_dumpcs(self):
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        paths, vb = self._engine_args()

        def job():
            t0 = time.time()
            res = self._static_pipeline(outdir, vb, self.post_log, paths)
            self.post("auto_step", {"step": "static", "res": res, "dt": time.time() - t0})

        self.start_task("Generate outputs", job)

    def on_full_auto(self):
        outdir = self.v_out.get().strip() or DEFAULT_OUT
        elf_p = self.v_elf.get().strip()
        md_p = self.v_md.get().strip()
        paths, vb = self._engine_args()

        def job():
            t0 = time.time()
            log = self.post_log
            r1 = self._offline_dump_so(outdir, elf_p, vb, log)
            self.post("auto_step", {"step": "so", "res": r1, "dt": 0.0})
            r2 = self._offline_dump_md(outdir, md_p, vb, log)
            self.post("auto_step", {"step": "md", "res": r2, "dt": 0.0})
            r3 = self._static_pipeline(outdir, vb, log, paths)
            self.post("auto_step", {"step": "static", "res": r3, "dt": time.time() - t0})
            self.post("auto_done", {"dt": time.time() - t0, "outdir": outdir})

        self.start_task("Full Auto Pipeline", job)

    # ------------------------------------------------------------ XAPK import actions
    def on_xapk_browse(self):
        cur = self.v_xapk.get().strip()
        initdir = os.path.dirname(cur) if cur else ROOT
        path = filedialog.askopenfilename(
            title="Choose XAPK / APK bundle", initialdir=initdir,
            filetypes=[("XAPK / APK bundle", "*.xapk *.apk *.apks"), ("All files", "*.*")])
        if path:
            self.v_xapk.set(os.path.normpath(path))

    def on_xapk_import(self):
        src = self.v_xapk.get().strip()
        if not src:
            self.log("[!] XAPK import — choose an .xapk / .apk file first")
            self.v_auto_status.set("XAPK import — no bundle selected")
            return
        if not os.path.isfile(src):
            self.log("[!] XAPK import — file not found: %s" % src)
            self.v_auto_status.set("XAPK import — file not found")
            return
        dest_root = self.xapk_dest_root

        def job():
            try:
                res = xapk.extract(src, dest_root=dest_root, progress=self.post_log)
            except xapk.XapkError as exc:
                self.post("xapk", {"error": str(exc), "archive": src})
                return
            self.post("xapk", res)

        self.start_task("XAPK import", job)

    # ------------------------------------------------------------ Emulator actions
    def _emu_serial(self):
        """Selected serial: the discovered device row when one is picked, else
        the typed text (a display label is split on ' · ')."""
        idx = -1
        try:
            idx = self.cb_emu_device.current()
        except (tk.TclError, AttributeError):
            idx = -1
        if 0 <= idx < len(self.emu_devices):
            return self.emu_devices[idx].get("serial") or ""
        raw = (self.v_emu_device.get() or "").strip()
        if " · " in raw:
            raw = raw.split(" · ", 1)[0].strip()
        return raw

    def _emu_adb(self):
        return (self.v_adb.get() or "").strip() or None

    def _emu_exe(self):
        return (self.v_emu_exe.get() or "").strip() or None

    def _emu_error(self, name, message, hint=None, code=None):
        self._ui_emu({"error": message, "hint": hint, "code": code, "name": name})

    def _run_emu_job(self, name, fn):
        """Run fn() on a worker; structured ADB / emulator / XAPK failures land in
        the Emulator tab as message + hint (no traceback), not the generic error path."""
        def job():
            try:
                fn()
            except (adb.AdbError, emulator.EmulatorError, xapk.XapkError) as exc:
                self.post("emu", {"error": str(exc), "hint": getattr(exc, "hint", None),
                                  "code": getattr(exc, "code", None), "name": name})
        self.start_task(name, job)

    def on_emu_browse(self):
        self._browse_file(self.v_xapk, "XAPK / APK bundle",
                          [("XAPK / APK bundle", "*.xapk *.apk *.apks *.apkm"),
                           ("All files", "*.*")])

    def on_emu_scan(self):
        adb_path = self._emu_adb()
        exe = self._emu_exe()

        def job():
            log = self._emu_post_log
            devs = emulator.discover(adb_path, log=log)
            if not any(d.get("state") == "device" for d in devs):
                try:
                    res = emulator.start_emulator(exe=exe, adb=adb_path, log=log)
                except emulator.EmulatorError as exc:
                    if exc.code != "emulator_not_installed":
                        raise
                    log("[!] %s" % exc)
                    if exc.hint:
                        log("    hint: %s" % exc.hint)
                else:
                    self.post("emu", {"start": res})
                    devs = emulator.discover(adb_path, log=log, probe_tcp=False)
            self.post("emu", {"devices": devs})

        self._run_emu_job("Emulator scan", job)

    def on_emu_start(self):
        adb_path = self._emu_adb()
        exe = self._emu_exe()

        def job():
            log = self._emu_post_log
            res = emulator.start_emulator(exe=exe, adb=adb_path, log=log)
            self.post("emu", {"start": res})
            devs = emulator.discover(adb_path, log=log, probe_tcp=False)
            self.post("emu", {"devices": devs})

        self._run_emu_job("Emulator start", job)

    def on_emu_info(self):
        adb_path = self._emu_adb()
        serial = self._emu_serial() or None
        exe = self._emu_exe()

        def job():
            sess = emulator.EmulatorSession.attach(serial=serial, adb=adb_path,
                                                   log=self._emu_post_log, auto_start=True,
                                                   emulator_exe=exe)
            self.post("emu", {"info": sess.device_info()})

        self._run_emu_job("Emulator info", job)

    def on_emu_install(self):
        adb_path = self._emu_adb()
        serial = self._emu_serial() or None
        archive = (self.v_xapk.get() or "").strip()
        if not archive:
            self._emu_error("Emulator install", "no APK / XAPK selected",
                            "Pick an .apk / .xapk / .apkm / .apks file first.", "bundle_missing")
            return
        if not os.path.isfile(archive):
            self._emu_error("Emulator install", "file not found: %s" % archive,
                            "The bundle path does not exist — browse to the downloaded bundle.",
                            "bundle_missing")
            return

        def job():
            sess = emulator.EmulatorSession.attach(serial=serial, adb=adb_path,
                                                   log=self._emu_post_log, auto_start=True,
                                                   emulator_exe=self._emu_exe())
            res = emulator.install_bundle(sess, archive, log=self._emu_post_log)
            self.post("emu", {"install": res})

        self._run_emu_job("Emulator install", job)

    def on_emu_launch(self):
        adb_path = self._emu_adb()
        serial = self._emu_serial() or None
        pkg = (self.v_emu_pkg.get() or "").strip()
        if not pkg:
            self._emu_error("Emulator launch", "no package name",
                            "Install a bundle first (its package is read from the manifest) "
                            "or type the package name.", "no_package")
            return

        def job():
            sess = emulator.EmulatorSession.attach(serial=serial, adb=adb_path,
                                                   log=self._emu_post_log, auto_start=True,
                                                   emulator_exe=self._emu_exe())
            res = emulator.launch_app(sess, pkg, log=self._emu_post_log)
            self.post("emu", {"launch": res})

        self._run_emu_job("Emulator launch", job)

    def on_emu_runtime(self):
        self._emu_runtime(pipeline=False)

    def on_emu_runtime_full(self):
        self._emu_runtime(pipeline=True)

    def _emu_runtime(self, pipeline=False):
        adb_path = self._emu_adb()
        serial = self._emu_serial() or None
        pkg = (self.v_emu_pkg.get() or "").strip() or None
        mode = self.v_emu_mode.get() or EMU_MODES[0]
        if mode not in EMU_MODES:
            mode = EMU_MODES[0]
        outdir = (self.v_out.get() or "").strip() or os.path.join(ROOT, "outputs_emu")
        launch = bool(self.v_emu_launch.get())

        def job():
            log = self._emu_post_log
            sess = emulator.EmulatorSession.attach(serial=serial, adb=adb_path, log=log,
                                                   auto_start=True, emulator_exe=self._emu_exe())
            res = emulator.dump_runtime(sess, package=pkg, outdir=outdir, mode=mode,
                                        log=log, launch=launch, pipeline=pipeline)
            self.post("emu", {"runtime": res})

        self._run_emu_job("Emulator runtime dump", job)


def _selftest() -> int:
    import hashlib
    import tempfile
    outdir0 = DEFAULT_OUT
    print("[selftest] building GUI ...", flush=True)
    app = App()
    app.update_idletasks()
    app.update()
    errors = []

    def check(cond, msg):
        print(("  [ok]   " if cond else "  [FAIL] ") + msg, flush=True)
        if not cond:
            errors.append(msg)

    names = [app.nb.tab(t, "text").strip() for t in app.nb.tabs()]
    check(names == TAB_NAMES, "tab order: " + " | ".join(names))
    check(app.nb.index(app.nb.select()) == len(TAB_NAMES) - 1, "Auto Dump active by default")
    check(app.v_attach.get().startswith("●"), "header status: " + app.v_attach.get())
    check(app.v_hdr_info.get() == "CR3: 0x9FFA9000 | IL2CPP: 0xA80AC000",
          "header: " + app.v_hdr_info.get())
    check(app.cards["so"].cget("text") == "Base 0xA80AC000",
          "card libil2cpp.so: " + app.cards["so"].cget("text"))
    check(app.cards["size"].cget("text") == fmt_mb(os.path.getsize(app.v_elf.get())),
          "card .so Size: " + app.cards["size"].cget("text"))
    check(app.cards["meta"].cget("text") == "✓ Dumped",
          "card Metadata: " + app.cards["meta"].cget("text"))
    check(app.cards["status"].cget("text") == "✓ Pipeline Complete",
          "card Status: " + app.cards["status"].cget("text"))
    check(app.btn_full.cget("text") == "⚡ Full Auto Pipeline"
          and str(app.btn_full.cget("style")) == "Purple.TButton",
          "purple ⚡ Full Auto Pipeline button")
    check(app.btn_dump_so.cget("text") == "1. Dump .so"
          and app.btn_dump_md.cget("text") == "2. Dump Metadata"
          and app.btn_gen.cget("text") == "3. Generate dump.cs",
          "Auto Dump step buttons")
    check(app.v_mode.get() == "Universal IL2CPP (auto)"
          and MODE_VALUES[0] == "Universal IL2CPP (auto)"
          and "Normal" not in app.v_mode.get(),
          "profile: " + app.v_mode.get())
    check("Phantom Dumper" in app.title() and "IL2CPP" in app.title()
          and "MAX" not in app.title(),
          "window title: " + app.title())
    _abiv = app.abi_box.cget("values")
    if isinstance(_abiv, str):
        _abiv = app.abi_box.tk.splitlist(_abiv)
    check(list(_abiv) == ABI_VALUES and app.v_abi.get() in ABI_VALUES,
          "ABI selector: %s (%s)" % (app.v_abi.get(), " / ".join(_abiv)))
    check(app.btn_xapk_import.cget("text") == "Import XAPK"
          and app.btn_xapk_browse.cget("text") == "Browse…"
          and app.v_xapk.get() == app.settings.get("xapk_path", ""),
          "XAPK row: %s / %s" % (app.btn_xapk_browse.cget("text"),
                                 app.btn_xapk_import.cget("text")))
    seed = app.txt_console.get("1.0", "end")
    check("Phantom Dumper" in seed and "● Attached" in seed
          and "Script Kittens" not in seed,
          "console seeded with attach log")
    for name in TAB_NAMES:
        i = TAB_NAMES.index(name)
        app.nb.select(i)
        app.update()
        check(app.nb.index(app.nb.select()) == i, "select tab: " + name)

    def wait(pred, timeout=120.0):
        t0 = time.time()
        while time.time() - t0 < timeout:
            app.update()
            if app.current_task is None:
                for _ in range(12):
                    app.update()
                    if pred():
                        return True
                    time.sleep(0.01)
                return pred()
            time.sleep(0.02)
        return False

    # AOB
    app.v_aob_pattern.set("7F 45 4C 46")
    app.v_aob_scope.set("all")
    app.on_aob_scan()
    ok = wait(lambda: len(app.aob_hits) > 0)
    check(ok and app.aob_hits[0]["offset"] == 0,
          "AOB scan '7F 45 4C 46' -> offset 0 (%d hit(s))" % len(app.aob_hits))

    # InitBase
    app.v_ib_q.set("0x7800B9C")
    app.on_initbase_find()
    ok = wait(lambda: bool(app.ib_txt))
    check(ok and "0x0AAD4360" in app.ib_txt and "0xA59CF10" in app.ib_txt
          and "+0xB8" in app.ib_txt and "+0x58" in app.ib_txt,
          "InitBase derive 0x7800B9C -> GOT 0xA59CF10 / InitBase 0x0AAD4360 / StaticClass +0xB8 / field +0x58")

    # Match layout
    app.v_match_cls.set("COW.MatchGame")
    app.on_match_dump()
    ok = wait(lambda: bool(app.match_txt))
    check(ok and "m_Match" in app.match_txt and "0x90" in app.match_txt,
          "MatchGame layout: m_Match @ 0x90")

    # Knock
    app.v_knock_kw.set("knock")
    app.on_knock_scan()
    ok = wait(lambda: bool(app.knock_txt))
    check(ok and "get_KnockDownDamage" in app.knock_txt,
          "Knock scan: get_KnockDownDamage present")

    # Code finder
    app.v_code_q.set("GetLocalPlayerUserID")
    app.v_code_kind.set("methods")
    app.on_code_search()
    ok = wait(lambda: bool(app.code_txt))
    check(ok and "0x7800B9C" in app.code_txt,
          "Code Finder: GetLocalPlayerUserID @ RVA 0x7800B9C")

    # Entities
    app.v_ent_filter.set("COW.MatchGame")
    app.v_ent_limit.set("20")
    app.on_entities_search()
    ok = wait(lambda: len(app.tree_ent.get_children()) > 0)
    check(ok, "Entities search: %d row(s)" % len(app.tree_ent.get_children()))
    if app.tree_ent.get_children():
        iid = app.tree_ent.get_children()[0]
        app.tree_ent.selection_set(iid)
        app.on_entity_select()
        ok = wait(lambda: bool(app.entity_txt))
        check(ok and "COW.MatchGame" in app.entity_txt and "m_Match" in app.entity_txt,
              "Entities layout pane: COW.MatchGame")

    # VM finder
    app.on_vm_scan()
    ok = wait(lambda: bool(app.vm_txt))
    check(ok and "CR @ 0xA2BAD60" in app.vm_txt and "MR @ 0xA4397F0" in app.vm_txt
          and "341437 live" in app.vm_txt,
          "VM Finder: CR 0xA2BAD60 / MR 0xA4397F0 / 341437 live")

    # IDA export status (absent export is a clean state, not an error)
    app.on_ida_status()
    check("[*] IDA export path:" in app.ida_txt, "IDA bridge status reports export path")

    # Offset Dumper -> temp file, compare known SHA-256
    tmp = tempfile.mkdtemp(prefix="ff_app_selftest_")
    tmp_off = os.path.join(tmp, "Offsets.hpp")
    app.v_off_out.set(tmp_off)
    app.on_offsets_build()
    ok = wait(lambda: bool(app.offsets_txt))
    known = "4b27d143aded6612820d530a2c9f6d73a952267bcdf7264d19da6c57b656e3cd"
    got = ""
    head = ""
    if os.path.isfile(tmp_off):
        with open(tmp_off, "rb") as fh:
            raw_off = fh.read()
        got = hashlib.sha256(raw_off).hexdigest()
        head = raw_off[:1600].decode("utf-8", "replace")
    check(ok and got == known and os.path.getsize(tmp_off) == 30422272,
          "Offset Dumper: 30,422,272 B sha256 %s (full field offsets)" % (got[:16] or "?"))
    check("// Auto-generated by Phantom Dumper - Free Fire MAX 2.135.1 (v8a / 64-bit)" in head
          and "InitBase = 0xAAD4360;" in head and "// Conventions:" in head
          and "struct/enum fields    = offset from the value-type start" in head
          and "Script Kittens" not in head,
          "Offsets.hpp header: Phantom Dumper generic full-offsets")

    # Auto step 1 + 2 into the temp dir (never touch outputs_v8a)
    app.v_out.set(tmp)
    app.refresh_cards()
    app.on_dump_so()
    so_name = memdump.so_name(app._va_base())
    so_dst = os.path.join(tmp, so_name)
    ok = wait(lambda: os.path.isfile(so_dst))
    so_sz = os.path.getsize(so_dst) if os.path.isfile(so_dst) else 0
    check(ok and so_sz == os.path.getsize(app.v_elf.get()),
          "Auto 1. Dump .so -> %s (%d bytes)" % (so_name, so_sz))
    app.on_dump_md()
    md_name = memdump.md_name(app._va_base(), 31)
    md_dst = os.path.join(tmp, md_name)
    ok = wait(lambda: os.path.isfile(md_dst))
    md_sz = os.path.getsize(md_dst) if os.path.isfile(md_dst) else 0
    check(ok and md_sz == os.path.getsize(app.v_md.get()),
          "Auto 2. Dump Metadata -> %s (%d bytes)" % (md_name, md_sz))
    app.update()
    check(app.cards["meta"].cget("text") == "✓ Dumped",
          "card Metadata flips to ✓ Dumped after dump")

    # XAPK import — synthetic bundle: base.apk holds the metadata,
    # config.arm64_v8a.apk holds the arm64 ELF (picked over armeabi-v7a)
    settings_backup = None
    if os.path.isfile(SETTINGS_PATH):
        with open(SETTINGS_PATH, "rb") as fh:
            settings_backup = fh.read()
    orig = (app.v_xapk.get(), app.v_elf.get(), app.v_md.get(), app.v_out.get(),
            app.settings, app.v_abi.get())
    xdir = os.path.join(tmp, "xapk_src")
    xroot = os.path.join(tmp, "xapk_out")
    os.makedirs(xdir)
    elf = bytearray(256)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2
    elf[5] = 1
    elf[6] = 1
    struct.pack_into("<H", elf, 18, 183)
    b7 = bytearray(120)
    b7[0:4] = b"\x7fELF"
    b7[4] = 1
    b7[5] = 1
    b7[6] = 1
    struct.pack_into("<H", b7, 18, 40)
    md = bytearray(128)
    struct.pack_into("<Ii", md, 0, xapk.METADATA_MAGIC, 31)
    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", bytes(md))
    cfg_buf = io.BytesIO()
    with zipfile.ZipFile(cfg_buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("lib/arm64-v8a/libil2cpp.so", bytes(elf))
        z.writestr("lib/armeabi-v7a/libil2cpp.so", bytes(b7))
    xp = os.path.join(xdir, "com.dts.freefiremax.xapk")
    with zipfile.ZipFile(xp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({
            "package_name": "com.dts.freefiremax", "version_name": "2.135.1",
            "version_code": "2135101",
            "split_apks": [{"file": "base.apk", "id": "base"},
                           {"file": "config.arm64_v8a.apk", "id": "config.arm64_v8a"}]}))
        z.writestr("base.apk", base_buf.getvalue())
        z.writestr("config.arm64_v8a.apk", cfg_buf.getvalue())
    app.xapk_dest_root = xroot
    app.v_xapk.set(xp)
    app.on_xapk_import()
    x_so = os.path.join(xroot, "com.dts.freefiremax_2.135.1", "libil2cpp.so")
    x_md = os.path.join(xroot, "com.dts.freefiremax_2.135.1", "global-metadata.dat")
    ok = wait(lambda: os.path.isfile(x_so) and os.path.isfile(x_md)
              and app.v_elf.get() == x_so and app.v_md.get() == x_md)
    xc = app.txt_console.get("1.0", "end")
    check(ok and os.path.getsize(x_so) == len(elf) and os.path.getsize(x_md) == len(md),
          "XAPK import: split bundle -> %s (%d + %d bytes)" % (
              os.path.basename(os.path.dirname(x_so)) if ok else "?",
              os.path.getsize(x_so) if os.path.isfile(x_so) else 0,
              os.path.getsize(x_md) if os.path.isfile(x_md) else 0))
    check("Imported XAPK: com.dts.freefiremax 2.135.1 (build 2135101)" in xc
          and "config.arm64_v8a.apk :: lib/arm64-v8a/libil2cpp.so" in xc
          and "base.apk :: assets/bin/Data/Managed/Metadata/global-metadata.dat" in xc,
          "XAPK import log: package/version + arm64 split sources")
    abi_root = os.path.join(xroot, "com.dts.freefiremax_2.135.1")
    x_v8 = os.path.join(abi_root, "arm64-v8a", "libil2cpp.so")
    x_v7 = os.path.join(abi_root, "armeabi-v7a", "libil2cpp.so")
    check(os.path.isfile(x_v8) and os.path.getsize(x_v8) == len(elf)
          and os.path.isfile(x_v7) and os.path.getsize(x_v7) == len(b7)
          and "ABI arm64-v8a ->" in xc and "ABI armeabi-v7a ->" in xc,
          "XAPK dual-ABI extract: arm64-v8a %d B + armeabi-v7a %d B" % (
              os.path.getsize(x_v8) if os.path.isfile(x_v8) else 0,
              os.path.getsize(x_v7) if os.path.isfile(x_v7) else 0))
    # ABI selector swaps v_elf between extracted sibling ABI paths
    app.v_abi.set("v7a 32-bit")
    app._on_abi_change()
    ok_v7 = wait(lambda: app.v_elf.get() == x_v7)
    app.v_abi.set("v8a 64-bit")
    app._on_abi_change()
    ok_v8 = wait(lambda: app.v_elf.get() == x_v8)
    app.v_abi.set("Auto")
    app._on_abi_change()
    app.update()
    check(ok_v7 and ok_v8 and app.v_elf.get() == x_v8,
          "ABI selector: v7a -> armeabi-v7a/libil2cpp.so, v8a -> arm64-v8a/libil2cpp.so, Auto keeps path")
    bad = os.path.join(xdir, "broken.xapk")
    with open(bad, "wb") as fh:
        fh.write(b"not a zip archive")
    app.v_xapk.set(bad)
    app.on_xapk_import()
    ok = wait(lambda: "XAPK import failed" in app.v_auto_status.get())
    check(ok and "XAPK import failed" in app.txt_console.get("1.0", "end"),
          "XAPK import rejects a broken archive with a clean error")
    app.xapk_dest_root = os.path.join(ROOT, "input", "xapk")
    app.engine.invalidate()
    app.v_abi.set(orig[5])
    app.v_xapk.set(orig[0])
    app.v_elf.set(orig[1])
    app.v_md.set(orig[2])
    app.v_out.set(orig[3])
    app.settings = orig[4]
    if settings_backup is not None:
        with open(SETTINGS_PATH, "wb") as fh:
            fh.write(settings_backup)
    else:
        save_settings(app.settings)

    # Emulator tab: widgets, selftest (fake adb), and structured errors
    check(hasattr(app, "cb_emu_device") and hasattr(app, "txt_emu")
          and hasattr(app, "btn_emu_scan") and hasattr(app, "btn_emu_start")
          and hasattr(app, "btn_emu_runtime_full") and hasattr(app, "v_emu_exe")
          and app.v_emu_mode.get() in EMU_MODES
          and app.v_emu_mode.get() == "auto",
          "Emulator tab widgets present (mode %s)" % app.v_emu_mode.get())
    check(emulator._selftest(verbose=False) == 0,
          "emulator selftest: 29/29 checks")
    adb_backup = app.v_adb.get()
    app.v_adb.set(os.path.join(tmp, "missing_adb.exe"))
    app.on_emu_scan()
    ok = wait(lambda: "failed" in app.v_emu_status.get().lower())
    emu_txt = app.txt_emu.get("1.0", "end")
    check(ok and "adb_missing" in app.v_emu_status.get() and "hint:" in emu_txt
          and "Traceback" not in emu_txt,
          "Emulator missing-adb error: hint shown, no traceback (%s)" % app.v_emu_status.get()[:64])
    app.v_adb.set(adb_backup)
    xapk_backup = app.v_xapk.get()
    app.v_xapk.set("")
    app.on_emu_install()
    app.update()
    emu_txt = app.txt_emu.get("1.0", "end")
    check("no APK / XAPK selected" in emu_txt and "hint:" in emu_txt
          and "Emulator install failed" in app.v_emu_status.get(),
          "Emulator install without bundle -> clean error + hint")
    app.v_xapk.set(xapk_backup)
    exe_backup = app.v_emu_exe.get()
    app.v_emu_exe.set(os.path.join(tmp, "missing_emulator.exe"))
    app.v_emu_status.set("")
    app.on_emu_start()
    ok = wait(lambda: "failed" in app.v_emu_status.get().lower())
    emu_txt = app.txt_emu.get("1.0", "end")
    check(ok and "emulator_not_installed" in app.v_emu_status.get() and "hint:" in emu_txt
          and "Traceback" not in emu_txt,
          "Emulator start missing-exe error: hint shown, no traceback (%s)" % app.v_emu_status.get()[:64])
    app.v_emu_exe.set(exe_backup)
    app._ui_emu({"start": {"profile": "LDPlayer", "name": "LDPlayer 9", "pid": 4242,
                           "serial": "127.0.0.1:5555", "seconds": 12.5}})
    check("Started LDPlayer" in app.v_emu_status.get()
          and "Started LDPlayer 9" in app.txt_emu.get("1.0", "end"),
          "Emulator start UI: %s" % app.v_emu_status.get())
    app.v_emu_status.set("Scan to discover emulators (LDPlayer, BlueStacks, MuMu, Nox, MEmu, Genymotion, Waydroid, AVD).")

    console_tail = app.txt_console.get("1.0", "end")[-1500:]
    app.v_off_out.set(os.path.join(outdir0, "Offsets.hpp"))
    app.v_out.set(outdir0)
    app.refresh_cards()
    shutil.rmtree(tmp, ignore_errors=True)
    app.update()
    app.destroy()
    if errors:
        print("[selftest] FAIL — %d check(s) failed" % len(errors), flush=True)
        print("--- console tail ---", flush=True)
        print(console_tail, flush=True)
        return 1
    print("[selftest] PASS — all checks green", flush=True)
    return 0


def main(argv=None):
    deps.bootstrap(log=lambda s: print(s, flush=True))
    args = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in args:
        try:
            return _selftest()
        except Exception:
            traceback.print_exc()
            return 1
    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
