"""Warm charcoal / bone / ember styling for the OPSEC-TOR desktop UI."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

BG = "#171512"          # deep charcoal, slightly warm
BG_SOFT = "#1e1b17"     # side rail
SURFACE = "#24201b"     # lifted surface
SURFACE_HI = "#2d2822"
LINE = "#3a332a"        # hairline rules
TEXT = "#e7dfd1"        # bone
TEXT_DIM = "#9c9283"    # muted warm grey
TEXT_FAINT = "#6f675c"
EMBER = "#d4713a"       # primary accent
EMBER_HI = "#e8864f"
EMBER_DIM = "#8a4a27"
MOSS = "#93a268"
RUST = "#bd5338"
SAND = "#cbb994"

FONT_UI = ("Segoe UI", 10)
FONT_UI_SM = ("Segoe UI", 9)
FONT_TITLE = ("Georgia", 20, "bold")
FONT_H = ("Georgia", 13, "bold")
FONT_MONO = ("Cascadia Mono", 10)
FONT_MONO_SM = ("Cascadia Mono", 9)


def apply(root: tk.Misc) -> ttk.Style:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    root.configure(bg=BG)
    root.option_add("*Font", FONT_UI)
    root.option_add("*TCombobox*Listbox.background", SURFACE)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", EMBER_DIM)
    root.option_add("*TCombobox*Listbox.selectForeground", TEXT)

    style.configure(".", background=BG, foreground=TEXT, fieldbackground=SURFACE,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, focuscolor=EMBER)
    style.configure("TFrame", background=BG)
    style.configure("Rail.TFrame", background=BG_SOFT)
    style.configure("Surface.TFrame", background=SURFACE)
    style.configure("Line.TFrame", background=LINE)

    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("Dim.TLabel", background=BG, foreground=TEXT_DIM, font=FONT_UI_SM)
    style.configure("Faint.TLabel", background=BG, foreground=TEXT_FAINT, font=FONT_UI_SM)
    style.configure("Head.TLabel", background=BG, foreground=TEXT, font=FONT_H)
    style.configure("Title.TLabel", background=BG, foreground=TEXT, font=FONT_TITLE)
    style.configure("Ember.TLabel", background=BG, foreground=EMBER, font=FONT_UI_SM, weight="bold")
    style.configure("Moss.TLabel", background=BG, foreground=MOSS, font=FONT_MONO_SM)

    style.configure("TButton", background=SURFACE, foreground=TEXT, bordercolor=LINE,
                    lightcolor=SURFACE, darkcolor=SURFACE, padding=(14, 7), relief="flat",
                    font=FONT_UI)
    style.map("TButton",
              background=[("active", SURFACE_HI), ("pressed", LINE), ("disabled", BG_SOFT)],
              foreground=[("disabled", TEXT_FAINT)])
    style.configure("Accent.TButton", background=EMBER, foreground="#1a130d",
                    bordercolor=EMBER, lightcolor=EMBER, darkcolor=EMBER, padding=(16, 8),
                    relief="flat", font=("Segoe UI", 10, "bold"))
    style.map("Accent.TButton",
              background=[("active", EMBER_HI), ("pressed", EMBER_DIM), ("disabled", "#4a3a2e")],
              foreground=[("disabled", "#a3927f")])
    style.configure("Quiet.TButton", background=BG, foreground=TEXT_DIM, bordercolor=BG,
                    lightcolor=BG, darkcolor=BG, padding=(6, 4), relief="flat", font=FONT_UI_SM)
    style.map("Quiet.TButton",
              background=[("active", SURFACE)],
              foreground=[("active", TEXT), ("disabled", TEXT_FAINT)])

    style.configure("TEntry", fieldbackground=SURFACE, foreground=TEXT, insertcolor=EMBER,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, padding=7, relief="flat")
    style.map("TEntry", bordercolor=[("focus", EMBER_DIM)], lightcolor=[("focus", EMBER_DIM)])

    style.configure("TCombobox", fieldbackground=SURFACE, background=SURFACE, foreground=TEXT,
                    arrowcolor=TEXT_DIM, bordercolor=LINE, lightcolor=LINE, darkcolor=LINE,
                    padding=6, relief="flat")
    style.map("TCombobox",
              fieldbackground=[("readonly", SURFACE)],
              foreground=[("readonly", TEXT)],
              bordercolor=[("focus", EMBER_DIM)])

    style.configure("TSpinbox", fieldbackground=SURFACE, foreground=TEXT, arrowcolor=TEXT_DIM,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, padding=6, relief="flat",
                    insertcolor=EMBER)

    style.configure("TCheckbutton", background=BG, foreground=TEXT, focuscolor=BG,
                    indicatorcolor=SURFACE, font=FONT_UI)
    style.map("TCheckbutton",
              background=[("active", BG)],
              indicatorcolor=[("selected", EMBER), ("active", SURFACE_HI)],
              foreground=[("disabled", TEXT_FAINT)])

    style.configure("TRadiobutton", background=BG, foreground=TEXT, focuscolor=BG,
                    indicatorcolor=SURFACE, font=FONT_UI)
    style.map("TRadiobutton", background=[("active", BG)],
              indicatorcolor=[("selected", EMBER)])

    style.configure("Horizontal.TProgressbar", background=EMBER, troughcolor=SURFACE,
                    bordercolor=SURFACE, lightcolor=EMBER, darkcolor=EMBER, thickness=6)
    style.configure("Vertical.TScrollbar", background=SURFACE, troughcolor=BG, arrowcolor=TEXT_DIM,
                    bordercolor=BG, lightcolor=SURFACE, darkcolor=SURFACE, gripcount=0)
    style.configure("TSeparator", background=LINE)
    style.configure("TPanedwindow", background=BG)
    style.configure("Sash", sashthickness=6, gripcount=0, background=BG)

    style.configure("Treeview", background=SURFACE, fieldbackground=SURFACE, foreground=TEXT,                    bordercolor=LINE, rowheight=26, font=FONT_MONO_SM, relief="flat")
    style.configure("Treeview.Heading", background=BG_SOFT, foreground=TEXT_DIM,
                    bordercolor=LINE, relief="flat", font=FONT_UI_SM)
    style.map("Treeview", background=[("selected", EMBER_DIM)], foreground=[("selected", TEXT)])

    style.configure("TNotebook", background=BG, bordercolor=BG, tabmargins=(0, 0, 0, 0), borderwidth=0)
    style.configure("TNotebook.Tab", background=BG, foreground=TEXT_DIM, bordercolor=BG,
                    lightcolor=BG, darkcolor=BG, padding=(14, 8), font=FONT_UI_SM, borderwidth=0)
    style.map("TNotebook.Tab",
              background=[("selected", BG), ("active", SURFACE)],
              foreground=[("selected", EMBER), ("active", TEXT)],
              lightcolor=[("selected", EMBER)], expand=[("selected", (0, 0, 0, 0))])
    return style
