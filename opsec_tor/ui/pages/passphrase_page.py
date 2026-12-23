"""Passphrase generator page."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .. import theme as T
from ..widgets import Page, text_area
from ...core import passphrase as pp


class PassphrasePage(Page):
    title = "Passphrase"
    subtitle = "Diceware-style phrases from a built-in 2001-word list. Generated offline; entropy shown in bits."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        opts = ttk.Frame(self.body)
        opts.pack(fill="x")

        ttk.Label(opts, text="Words", style="Dim.TLabel").grid(row=0, column=0, sticky="w")
        self.count = tk.IntVar(value=6)
        ttk.Spinbox(opts, from_=3, to=16, textvariable=self.count, width=6).grid(row=1, column=0, sticky="w", padx=(0, 18))

        ttk.Label(opts, text="Separator", style="Dim.TLabel").grid(row=0, column=1, sticky="w")
        self.sep = tk.StringVar(value="-")
        ttk.Entry(opts, textvariable=self.sep, width=6).grid(row=1, column=1, sticky="w", padx=(0, 18))

        self.cap = tk.BooleanVar(value=False)
        self.num = tk.BooleanVar(value=False)
        self.sym = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="Capitalize", variable=self.cap).grid(row=1, column=2, padx=(0, 12))
        ttk.Checkbutton(opts, text="Add number", variable=self.num).grid(row=1, column=3, padx=(0, 12))
        ttk.Checkbutton(opts, text="Add symbol", variable=self.sym).grid(row=1, column=4)

        actions = ttk.Frame(self.body)
        actions.pack(fill="x", pady=(18, 12))
        ttk.Button(actions, text="Generate", style="Accent.TButton", command=self.generate).pack(side="left")
        ttk.Button(actions, text="Copy", style="Quiet.TButton", command=self.copy).pack(side="left", padx=(10, 0))

        self.out = text_area(self.body, height=6, wrap="char")
        self.out._frame.pack(fill="x")
        self.out.configure(font=T.FONT_TITLE)
        self.entropy = ttk.Label(self.body, text="", style="Moss.TLabel")
        self.entropy.pack(anchor="w", pady=(12, 0))
        self.make_status_bar(self.body)
        self.generate()

    def generate(self):
        try:
            n = int(self.count.get())
        except (tk.TclError, ValueError):
            n = 6
        n = max(3, min(16, n))
        phrase, bits = pp.generate(n, self.sep.get() or "-", self.cap.get(), self.num.get(), self.sym.get())
        self.out.delete("1.0", "end")
        self.out.insert("1.0", phrase)
        self.entropy.configure(text=f"{bits:.1f} bits  ·  {pp.strength_label(bits)}")
        self.status(f"{n} words, {bits:.1f} bits of entropy.", "moss")

    def copy(self):
        text = self.out.get("1.0", "end").strip()
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status("Copied to clipboard.", "moss")
