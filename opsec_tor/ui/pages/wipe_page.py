"""Secure wipe page."""
from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from ..widgets import Page, PathRow
from ...core import wipe as ww


class WipePage(Page):
    title = "Secure wipe"
    subtitle = "Overwrites file contents with random data, flushes to disk, then unlinks. SSD wear-levelling can keep old blocks; full-disk encryption is still the strongest defence."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.path = PathRow(self.body, "File or folder")
        self.path.pack(fill="x")

        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=(14, 0))
        ttk.Label(row, text="Passes", style="Dim.TLabel").pack(side="left", padx=(0, 8))
        self.passes = tk.IntVar(value=3)
        ttk.Spinbox(row, from_=1, to=7, textvariable=self.passes, width=5).pack(side="left", padx=(0, 18))
        self.confirm = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="I understand this is irreversible", variable=self.confirm).pack(side="left")

        actions = ttk.Frame(self.body)
        actions.pack(fill="x", pady=(18, 10))
        ttk.Button(actions, text="Wipe", style="Accent.TButton", command=self.run_wipe).pack(side="left")
        ttk.Button(actions, text="Wipe free space (drive/folder)", command=self.run_free).pack(side="left", padx=(10, 0))

        self.pb = self.progress_bar(self.body)
        self.make_status_bar(self.body)

    def _guard(self):
        if self.busy:
            return None
        p = self.path.get()
        if not p or not p.exists():
            self.status("Pick an existing file or folder.", "ember")
            return None
        if not self.confirm.get():
            self.status("Tick the confirmation box first.", "ember")
            return None
        return p

    def _passes(self):
        try:
            return max(1, min(7, int(self.passes.get())))
        except (tk.TclError, ValueError):
            return 3

    def run_wipe(self):
        p = self._guard()
        if not p:
            return
        if not messagebox.askyesno("Secure wipe", f"Permanently wipe:\n{p}\n\nThis cannot be undone."):
            return
        passes = self._passes()
        self.busy = True
        self.pb.configure(value=0)
        self.status("Wiping…", "dim")

        def work():
            if p.is_dir():
                return ww.wipe_path(p, passes=passes, progress=lambda f: self.runner.ui(self.pb.configure, value=f * 100))
            ww.wipe_file(p, passes=passes, progress=lambda f: self.runner.ui(self.pb.configure, value=f * 100))
            return 1

        def done(count):
            self.busy = False
            self.pb.configure(value=100)
            self.path.set("")
            self.status(f"Wiped {count} item(s) with {passes} pass(es).", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def run_free(self):
        p = self.path.get()
        if self.busy or not p or not p.is_dir():
            self.status("Pick the folder/drive whose free space you want to overwrite.", "ember")
            return
        if not self.confirm.get():
            self.status("Tick the confirmation box first.", "ember")
            return
        self.busy = True
        self.pb.configure(value=0)
        self.status("Writing random filler to free space…", "dim")
        passes = self._passes()

        def work():
            return ww.wipe_free_space(p, passes=passes, progress=lambda f: self.runner.ui(self.pb.configure, value=f * 100))

        def done(written):
            self.busy = False
            self.pb.configure(value=100)
            self.status(f"Wrote and removed {written:,} bytes of filler.", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
