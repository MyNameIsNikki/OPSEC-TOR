"""Hash / verify page."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .. import theme as T
from ..widgets import Page, PathRow, text_area
from ...core import hashes as hh


class HashesPage(Page):
    title = "Hashes"
    subtitle = "Hash files locally to compare against published checksums. Nothing leaves the machine."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.path = PathRow(self.body, "File to hash")
        self.path.pack(fill="x")

        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=(14, 0))
        ttk.Label(row, text="Algorithms", style="Dim.TLabel").pack(anchor="w")
        chk = ttk.Frame(row)
        chk.pack(anchor="w", pady=(4, 0))
        self.vars = {}
        for algo in hh.ALGORITHMS:
            v = tk.BooleanVar(value=algo in hh.DEFAULT_ALGOS)
            self.vars[algo] = v
            ttk.Checkbutton(chk, text=algo, variable=v).pack(side="left", padx=(0, 12))

        self.exp, exp_row = self._expected_field(self.body)
        exp_row.pack(fill="x", pady=(14, 0))

        actions = ttk.Frame(self.body)
        actions.pack(fill="x", pady=(16, 12))
        ttk.Button(actions, text="Hash file", style="Accent.TButton", command=self.run_hash).pack(side="left")
        ttk.Button(actions, text="Verify against value above", command=self.run_verify).pack(side="left", padx=(10, 0))

        self.pb = self.progress_bar(self.body)
        self.out = text_area(self.body, height=8, mono=True, wrap="none")
        self.out._frame.pack(fill="both", expand=True, pady=(12, 0))
        self.make_status_bar(self.body)

    def _expected_field(self, parent):
        row = ttk.Frame(parent)
        ttk.Label(row, text="Expected hash (optional) — paste a published checksum", style="Dim.TLabel").pack(anchor="w")
        var = tk.StringVar()
        ttk.Entry(row, textvariable=var).pack(fill="x", pady=(3, 0))
        return var, row

    def _selected(self):
        algos = [a for a, v in self.vars.items() if v.get()]
        return algos or [hh.DEFAULT_ALGOS[0]]

    def _guard(self):
        if self.busy:
            return None
        p = self.path.get()
        if not p or not p.is_file():
            self.status("Pick a file first.", "ember")
            return None
        return p

    def run_hash(self):
        p = self._guard()
        if not p:
            return
        self.busy = True
        self.pb.configure(value=0)
        self.out.delete("1.0", "end")
        self.status("Hashing…", "dim")

        def work():
            return hh.hash_file(p, self._selected(), progress=lambda f: self.runner.ui(self.pb.configure, value=f * 100))

        def done(result):
            self.busy = False
            self.pb.configure(value=100)
            lines = [f"{algo}\t{digest}" for algo, digest in result.items()]
            self.out.insert("1.0", "\n".join(lines))
            self.status(f"Hashed {p.name} ({p.stat().st_size:,} bytes).", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def run_verify(self):
        p = self._guard()
        if not p:
            return
        expected = self.exp.get().strip()
        if not expected:
            self.status("Paste the expected checksum first.", "ember")
            return
        self.busy = True
        self.pb.configure(value=0)
        self.status("Computing…", "dim")

        def work():
            return hh.verify_hash(p, expected)

        def done(result):
            self.busy = False
            self.pb.configure(value=100)
            match, algo = result
            self.out.delete("1.0", "end")
            self.out.insert("1.0", f"{algo}\n{'MATCH' if match else 'MISMATCH'}\nexpected: {expected}\n")
            self.status("Hash matches." if match else "Hash does NOT match.", "moss" if match else "ember")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
