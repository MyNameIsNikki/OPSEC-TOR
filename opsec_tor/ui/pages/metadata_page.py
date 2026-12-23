"""Metadata scanner / cleaner page."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .. import theme as T
from ..widgets import Page, PathRow, text_area
from ...core import metadata as mm


class MetadataPage(Page):
    title = "Metadata"
    subtitle = "Inspect and strip hidden metadata from images, PDFs, Office/ODF documents and media files."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.path = PathRow(self.body, "File")
        self.path.pack(fill="x")

        self.inplace = tk.BooleanVar(value=False)
        self.recursive = tk.BooleanVar(value=True)
        opts = ttk.Frame(self.body)
        opts.pack(fill="x", pady=(12, 0))
        ttk.Checkbutton(opts, text="Overwrite original when cleaning", variable=self.inplace).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(opts, text="Recurse into folders", variable=self.recursive).pack(side="left")

        actions = ttk.Frame(self.body)
        actions.pack(fill="x", pady=(16, 12))
        ttk.Button(actions, text="Scan", command=self.run_scan).pack(side="left")
        ttk.Button(actions, text="Clean", style="Accent.TButton", command=self.run_clean).pack(side="left", padx=(10, 0))
        ttk.Label(actions, text="Clean writes a sibling file named <name>.clean<ext> unless overwrite is on.",
                  style="Faint.TLabel").pack(side="left", padx=(14, 0))

        self.out = text_area(self.body, height=14, mono=True, wrap="none")
        self.out._frame.pack(fill="both", expand=True)
        self.make_status_bar(self.body)

    def _guard(self):
        if self.busy:
            return None
        p = self.path.get()
        if not p or not p.exists():
            self.status("Pick an existing file or folder.", "ember")
            return None
        return p

    def run_scan(self):
        p = self._guard()
        if not p:
            return
        self.out.delete("1.0", "end")
        if p.is_dir():
            files = [f for f in p.rglob("*") if f.is_file() and mm.supported(f)]
        else:
            files = [p]
        if not files:
            self.status("No supported files found.", "ember")
            return
        self.busy = True
        self.status(f"Scanning {len(files)} file(s)…", "dim")

        def work():
            report = []
            for f in files:
                try:
                    report.append((f, mm.scan_file(f), None))
                except Exception as exc:
                    report.append((f, {}, str(exc)))
            return report

        def done(report):
            self.busy = False
            lines = []
            for f, fields, err in report:
                if err:
                    lines.append(f"[skip] {f} — {err}")
                    continue
                if not fields:
                    lines.append(f"[clean] {f}")
                    continue
                lines.append(f"[meta] {f}")
                for k, vals in fields.items():
                    for v in vals:
                        lines.append(f"    {k}: {v}")
            self.out.insert("1.0", "\n".join(lines))
            self.status(f"Scanned {len(report)} file(s).", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def run_clean(self):
        p = self._guard()
        if not p:
            return
        self.out.delete("1.0", "end")
        self.busy = True
        self.status("Cleaning…", "dim")
        inplace = self.inplace.get()
        recursive = self.recursive.get()

        def work():
            results = []
            if p.is_dir():
                results = mm.clean_path(p, recursive=recursive, remove_originals=inplace)
            else:
                try:
                    dst = mm.clean_file(p, inplace=inplace)
                    results = [(p, None)]
                except Exception as exc:
                    results = [(p, str(exc))]
            return results

        def done(results):
            self.busy = False
            lines, ok, bad = [], 0, 0
            for f, err in results:
                if err:
                    bad += 1
                    lines.append(f"[fail] {f} — {err}")
                else:
                    ok += 1
                    lines.append(f"[ok] {f}")
            self.out.insert("1.0", "\n".join(lines) or "Nothing to clean.")
            self.status(f"Cleaned {ok} file(s), {bad} failed.", "moss" if bad == 0 else "ember")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
