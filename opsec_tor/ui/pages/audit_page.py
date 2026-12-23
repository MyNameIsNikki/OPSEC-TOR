"""Offline OPSEC audit: Tor Browser profile prefs + local host hygiene."""
from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ..widgets import Page, PathRow, text_area
from ... import __version__
from ...core import audit as aa

_TONE = {"ok": "moss", "info": "dim", "warn": "ember", "fail": "ember"}


class AuditPage(Page):
    title = "OPSEC Audit"
    subtitle = "Checks a Tor Browser prefs.js (WebRTC, remote DNS, RFP, JS, sandbox, extensions) plus local host hygiene. Read-only and fully offline."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.result = None

        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=(0, 6))
        self.path = PathRow(row, "Profile folder or prefs.js", kind="file",
                            filetypes=[("prefs.js", "prefs.js"), ("All files", "*.*")])
        self.path.pack(side="left", fill="x", expand=True)

        acts = ttk.Frame(self.body)
        acts.pack(fill="x", pady=(10, 8))
        ttk.Button(acts, text="Auto-detect profiles", command=self.detect).pack(side="left")
        ttk.Button(acts, text="Run audit", style="Accent.TButton", command=self.run_audit).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Save report…", style="Quiet.TButton", command=self.save).pack(side="left", padx=(10, 0))
        self.score = ttk.Label(acts, text="", style="Head.TLabel")
        self.score.pack(side="right")

        self.out = text_area(self.body, height=18, mono=True, wrap="word")
        self.out._frame.pack(fill="both", expand=True)
        self.out.insert("end", "Run the audit to inspect a profile. Nothing is uploaded — "
                               "only prefs.js and local interface info are read.\n")
        self.make_status_bar(self.body)

    def _write(self, text):
        self.out.delete("1.0", "end")
        self.out.insert("end", text)

    def detect(self):
        if self.busy:
            return
        self.busy = True
        self.status("Searching common locations for Tor Browser profiles…", "ember")

        def work():
            return aa.find_profiles()

        def done(profiles):
            self.busy = False
            if not profiles:
                self.status("No Tor Browser profile found. Point the field at a profile folder or prefs.js.", "ember")
                return
            lines = [f"{i + 1}. {p}" for i, p in enumerate(profiles)]
            if self.path.get() is None:
                self.path.set(profiles[0])
            self._write("Profiles found:\n" + "\n".join(lines) + f"\n\nSelected: {profiles[0]}\n")
            self.status(f"Found {len(profiles)} profile(s); first selected.", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def run_audit(self):
        if self.busy:
            return
        chosen = self.path.get()
        self.busy = True
        self.status("Auditing…", "ember")

        def work():
            return aa.run_audit(profile=chosen)

        def done(result):
            self.busy = False
            self.result = result
            self._render(result)
            if result.get("score") is not None:
                self.score.configure(text=f"profile score {result['score']}%")
                tone = "moss" if result["score"] >= 85 else "ember"
                self.status(f"Audit done — {len(result['findings'])} profile checks, "
                            f"{len(result['system'])} host notes.", tone)
            else:
                self.score.configure(text="")
                self.status("; ".join(result.get("errors") or ["no profile audited"]), "ember")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def _render(self, result):
        lines = [f"OPSEC audit — OPSEC-TOR {__version__}", ""]
        if result.get("profile"):
            lines.append(f"Profile: {result['profile']}")
            lines.append(f"Prefs parsed: {result.get('prefs_count', 0)}   Score: {result['score']}%")
            lines.append("")
            lines.append("— Profile checks " + "—" * 40)
            for f in result["findings"]:
                lines.append(f"[{f['severity'].upper():<4}] {f['title']}: {f['detail']}")
                if f.get("value") or f.get("expected"):
                    lines.append(f"         pref {f['check']} = {f['value']}  (expected {f['expected']})")
        else:
            lines.append("No profile audited.")
        lines.append("")
        lines.append("— Host hygiene " + "—" * 42)
        for f in result.get("system", []):
            lines.append(f"[{f['severity'].upper():<4}] {f['title']}: {f['detail']}")
            if f.get("value"):
                lines.append(f"         {f['check']} = {f['value']}")
        if result.get("errors"):
            lines.append("")
            for err in result["errors"]:
                lines.append(f"error: {err}")
        self._write("\n".join(lines) + "\n")

    def save(self):
        if not self.result:
            self.status("Run an audit first.", "ember")
            return
        p = filedialog.asksaveasfilename(parent=self, initialfile="opsec-audit.json", defaultextension=".json",
                                         filetypes=[("JSON", "*.json"), ("All files", "*.*")])
        if not p:
            return
        Path(p).write_text(json.dumps(self.result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        self.status(f"Report saved to {p}", "moss")
