"""Paper backup: Shamir secret splitting + QR sheets, and recovery from shares."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from ..widgets import Page, PathRow, copy_autoclear, text_area
from ...core import qr as qrlib
from ...core import shamir as ss


class BackupPage(Page):
    title = "Paper Backup"
    subtitle = "Split a seed phrase, recovery key or note into Shamir shares over GF(256). Print the QR sheets; any threshold of them restores the secret. Nothing touches the disk unless you ask."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        nb = ttk.Notebook(self.body)
        nb.pack(fill="both", expand=True)
        split = ttk.Frame(nb, padding=14)
        join = ttk.Frame(nb, padding=14)
        nb.add(split, text="Split into shares")
        nb.add(join, text="Recover from shares")

        ttk.Label(split, text="Secret (seed phrase, key, note)", style="Dim.TLabel").pack(anchor="w")
        self.secret = text_area(split, height=4, mono=True, wrap="word")
        self.secret._frame.pack(fill="x", pady=(4, 10))

        row = ttk.Frame(split)
        row.pack(fill="x", pady=(0, 8))
        ttk.Label(row, text="Threshold (needed to restore)").pack(side="left")
        self.threshold = tk.IntVar(value=3)
        ttk.Spinbox(row, from_=2, to=255, width=6, textvariable=self.threshold).pack(side="left", padx=(8, 18))
        ttk.Label(row, text="Total shares").pack(side="left")
        self.total = tk.IntVar(value=5)
        ttk.Spinbox(row, from_=2, to=255, width=6, textvariable=self.total).pack(side="left", padx=(8, 18))
        self.with_qr = tk.BooleanVar(value=True)
        ttk.Checkbutton(row, text="Also render QR sheets", variable=self.with_qr).pack(side="left")

        acts = ttk.Frame(split)
        acts.pack(fill="x", pady=(0, 8))
        ttk.Button(acts, text="Split", style="Accent.TButton", command=self.do_split).pack(side="left")
        ttk.Button(acts, text="Copy shares", style="Quiet.TButton", command=self.copy_shares).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Save share sheets…", style="Quiet.TButton", command=self.save_sheets).pack(side="left", padx=(10, 0))
        self.info = ttk.Label(acts, text="", style="Dim.TLabel")
        self.info.pack(side="right")

        self.out = text_area(split, height=12, mono=True, wrap="char")
        self.out._frame.pack(fill="both", expand=True)
        self.make_status_bar(split)
        self.shares: list[str] = []

        ttk.Label(join, text="Paste shares — one per line or paragraph (at least threshold of them)", style="Dim.TLabel").pack(anchor="w")
        self.input = text_area(join, height=10, mono=True, wrap="char")
        self.input._frame.pack(fill="both", expand=True, pady=(4, 10))
        jacts = ttk.Frame(join)
        jacts.pack(fill="x", pady=(0, 8))
        ttk.Button(jacts, text="Check shares", style="Quiet.TButton", command=self.do_check).pack(side="left")
        ttk.Button(jacts, text="Recover secret", style="Accent.TButton", command=self.do_recover).pack(side="left", padx=(10, 0))
        ttk.Button(jacts, text="Copy secret", style="Quiet.TButton", command=self.copy_secret).pack(side="left", padx=(10, 0))
        self.recovered = text_area(join, height=6, mono=True, wrap="word")
        self.recovered._frame.pack(fill="x")
        self.jstatus = ttk.Label(join, text="", style="Dim.TLabel")
        self.jstatus.pack(anchor="w", pady=(6, 0))

    def _split_lines(self, text: str) -> list[str]:
        return [ln.strip() for ln in text.replace("\r", "\n").split("\n") if ln.strip()]

    def do_split(self):
        text = self.secret.get("1.0", "end-1c")
        if not text.strip():
            self.status("Paste the secret you want to split first.", "ember")
            return
        try:
            shares = ss.split_text(text, int(self.threshold.get()), int(self.total.get()))
        except (ss.ShamirError, tk.TclError, ValueError) as exc:
            self.status(str(exc), "ember")
            return
        self.shares = shares
        self.out.delete("1.0", "end")
        self.out.insert("end", "\n\n".join(shares) + "\n")
        self.info.configure(text=f"{len(shares)} shares | threshold {self.threshold.get()} | {len(shares[0])} chars each")
        self.status(f"Split into {len(shares)} shares. Any {self.threshold.get()} of them restore the secret; keep them apart.", "moss")

    def copy_shares(self):
        if not self.shares:
            self.status("Split a secret first.", "ember")
            return
        copy_autoclear(self, "\n".join(self.shares), 30)
        self.status("All shares copied — clipboard clears in 30 seconds.", "moss")

    def save_sheets(self):
        if not self.shares:
            self.status("Split a secret first.", "ember")
            return
        from tkinter import filedialog
        target = filedialog.askdirectory(parent=self, title="Folder for share sheets")
        if not target:
            return
        out = Path(target)
        if self.with_qr.get():
            self.status("Rendering QR sheets…", "ember")

            def work():
                files = []
                for i, share in enumerate(self.shares, 1):
                    label = f"OPSEC-TOR share {i} of {len(self.shares)} — threshold {self.threshold.get()}"
                    files += qrlib.render_sheet(share + "\n", out, prefix=f"share-{i:02d}", error="m", label=label)
                return files

            def done(files):
                self.status(f"Wrote {len(files)} QR sheet image(s) to {out}. Print, distribute, then delete the files.", "moss")

            def fail(exc):
                self.status(str(exc), "ember")

            self.runner.run(work, done, fail)
        else:
            for i, share in enumerate(self.shares, 1):
                (out / f"share-{i:02d}-of-{len(self.shares):02d}.txt").write_text(share + "\n", encoding="utf-8")
            self.status(f"Wrote {len(self.shares)} share text file(s) to {out}.", "moss")

    def _read_shares(self) -> list[str]:
        raw = self.input.get("1.0", "end-1c")
        found = []
        for chunk in raw.replace("\r", "\n").replace("\n", " ").split("OPSEC-SHARE|"):
            candidate = "OPSEC-SHARE|" + chunk.strip()
            if chunk.strip():
                found.append(candidate)
        return found

    def do_check(self):
        info = ss.summarize(self._read_shares())
        parts = [f"valid shares: {info['total']}"]
        if info["threshold"]:
            parts.append(f"threshold: {info['threshold']}")
        if info["indexes"]:
            parts.append("indexes: " + ", ".join(str(i) for i in sorted(info["indexes"])))
        if info["errors"]:
            parts += info["errors"]
        self.jstatus.configure(text=" | ".join(parts))
        self.status("Shares checked.", "moss" if not info["errors"] else "ember")

    def do_recover(self):
        shares = self._read_shares()
        try:
            text = ss.recover_text(shares)
        except ss.ShamirError as exc:
            self.recovered.delete("1.0", "end")
            self.jstatus.configure(text=str(exc))
            self.status(str(exc), "ember")
            return
        self.recovered.delete("1.0", "end")
        self.recovered.insert("end", text)
        self.jstatus.configure(text=f"Recovered {len(text)} characters from {len(shares)} shares.")
        self.status("Secret recovered. Copy it with the button (clipboard auto-clears in 30s).", "moss")

    def copy_secret(self):
        text = self.recovered.get("1.0", "end-1c")
        if not text:
            self.status("Recover a secret first.", "ember")
            return
        copy_autoclear(self, text, 30)
        self.status("Secret copied — clipboard clears in 30 seconds.", "moss")
