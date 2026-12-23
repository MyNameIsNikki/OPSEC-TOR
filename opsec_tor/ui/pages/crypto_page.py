"""File / folder encryption page (XChaCha20-Poly1305 + Argon2id)."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import theme as T
from ..widgets import Page, PathRow, field
from ...core import crypto as cc


class CryptoPage(Page):
    title = "File encryption"
    subtitle = "Authenticated encryption with a passphrase-derived key (Argon2id, 128 MB / 3 rounds) and XChaCha20-Poly1305 secretstream. Works on single files or whole folders."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        mode = ttk.Frame(self.body)
        mode.pack(fill="x")
        ttk.Label(mode, text="What are we sealing?", style="Dim.TLabel").pack(anchor="w")
        self.mode = tk.StringVar(value="file")
        opts = ttk.Frame(mode)
        opts.pack(anchor="w", pady=(4, 0))
        ttk.Radiobutton(opts, text="Single file", value="file", variable=self.mode).pack(side="left", padx=(0, 16))
        ttk.Radiobutton(opts, text="Folder (tar archive)", value="folder", variable=self.mode).pack(side="left")

        self.src = PathRow(self.body, "Source (pick a file in File mode or a folder in Folder mode)", kind="file")
        self.src.pack(fill="x", pady=(14, 0))

        self.pw, pw_row = field(self.body, "Passphrase", show="•")
        pw_row.pack(fill="x", pady=(14, 0))

        actions = ttk.Frame(self.body)
        actions.pack(fill="x", pady=(18, 6))
        ttk.Button(actions, text="Encrypt", style="Accent.TButton", command=lambda: self.run(True)).pack(side="left")
        ttk.Button(actions, text="Decrypt", command=lambda: self.run(False)).pack(side="left", padx=(10, 0))

        self.pb = self.progress_bar(self.body)
        self.make_status_bar(self.body)

        hint = ttk.Label(self.body, text="Encrypted files use the .opsec extension. Folder archives are .opsec too and unpack into a sibling folder on decrypt.",
                         style="Faint.TLabel", wraplength=760, justify="left")
        hint.pack(anchor="w", pady=(10, 0))

    def _guard(self, encrypting: bool):
        if self.busy:
            return None
        p = self.src.get()
        pw = self.pw.get()
        if not pw:
            self.status("Enter a passphrase.", "ember")
            return None
        if len(pw) < 8:
            self.status("Passphrase should be at least 8 characters.", "ember")
            return None
        if not p or not p.exists():
            self.status("Pick the source path.", "ember")
            return None
        if encrypting and p.is_dir() and self.mode.get() != "folder":
            self.status("Switch to Folder mode to encrypt a directory.", "ember")
            return None
        if encrypting and p.is_file() and self.mode.get() != "file":
            self.status("Switch to File mode to encrypt a single file.", "ember")
            return None
        return p, pw

    def run(self, encrypting: bool):
        g = self._guard(encrypting)
        if not g:
            return
        p, pw = g
        self.busy = True
        self.pb.configure(value=0)
        self.status("Encrypting…" if encrypting else "Decrypting…", "dim")
        cb = lambda f: self.runner.ui(self.pb.configure, value=f * 100)

        def work():
            if encrypting:
                if p.is_dir():
                    return cc.encrypt_folder(p, pw, progress=cb)
                dst = p.with_name(p.name + cc.EXT)
                return cc.encrypt_file(p, dst, pw, progress=cb)
            if p.is_dir():
                raise cc.CryptoError("Pick a .opsec file to decrypt, or a folder to unpack an archive.")
            out = p.with_suffix("") if p.suffix == ".opsec" else p.with_name(p.name + ".dec")
            return cc.decrypt_file(p, out, pw, progress=cb)

        def done(result):
            self.busy = False
            self.pb.configure(value=100)
            self.pw.set("")
            self.src.set(result)
            verb = "Encrypted →" if encrypting else "Decrypted →"
            self.status(f"{verb} {result}", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
