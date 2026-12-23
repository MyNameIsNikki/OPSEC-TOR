"""Encrypted vault with TOTP generator page."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from .. import theme as T
from ..widgets import Page, PathRow, copy_autoclear, field, text_area
from ...core import totp
from ...core import vault as vv


class VaultPage(Page):
    title = "Vault & TOTP"
    subtitle = "Local encrypted store for passwords, notes, seed phrases and TOTP secrets. Authenticated XChaCha20 + Argon2id; nothing leaves this disk."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.vault: vv.Vault | None = None
        self.password = ""

        top = ttk.Frame(self.body)
        top.pack(fill="x")
        self.path = PathRow(top, "Vault file", kind="save", filetypes=[("OPSEC vault", "*.opsec"), ("All files", "*.*")])
        self.path.pack(side="left", fill="x", expand=True)
        self.pw, pframe = field(top, "Vault password", show="•", width=22)
        pframe.pack(side="left", padx=(12, 0), anchor="s")

        acts = ttk.Frame(self.body)
        acts.pack(fill="x", pady=(12, 10))
        ttk.Button(acts, text="Create new", style="Accent.TButton", command=self.create_new).pack(side="left")
        ttk.Button(acts, text="Open vault", command=self.open_vault).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Save", style="Quiet.TButton", command=self.save).pack(side="left", padx=(10, 0))

        add = ttk.Frame(self.body)
        add.pack(fill="x", pady=(6, 8))
        ttk.Label(add, text="Kind", style="Dim.TLabel").grid(row=0, column=0, sticky="w")
        self.kind = ttk.Combobox(add, values=vv.KINDS, width=10, state="readonly")
        self.kind.set("password")
        self.kind.grid(row=1, column=0, sticky="w", padx=(0, 10))
        ttk.Label(add, text="Title", style="Dim.TLabel").grid(row=0, column=1, sticky="w")
        self.title_e = ttk.Entry(add, width=22)
        self.title_e.grid(row=1, column=1, sticky="w", padx=(0, 10))
        ttk.Label(add, text="Username", style="Dim.TLabel").grid(row=0, column=2, sticky="w")
        self.user_e = ttk.Entry(add, width=18)
        self.user_e.grid(row=1, column=2, sticky="w", padx=(0, 10))
        ttk.Label(add, text="Secret / value", style="Dim.TLabel").grid(row=0, column=3, sticky="w")
        self.secret_e = ttk.Entry(add, width=30)
        self.secret_e.grid(row=1, column=3, sticky="w", padx=(0, 10))
        ttk.Button(add, text="Add", style="Accent.TButton", command=self.add_entry).grid(row=1, column=4, sticky="w")

        mid = ttk.Frame(self.body)
        mid.pack(fill="both", expand=True)
        cols = ("kind", "title", "username")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=8, selectmode="browse")
        for c, w in zip(cols, (90, 260, 200)):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.show_selected())

        outrow = ttk.Frame(self.body)
        outrow.pack(fill="x", pady=(10, 0))
        self.out = text_area(outrow, height=5, mono=True, wrap="char")
        self.out._frame.pack(fill="both", expand=True)
        self.out.configure(font=T.FONT_TITLE)
        btns = ttk.Frame(self.body)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Copy value", style="Quiet.TButton", command=self.copy).pack(side="left")
        ttk.Button(btns, text="Delete entry", style="Quiet.TButton", command=self.delete_entry).pack(side="left", padx=(10, 0))
        self.countdown = ttk.Label(btns, text="", style="Moss.TLabel")
        self.countdown.pack(side="right")
        self.make_status_bar(self.body)
        self._tick()
        self.status("Create a new vault or open an existing .opsec file.", "dim")

    # ---------------------------------------------------------------- vault ops
    def _pw(self) -> str:
        return self.pw.get()

    def create_new(self):
        path = self.path.get()
        pw = self._pw()
        if not path:
            self.status("Choose a vault file path first.", "ember")
            return
        if len(pw) < 8:
            self.status("Use a vault password of at least 8 characters.", "ember")
            return
        self.vault = vv.Vault()
        self.password = pw
        try:
            vv.save(path, self.vault, pw)
        except (vv.VaultError, OSError) as exc:
            self.status(str(exc), "ember")
            return
        self.refresh()
        self.status(f"New encrypted vault created: {path.name}", "moss")

    def open_vault(self):
        path = self.path.get()
        pw = self._pw()
        if not path:
            self.status("Choose a vault file first.", "ember")
            return
        def work():
            return vv.load(path, pw)
        def done(v):
            self.vault = v
            self.password = pw
            self.refresh()
            self.status(f"Opened vault with {len(v.entries)} entr{'y' if len(v.entries) == 1 else 'ies'}.", "moss")
        self.status("Unlocking (Argon2id)…", "dim")
        self.runner.run(work, done, lambda e: self.status(str(e), "ember"))

    def save(self):
        if not self.vault:
            self.status("No vault open.", "ember")
            return
        path = self.path.get()
        pw = self._pw() or self.password
        if not path:
            self.status("Choose a vault file path.", "ember")
            return
        try:
            vv.save(path, self.vault, pw)
            self.password = pw
            self.status(f"Saved {len(self.vault.entries)} entries to {path.name}.", "moss")
        except (vv.VaultError, OSError) as exc:
            self.status(str(exc), "ember")

    # ---------------------------------------------------------------- entries
    def add_entry(self):
        if not self.vault:
            self.status("Create or open a vault first.", "ember")
            return
        kind = self.kind.get()
        title = self.title_e.get().strip()
        secret = self.secret_e.get().strip()
        if kind == "totp":
            if not secret:
                secret = totp.generate_secret()
            try:
                totp.normalize_secret(secret)
            except totp.TotpError as exc:
                self.status(f"TOTP secret: {exc}", "ember")
                return
        try:
            self.vault.add(kind, title, secret, self.user_e.get().strip())
        except vv.VaultError as exc:
            self.status(str(exc), "ember")
            return
        self.title_e.delete(0, "end"); self.user_e.delete(0, "end"); self.secret_e.delete(0, "end")
        self.refresh()
        self.status(f"Added '{title}'. Press Save to persist.", "moss")

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        if not self.vault:
            return
        for e in self.vault.entries:
            self.tree.insert("", "end", iid=e.id, values=(e.kind, e.title, e.username))

    def _selected(self) -> vv.Entry | None:
        sel = self.tree.selection()
        if not sel or not self.vault:
            return None
        return self.vault.get(sel[0])

    def show_selected(self):
        e = self._selected()
        if e is None:
            return
        self.out.delete("1.0", "end")
        if e.kind == "totp":
            try:
                self.out.insert("1.0", totp.totp(e.secret))
            except totp.TotpError as exc:
                self.out.insert("1.0", f"invalid secret: {exc}")
            self.countdown.configure(text=f"{totp.time_remaining()}s remaining  ·  secret {e.secret}")
        else:
            self.out.insert("1.0", e.secret or "(empty)")
            self.countdown.configure(text="")

    def copy(self):
        e = self._selected()
        if e is None:
            return
        if e.kind == "totp":
            try:
                value = totp.totp(e.secret)
            except totp.TotpError:
                return
        else:
            value = e.secret
        copy_autoclear(self, value, seconds=30)
        self.status("Copied to clipboard. It clears automatically in 30 seconds.", "moss")

    def delete_entry(self):
        e = self._selected()
        if e is None or not self.vault:
            return
        if not messagebox.askyesno("OPSEC-TOR", f"Delete '{e.title}' from the vault?", parent=self):
            return
        self.vault.delete(e.id)
        self.out.delete("1.0", "end")
        self.countdown.configure(text="")
        self.refresh()
        self.status("Entry deleted. Press Save to persist.", "ember")

    # ---------------------------------------------------------------- countdown
    def _tick(self):
        try:
            if self.winfo_exists():
                remaining = totp.time_remaining()
                e = self._selected()
                if e is not None and e.kind == "totp":
                    try:
                        code = totp.totp(e.secret)
                        self.out.delete("1.0", "end")
                        self.out.insert("1.0", code)
                    except totp.TotpError:
                        pass
                    bar = "█" * remaining + "·" * (30 - remaining)
                    self.countdown.configure(text=f"{remaining:02d}s  {bar}")
                self.after(500, self._tick)
        except tk.TclError:
            pass
