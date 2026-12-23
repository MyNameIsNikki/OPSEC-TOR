"""OPSEC-TOR main window."""
from __future__ import annotations

import sys
import tkinter as tk
from tkinter import ttk

from . import APP_NAME, __version__
from .compat import ensure_imghdr
from .ui import theme as T
from .ui.widgets import TaskRunner
from .ui.pages.passphrase_page import PassphrasePage
from .ui.pages.crypto_page import CryptoPage
from .ui.pages.pgp_page import PgpPage
from .ui.pages.metadata_page import MetadataPage
from .ui.pages.leak_check_page import LeakCheckPage
from .ui.pages.wipe_page import WipePage
from .ui.pages.hashes_page import HashesPage
from .ui.pages.vanity_page import VanityPage
from .ui.pages.tor_check_page import TorCheckPage
from .ui.pages.vault_page import VaultPage
from .ui.pages.stego_page import StegoPage
from .ui.pages.hardening_page import HardeningPage
from .ui.pages.audit_page import AuditPage
from .ui.pages.backup_page import BackupPage

ensure_imghdr()

PAGES = [
    ("passphrase", "Passphrase", "phrases"),
    ("vault", "Vault & TOTP", "secrets"),
    ("pgp", "OpenPGP", "keys"),
    ("crypto", "File encryption", "sealing"),
    ("stego", "Steganography", "hide"),
    ("metadata", "Metadata", "scrub"),
    ("leaks", "Leak check", "exposure"),
    ("torb", "Tor check", "exit"),
    ("hardening", "Hardening", "config"),
    ("audit", "Audit", "shield"),
    ("backup", "Paper backup", "shards"),
    ("wipe", "Secure wipe", "erase"),
    ("hashes", "Hashes", "verify"),
    ("vanity", "Vanity onion", "mint"),
]

PAGE_CLASSES = {
    "passphrase": PassphrasePage,
    "vault": VaultPage,
    "pgp": PgpPage,
    "crypto": CryptoPage,
    "stego": StegoPage,
    "metadata": MetadataPage,
    "leaks": LeakCheckPage,
    "torb": TorCheckPage,
    "hardening": HardeningPage,
    "audit": AuditPage,
    "backup": BackupPage,
    "wipe": WipePage,
    "hashes": HashesPage,
    "vanity": VanityPage,
}


class NavButton(tk.Frame):
    def __init__(self, parent, label, tag, command):
        super().__init__(parent, bg=T.BG_SOFT, cursor="hand2")
        self._bar = tk.Frame(self, bg=T.BG_SOFT, width=3)
        self._bar.pack(side="left", fill="y")
        self._lbl = tk.Label(self, text=label, fg=T.TEXT_DIM, bg=T.BG_SOFT, font=T.FONT_UI,
                             anchor="w", padx=16, pady=11)
        self._lbl.pack(side="left", fill="x", expand=True)
        self._tag = tk.Label(self, text=tag, fg=T.TEXT_FAINT, bg=T.BG_SOFT, font=("Segoe UI", 8),
                             anchor="e", padx=14)
        self._tag.pack(side="right", fill="y")
        for w in (self, self._lbl, self._tag, self._bar):
            w.bind("<Button-1>", lambda _e: command())
        self.bind("<Enter>", lambda _e: self._hover(True))
        self.bind("<Leave>", lambda _e: self._hover(False))
        self.active = False

    def _paint(self, bg, fg, bar):
        self.configure(bg=bg)
        for w in (self._lbl, self._tag):
            w.configure(bg=bg)
        self._lbl.configure(fg=fg)
        self._bar.configure(bg=bar)

    def _hover(self, on):
        if self.active:
            return
        self._paint(T.SURFACE if on else T.BG_SOFT, T.TEXT if on else T.TEXT_DIM, T.BG_SOFT)

    def set_active(self, on: bool):
        self.active = on
        if on:
            self._paint(T.SURFACE, T.TEXT, T.EMBER)
        else:
            self._paint(T.BG_SOFT, T.TEXT_DIM, T.BG_SOFT)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1120x760")
        self.minsize(980, 660)
        try:
            self.iconbitmap(default="")
        except tk.TclError:
            pass
        T.apply(self)
        self.runner = TaskRunner(self)
        self._pages: dict[str, ttk.Frame] = {}
        self._nav: dict[str, NavButton] = {}
        self._build()
        self.show("passphrase")

    def _build(self):
        outer = ttk.Frame(self)
        outer.pack(fill="both", expand=True)

        rail = ttk.Frame(outer, style="Rail.TFrame", width=236)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)

        brand = tk.Frame(rail, bg=T.BG_SOFT)
        brand.pack(fill="x", padx=20, pady=(22, 18))
        tk.Label(brand, text="OPSEC", fg=T.TEXT, bg=T.BG_SOFT, font=("Georgia", 19, "bold")).pack(anchor="w")
        tk.Label(brand, text="T O R   T O O L K I T", fg=T.EMBER, bg=T.BG_SOFT,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(2, 0))
        tk.Frame(rail, bg=T.LINE, height=1).pack(fill="x", padx=20, pady=(0, 12))

        for key, label, tag in PAGES:
            btn = NavButton(rail, label, tag, lambda k=key: self.show(k))
            btn.pack(fill="x")
            self._nav[key] = btn

        foot = tk.Frame(rail, bg=T.BG_SOFT)
        foot.pack(side="bottom", fill="x", padx=20, pady=18)
        tk.Label(foot, text="offline by default", fg=T.TEXT_FAINT, bg=T.BG_SOFT,
                 font=("Segoe UI", 8)).pack(anchor="w")
        tk.Label(foot, text=f"v{__version__} · no telemetry · no accounts", fg=T.TEXT_FAINT,
                 bg=T.BG_SOFT, font=("Segoe UI", 8)).pack(anchor="w")

        tk.Frame(outer, bg=T.LINE, width=1).pack(side="left", fill="y")

        self.host = ttk.Frame(outer)
        self.host.pack(side="left", fill="both", expand=True)

    def show(self, key: str):
        if key not in self._pages:
            page = PAGE_CLASSES[key](self.host, self)
            self._pages[key] = page
        for k, p in self._pages.items():
            if k == key:
                p.pack(fill="both", expand=True)
        for k, b in self._nav.items():
            b.set_active(k == key)

    def destroy(self):
        try:
            self.runner.q.put((lambda: None, (), {}))
        except Exception:
            pass
        super().destroy()


def main():
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
