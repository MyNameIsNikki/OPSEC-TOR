"""LSB steganography page: hide an encrypted payload inside PNG/BMP/TIFF."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from .. import theme as T
from ..widgets import Page, PathRow, field, text_area
from ...core import stego as ss


class StegoPage(Page):
    title = "Steganography"
    subtitle = "Hides an XChaCha20-encrypted payload in the least-significant bits of a lossless image (PNG/BMP/TIFF). Wrong passphrase or modified image = clean failure."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        nb = ttk.Notebook(self.body)
        nb.pack(fill="both", expand=True)

        # ---- embed tab
        emb = ttk.Frame(nb, padding=(2, 14, 2, 2))
        nb.add(emb, text="  Hide  ")
        self.carrier = PathRow(emb, "Carrier image (PNG/BMP/TIFF)", kind="file",
                               filetypes=[("Lossless images", "*.png *.bmp *.tif *.tiff"), ("All files", "*.*")])
        self.carrier.pack(fill="x")
        self.outpath = PathRow(emb, "Output image (must be .png/.bmp/.tif)", kind="save",
                               filetypes=[("PNG", "*.png"), ("BMP", "*.bmp"), ("TIFF", "*.tif *.tiff")])
        self.outpath.pack(fill="x", pady=(10, 0))
        self.payload = text_area(emb, height=5, mono=False, wrap="word")
        ttk.Label(emb, text="Payload text", style="Dim.TLabel").pack(anchor="w", pady=(10, 0))
        self.payload._frame.pack(fill="x", pady=(3, 0))
        row = ttk.Frame(emb)
        row.pack(fill="x", pady=(10, 0))
        self.epw, pwf = field(row, "Passphrase", show="•", width=28)
        pwf.pack(side="left")
        ttk.Button(row, text="Hide payload", style="Accent.TButton", command=self.hide).pack(side="left", padx=(12, 0), anchor="s")
        self.cap = ttk.Label(emb, text="", style="Dim.TLabel")
        self.cap.pack(anchor="w", pady=(10, 0))
        self.carrier.var.trace_add("write", lambda *_: self._update_cap())

        # ---- extract tab
        ext = ttk.Frame(nb, padding=(2, 14, 2, 2))
        nb.add(ext, text="  Reveal  ")
        self.img = PathRow(ext, "Image to inspect", kind="file",
                           filetypes=[("Lossless images", "*.png *.bmp *.tif *.tiff"), ("All files", "*.*")])
        self.img.pack(fill="x")
        row2 = ttk.Frame(ext)
        row2.pack(fill="x", pady=(10, 0))
        self.dpw, pwf2 = field(row2, "Passphrase", show="•", width=28)
        pwf2.pack(side="left")
        ttk.Button(row2, text="Reveal payload", style="Accent.TButton", command=self.reveal).pack(side="left", padx=(12, 0), anchor="s")
        ttk.Button(row2, text="Has payload?", style="Quiet.TButton", command=self.check).pack(side="left", padx=(8, 0), anchor="s")
        self.out = text_area(ext, height=8, mono=False, wrap="word")
        self.out._frame.pack(fill="both", expand=True, pady=(12, 0))

        self.make_status_bar(self.body)
        self.status("Pick a carrier image, type a payload, choose passphrase.", "dim")

    def _update_cap(self):
        p = self.carrier.get()
        if not p or not p.exists():
            self.cap.configure(text="")
            return
        try:
            c = ss.capacity(p)
            self.cap.configure(text=f"Carrier capacity: {c:,} bytes (encrypted payload; ~{c - 60:,} bytes of plaintext).")
        except Exception as exc:
            self.cap.configure(text=f"Cannot read image: {exc}")

    def hide(self):
        src, dst = self.carrier.get(), self.outpath.get()
        text = self.payload.get("1.0", "end").rstrip("\n")
        pw = self.epw.get()
        if not src or not dst or not text:
            self.status("Carrier, output path and payload are all required.", "ember")
            return
        try:
            info = ss.embed(src, dst, text.encode("utf-8"), pw)
        except (ss.StegoError, OSError) as exc:
            self.status(str(exc), "ember")
            return
        self.status(f"Payload hidden: {info['used']:,} encrypted bytes into {info['output']}.", "moss")

    def reveal(self):
        src = self.img.get()
        pw = self.dpw.get()
        if not src:
            self.status("Pick an image.", "ember")
            return
        try:
            data = ss.extract(src, pw)
        except (ss.StegoError, OSError) as exc:
            self.status(str(exc), "ember")
            self.out.delete("1.0", "end")
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.hex()
        self.out.delete("1.0", "end")
        self.out.insert("1.0", text)
        self.status(f"Revealed {len(data):,} bytes.", "moss")

    def check(self):
        src = self.img.get()
        if not src:
            self.status("Pick an image.", "ember")
            return
        try:
            ok = ss.has_payload(src)
        except Exception as exc:
            self.status(f"Cannot read image: {exc}", "ember")
            return
        self.status("A hidden OPSEC payload header is present." if ok else "No hidden payload detected.", "moss" if ok else "dim")
