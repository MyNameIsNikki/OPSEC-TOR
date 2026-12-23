"""Vanity .onion page — mine Ed25519 keys for a chosen prefix/suffix."""
from __future__ import annotations

import base64
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from .. import theme as T
from ..widgets import Page, field, text_area
from ...core import vanity as vv
from ...core.torrc import format_eta


class VanityPage(Page):
    title = "Vanity onion"
    subtitle = "Generates real v3 onion service keys (Ed25519) until the 56-character address starts or ends with your pattern. A 4-character prefix averages ~1.1M attempts; 5 ~35M."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        row = ttk.Frame(self.body)
        row.pack(fill="x")
        self.prefix, r1 = field(row, "Prefix (a-z, 2-7)", width=18)
        r1.pack(side="left", padx=(0, 12))
        self.suffix, r2 = field(row, "Suffix (a-z, 2-7)", width=18)
        r2.pack(side="left", padx=(0, 12))
        r3 = ttk.Frame(row)
        ttk.Label(r3, text="Workers", style="Dim.TLabel").pack(anchor="w")
        self.workers = tk.IntVar(value=4)
        ttk.Spinbox(r3, from_=1, to=32, textvariable=self.workers, width=6).pack(anchor="w")
        r3.pack(side="left", padx=(0, 12))
        r4 = ttk.Frame(row)
        ttk.Label(r4, text="Timeout (s, 0 = none)", style="Dim.TLabel").pack(anchor="w")
        self.timeout = tk.IntVar(value=0)
        ttk.Spinbox(r4, from_=0, to=86400, textvariable=self.timeout, width=7).pack(anchor="w")
        r4.pack(side="left")

        acts = ttk.Frame(self.body)
        acts.pack(fill="x", pady=(16, 8))
        ttk.Button(acts, text="Mine", style="Accent.TButton", command=self.start).pack(side="left")
        self.stop_btn = ttk.Button(acts, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Save keys…", style="Quiet.TButton", command=self.save).pack(side="left", padx=(10, 0))

        self.out = text_area(self.body, height=12, mono=True, wrap="char")
        self.out._frame.pack(fill="both", expand=True)
        self.make_status_bar(self.body)

        self._stop = threading.Event()
        self._result: dict | None = None

    def start(self):
        if self.busy:
            return
        prefix, suffix = vv.normalize_pattern(self.prefix.get()), vv.normalize_pattern(self.suffix.get())
        if not prefix and not suffix:
            self.status("Enter a prefix or suffix.", "ember")
            return
        try:
            vv.validate_pattern(prefix, suffix)
        except Exception as exc:
            self.status(str(exc), "ember")
            return
        try:
            workers = max(1, min(32, int(self.workers.get())))
            timeout = int(self.timeout.get())
        except (tk.TclError, ValueError):
            workers, timeout = 4, 0

        expected = vv.expected_attempts(prefix, suffix)
        self.busy = True
        self._stop.clear()
        self.stop_btn.configure(state="normal")
        self.out.delete("1.0", "end")
        self.status(f"Mining for prefix '{prefix}' suffix '{suffix}' — expected ~{expected:,.0f} attempts.", "dim")

        def progress(attempts, elapsed):
            rate = attempts / elapsed if elapsed > 0 else 0
            eta = ""
            if rate > 0 and expected > attempts:
                eta = f" | ETA ~{format_eta((expected - attempts) / rate)}"
            self.runner.ui(self.status, f"{attempts:,} attempts | {elapsed:.1f}s | {rate:,.0f} keys/s{eta}", "dim")

        def work():
            return vv.mine(prefix, suffix, workers=workers, progress=progress,
                           should_stop=self._stop.is_set, timeout=timeout or None)

        def done(res):
            self.busy = False
            self.stop_btn.configure(state="disabled")
            self._result = res
            if not res:
                self.status("Stopped before a match was found.", "ember")
                return
            self.out.insert("1.0", "\n".join(f"{k}: {v}" for k, v in res.items()))
            self.prefix.set(""); self.suffix.set("")
            self.status(f"Found {res['address']} in {res['attempts']:,} attempts ({res['seconds']:.1f}s).", "moss")

        def fail(exc):
            self.busy = False
            self.stop_btn.configure(state="disabled")
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def stop(self):
        self._stop.set()
        self.status("Stopping after current batch…", "dim")

    def save(self):
        if not self._result:
            self.status("Mine a key first.", "ember")
            return
        d = filedialog.askdirectory(title="Choose a folder for the onion service keys")
        if not d:
            return
        folder = Path(d) / self._result["address"].removesuffix(".onion")
        folder.mkdir(parents=True, exist_ok=True)
        pk, sk = vv.decrypt_secret(self._result["secret_b64"])
        (folder / "hs_ed25519_secret_key").write_bytes(vv.tor_secret_key_file(sk, pk))
        (folder / "hs_ed25519_public_key").write_bytes(vv.tor_public_key_file(pk))
        (folder / "hostname").write_text(self._result["address"] + "\n", encoding="utf-8")
        (folder / "seed.hex").write_text(self._result["seed_hex"] + "\n", encoding="utf-8")
        self.status(f"Wrote Tor service files to {folder}", "moss")
