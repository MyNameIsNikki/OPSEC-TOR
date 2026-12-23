"""Tor exit check page — one request, plain answer."""
from __future__ import annotations

import os
from tkinter import ttk

from ..widgets import Page, field, text_area
from ...core import leaks as ll


class TorCheckPage(Page):
    title = "Tor check"
    subtitle = "Asks check.torproject.org whether this connection exits through the Tor network. Uses the proxy from the field, OPSEC_SOCKS_PROXY, or the system environment."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.proxy, row = field(self.body, "SOCKS proxy (e.g. socks5h://127.0.0.1:9150 for Tor Browser, 9050 for system tor)", width=68)
        row.pack(fill="x")

        acts = ttk.Frame(self.body)
        acts.pack(fill="x", pady=(16, 10))
        ttk.Button(acts, text="Am I on Tor?", style="Accent.TButton", command=self.run).pack(side="left")

        self.big = ttk.Label(self.body, text="—", style="Title.TLabel")
        self.big.pack(anchor="w", pady=(10, 6))
        self.out = text_area(self.body, height=8, mono=True, wrap="word")
        self.out._frame.pack(fill="both", expand=True)
        self.make_status_bar(self.body)

    def run(self):
        if self.busy:
            return
        proxy = self.proxy.get().strip() or None
        self.busy = True
        self.big.configure(text="…")
        self.out.delete("1.0", "end")
        self.status("Contacting check.torproject.org…", "dim")

        def work():
            return ll.check_tor(proxy=proxy)

        def done(res):
            self.busy = False
            is_tor = bool(res.get("is_tor"))
            self.big.configure(text="TOR" if is_tor else "NOT TOR")
            lines = [f"is_tor : {is_tor}", f"ip     : {res.get('ip')}"]
            env = ll.proxy_env()
            if env:
                lines.append("env    : " + ", ".join(f"{k}={v}" for k, v in env.items()))
            lines.append("source : Tor Project check API")
            self.out.insert("1.0", "\n".join(lines))
            self.status("Exiting via Tor." if is_tor else "Direct connection — not Tor.", "moss" if is_tor else "ember")

        def fail(exc):
            self.busy = False
            self.big.configure(text="—")
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
