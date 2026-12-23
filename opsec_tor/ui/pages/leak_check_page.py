"""Leak check page — Tor status, IP, DNS, STUN, environment."""
from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk

from .. import theme as T
from ..widgets import Page, field, text_area
from ...core import leaks as ll


class LeakCheckPage(Page):
    title = "Leak check"
    subtitle = "Shows what the network sees: Tor exit status, public IP, DNS resolvers observed by bash.ws, and the address UDP STUN servers answer with."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.proxy, row = field(self.body, "SOCKS proxy (optional, e.g. socks5h://127.0.0.1:9050). Empty = use environment only.", width=60)
        row.pack(fill="x")

        acts = ttk.Frame(self.body)
        acts.pack(fill="x", pady=(16, 8))
        ttk.Button(acts, text="Run full check", style="Accent.TButton", command=self.run).pack(side="left")
        ttk.Label(acts, text="Queries torproject.org, ipify, bash.ws and public STUN servers.",
                  style="Faint.TLabel").pack(side="left", padx=(14, 0))

        self.pb = ttk.Progressbar(self.body, mode="indeterminate", length=180)
        self.pb.pack(anchor="w", pady=(4, 8))
        self.out = text_area(self.body, height=18, mono=True, wrap="word")
        self.out._frame.pack(fill="both", expand=True)
        self.make_status_bar(self.body)

    def run(self):
        if self.busy:
            return
        proxy = self.proxy.get().strip() or None
        self.busy = True
        self.pb.start(12)
        self.out.delete("1.0", "end")
        self.status("Running checks — some probes can take ~15 s…", "dim")

        def work():
            return ll.full_report(proxy=proxy)

        def done(rep):
            self.busy = False
            self.pb.stop()
            self._render(rep)

        def fail(exc):
            self.busy = False
            self.pb.stop()
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def _render(self, rep: dict):
        out = []
        tor = rep.get("tor") or {}
        if tor:
            out.append(f"Tor exit      : {'YES' if tor.get('is_tor') else 'no'}")
        out.append(f"Public IP     : {rep.get('public_ip') or 'unknown'}")

        dns = rep.get("dns") or {}
        servers = dns.get("dns_servers") or []
        out.append(f"DNS resolvers : {len(servers)} seen")
        for s in servers[:12]:
            out.append(f"    {s.get('ip', '?'):<16} {s.get('asn', ''):<10} {s.get('country', '')}")

        stun = rep.get("stun") or {}
        out.append(f"STUN (UDP)    : {', '.join(stun.get('ips') or []) or 'no response'}")

        host = rep.get("host") or {}
        out.append(f"Local IP      : {rep.get('local')}")
        out.append(f"Hostname      : {host.get('hostname', '?')}")
        out.append(f"System DNS    : {', '.join(rep.get('system_dns') or []) or 'n/a'}")
        env = rep.get("env_proxy") or {}
        out.append("Proxy env     : " + (", ".join(f"{k}={v}" for k, v in env.items()) or "none"))
        errs = rep.get("errors") or {}
        if errs:
            out.append("")
            out.extend(f"[warn] {k}: {v}" for k, v in errs.items())

        ip = rep.get("public_ip")
        stun_ip = (stun.get("ips") or [None])[0]
        verdict = []
        if tor.get("is_tor"):
            verdict.append("traffic appears to exit via Tor")
        elif tor:
            verdict.append("NOT via Tor")
        if stun_ip and ip and stun_ip != ip:
            verdict.append("UDP address differs from HTTP address (possible WebRTC/STUN leak or VPN split)")
        if verdict:
            out.append("")
            out.append("Verdict: " + "; ".join(verdict))

        self.out.insert("1.0", "\n".join(out))
        self.status("Check complete.", "moss")
