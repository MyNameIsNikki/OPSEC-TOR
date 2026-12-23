"""Hardening page - torrc snippet, proxychains and kill-switch generators."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from ..widgets import Page, text_area
from ...core import torrc as tc


class HardeningPage(Page):
    title = "Hardening"
    subtitle = "Generate a hardened torrc snippet, proxychains.conf and a kill-switch ruleset. Text only - OPSEC-TOR never applies changes to your system."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.nb = ttk.Notebook(self.body)
        self.nb.pack(fill="both", expand=True)
        self._build_torrc_tab()
        self._build_proxy_tab()
        self._build_firewall_tab()
        self.make_status_bar(self.body)

    # ------------------------------------------------------------ torrc tab
    def _build_torrc_tab(self):
        tab = ttk.Frame(self.nb, padding=14)
        self.nb.add(tab, text="torrc")

        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="SOCKS port", style="Dim.TLabel").pack(side="left")
        self.socks = tk.StringVar(value="9050")
        ttk.Entry(top, textvariable=self.socks, width=6).pack(side="left", padx=(6, 16))
        ttk.Label(top, text="Control port", style="Dim.TLabel").pack(side="left")
        self.control = tk.StringVar(value="9051")
        ttk.Entry(top, textvariable=self.control, width=6).pack(side="left", padx=(6, 16))
        ttk.Label(top, text="Log level", style="Dim.TLabel").pack(side="left")
        self.log_level = tk.StringVar(value="notice")
        ttk.Combobox(top, textvariable=self.log_level, values=["debug", "info", "notice", "warn", "err"],
                     width=8, state="readonly").pack(side="left", padx=(6, 0))

        flags = ttk.Frame(tab)
        flags.pack(fill="x", pady=(12, 0))
        self.strict_exit = tk.BooleanVar(value=True)
        self.ipv6 = tk.BooleanVar(value=True)
        self.client_only = tk.BooleanVar(value=True)
        self.isolate = tk.BooleanVar(value=True)
        self.bridges = tk.BooleanVar(value=False)
        for text, var in (("Country-limited exits", self.strict_exit), ("Disable IPv6", self.ipv6),
                          ("Client only", self.client_only), ("Isolate streams", self.isolate),
                          ("Use bridges", self.bridges)):
            ttk.Checkbutton(flags, text=text, variable=var).pack(side="left", padx=(0, 14))

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(12, 0))
        ttk.Label(row, text="Extra excluded nodes (comma separated)", style="Dim.TLabel").pack(anchor="w")
        self.exclude = tk.StringVar()
        ttk.Entry(row, textvariable=self.exclude).pack(fill="x", pady=(3, 0))

        ttk.Label(tab, text="Bridges: one per line, e.g. obfs4 <ip>:<port> <fingerprint> cert=<cert> iat-mode=0",
                  style="Dim.TLabel").pack(anchor="w", pady=(12, 3))
        self.bridge_text = text_area(tab, height=4, wrap="char")
        self.bridge_text._frame.pack(fill="x")

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(12, 8))
        ttk.Button(acts, text="Generate", style="Accent.TButton", command=self.gen_torrc).pack(side="left")
        ttk.Button(acts, text="Save as...", style="Quiet.TButton", command=self.save_torrc).pack(side="left", padx=(10, 0))

        self.torrc_out = text_area(tab, height=10, wrap="none")
        self.torrc_out._frame.pack(fill="both", expand=True)
        self._torrc_text = ""

    def gen_torrc(self):
        try:
            socks, control = int(self.socks.get()), int(self.control.get())
        except (tk.TclError, ValueError):
            self.status("Ports must be numbers.", "ember")
            return
        bridges = [line.strip() for line in self.bridge_text.get("1.0", "end").splitlines() if line.strip()]
        opts = tc.TorrcOptions(socks_port=socks, control_port=control, strict_exit=self.strict_exit.get(),
                               exclude_exit_nodes=self.exclude.get().strip(), use_bridges=self.bridges.get(),
                               bridges=bridges, disable_ipv6=self.ipv6.get(), client_only=self.client_only.get(),
                               isolate_streams=self.isolate.get(), log_level=self.log_level.get())
        try:
            self._torrc_text = tc.build_torrc(opts)
        except tc.TorrcError as exc:
            self.status(str(exc), "ember")
            return
        self._set(self.torrc_out, self._torrc_text)
        self.status("torrc snippet generated. Merge it under [torrc] or append to torrc.", "moss")

    def save_torrc(self):
        self._save_text(self._torrc_text, "torrc-fragment", [("torrc fragment", "*.conf"), ("All files", "*.*")], "torrc-opsec.conf")

    # ------------------------------------------------------- proxychains tab
    def _build_proxy_tab(self):
        tab = ttk.Frame(self.nb, padding=14)
        self.nb.add(tab, text="proxychains")

        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Chain", style="Dim.TLabel").pack(side="left")
        self.chain = tk.StringVar(value="strict")
        ttk.Combobox(top, textvariable=self.chain, values=["strict", "dynamic", "random"], width=10,
                     state="readonly").pack(side="left", padx=(6, 16))
        ttk.Label(top, text="SOCKS host", style="Dim.TLabel").pack(side="left")
        self.proxy_host = tk.StringVar(value="127.0.0.1")
        ttk.Entry(top, textvariable=self.proxy_host, width=15).pack(side="left", padx=(6, 16))
        ttk.Label(top, text="Port", style="Dim.TLabel").pack(side="left")
        self.proxy_port = tk.StringVar(value="9050")
        ttk.Entry(top, textvariable=self.proxy_port, width=6).pack(side="left", padx=(6, 16))
        ttk.Label(tab, text="Connect timeout (ms)", style="Dim.TLabel").pack(anchor="w", pady=(12, 0))
        self.proxy_timeout = tk.StringVar(value="8000")
        ttk.Entry(tab, textvariable=self.proxy_timeout, width=8).pack(anchor="w", pady=(3, 0))
        self.proxy_dns = tk.BooleanVar(value=True)
        ttk.Checkbutton(tab, text="Resolve DNS remotely through Tor (proxy_dns)", variable=self.proxy_dns).pack(anchor="w", pady=(10, 0))

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(12, 8))
        ttk.Button(acts, text="Generate", style="Accent.TButton", command=self.gen_proxy).pack(side="left")
        ttk.Button(acts, text="Save as...", style="Quiet.TButton", command=self.save_proxy).pack(side="left", padx=(10, 0))

        self.proxy_out = text_area(tab, height=10, wrap="none")
        self.proxy_out._frame.pack(fill="both", expand=True)
        self._proxy_text = ""

    def gen_proxy(self):
        try:
            text = tc.build_proxychains(self.chain.get(), int(self.proxy_port.get()), self.proxy_host.get(),
                                        self.proxy_dns.get(), int(self.proxy_timeout.get()))
        except (tc.TorrcError, ValueError) as exc:
            self.status(str(exc), "ember")
            return
        self._proxy_text = text
        self._set(self.proxy_out, text)
        self.status("proxychains.conf generated. Save as ~/.proxychains/proxychains.conf.", "moss")

    def save_proxy(self):
        self._save_text(self._proxy_text, "proxychains.conf", [("proxychains config", "*.conf"), ("All files", "*.*")], "proxychains.conf")

    # -------------------------------------------------------- kill-switch tab
    def _build_firewall_tab(self):
        tab = ttk.Frame(self.nb, padding=14)
        self.nb.add(tab, text="Kill-switch")

        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Platform", style="Dim.TLabel").pack(side="left")
        self.platform = tk.StringVar(value="nftables")
        ttk.Combobox(top, textvariable=self.platform, values=list(tc.FIREWALL_PLATFORMS), width=12,
                     state="readonly").pack(side="left", padx=(6, 16))
        ttk.Label(top, text="Tor SOCKS port", style="Dim.TLabel").pack(side="left")
        self.fw_port = tk.StringVar(value="9050")
        ttk.Entry(top, textvariable=self.fw_port, width=6).pack(side="left", padx=(6, 0))

        ttk.Label(tab, text="Outbound deny-by-default, loopback and Tor allowed. Review before applying as root.",
                  style="Dim.TLabel", wraplength=720, justify="left").pack(anchor="w", pady=(12, 0))

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(12, 8))
        ttk.Button(acts, text="Generate rules", style="Accent.TButton", command=self.gen_fw).pack(side="left")
        ttk.Button(acts, text="Save as...", style="Quiet.TButton", command=self.save_fw).pack(side="left", padx=(10, 0))

        self.fw_out = text_area(tab, height=14, wrap="none")
        self.fw_out._frame.pack(fill="both", expand=True)
        self._fw_text = ""

    def gen_fw(self):
        try:
            self._fw_text = tc.build_firewall_rules(self.platform.get(), int(self.fw_port.get()))
        except (tc.TorrcError, ValueError) as exc:
            self.status(str(exc), "ember")
            return
        self._set(self.fw_out, self._fw_text)
        self.status(f"{self.platform.get()} kill-switch rules generated.", "moss")

    def save_fw(self):
        name = {"nftables": "opsec-killswitch.nft", "ufw": "opsec-killswitch.sh", "windows": "opsec-killswitch.ps1", "pf": "opsec-killswitch.pf"}.get(self.platform.get(), "opsec-killswitch.txt")
        self._save_text(self._fw_text, "kill-switch rules", [("All files", "*.*")], name)

    # -------------------------------------------------------------- shared
    @staticmethod
    def _set(widget, text):
        widget.delete("1.0", "end")
        widget.insert("1.0", text)

    def _save_text(self, text, kind, filetypes, default_name):
        if not text:
            self.status(f"Generate the {kind} first.", "ember")
            return
        p = filedialog.asksaveasfilename(title=f"Save {kind}", initialfile=default_name, filetypes=filetypes)
        if not p:
            return
        Path(p).write_text(text, encoding="utf-8")
        self.status(f"Saved to {p}", "moss")
