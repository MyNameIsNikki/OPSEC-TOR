"""OpenPGP page: key generation, encrypt/decrypt, sign/verify."""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import theme as T
from ..widgets import Page, field, text_area
from ...core import pgp as pp
from ...core import qr as qrlib
from ...compat import ensure_imghdr
from ... import __version__

ensure_imghdr()


class PgpPage(Page):
    title = "OpenPGP"
    subtitle = "RSA key generation, text encryption, decryption, detached signatures and verification — all done locally with PGPy."

    def __init__(self, parent, app):
        super().__init__(parent, app)

        self.nb = ttk.Notebook(self.body)
        self.nb.pack(fill="both", expand=True)
        self._tab_keygen()
        self._tab_crypt()
        self._tab_sign()
        self.make_status_bar(self.body)

    # ------------------------------------------------------------ keys tab
    def _tab_keygen(self):
        tab = ttk.Frame(self.nb, padding=(0, 16, 0, 0))
        self.nb.add(tab, text="Keys")

        row = ttk.Frame(tab)
        row.pack(fill="x")
        self.kg_name, r1 = field(row, "Name", width=28)
        r1.pack(side="left", padx=(0, 12))
        self.kg_email, r2 = field(row, "Email (optional)", width=28)
        r2.pack(side="left", padx=(0, 12))
        self.kg_pass, r3 = field(row, "Key passphrase (optional)", show="•", width=24)
        r3.pack(side="left", padx=(0, 12))
        r4 = ttk.Frame(row)
        ttk.Label(r4, text="Bits", style="Dim.TLabel").pack(anchor="w")
        self.kg_bits = tk.StringVar(value="3072")
        ttk.Combobox(r4, textvariable=self.kg_bits, values=["2048", "3072", "4096"], width=6, state="readonly").pack(pady=(3, 0))
        r4.pack(side="left")

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(14, 8))
        ttk.Button(acts, text="Generate keypair", style="Accent.TButton", command=self.keygen).pack(side="left")
        ttk.Button(acts, text="Save private key…", command=lambda: self._save(tab, self.priv_out, "private.asc")).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Save public key…", command=lambda: self._save(tab, self.pub_out, "public.asc")).pack(side="left", padx=(6, 0))
        ttk.Button(acts, text="Inspect key", command=self.inspect).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="QR paper backup…", command=self.qr_backup).pack(side="left", padx=(10, 0))
        self.pb = ttk.Progressbar(acts, mode="indeterminate", length=110)
        self.pb.pack(side="left", padx=(14, 0))

        self.priv_out = text_area(tab, height=7, mono=True, wrap="none")
        self.priv_out._frame.pack(fill="both", expand=True, pady=(6, 8))
        self.pub_out = text_area(tab, height=6, mono=True, wrap="none")
        self.pub_out._frame.pack(fill="both", expand=True)

    def _save(self, parent, widget, default):
        data = widget.get("1.0", "end").strip()
        if not data:
            self.status("Nothing to save yet.", "ember")
            return
        p = filedialog.asksaveasfilename(parent=parent, initialfile=default, defaultextension=".asc",
                                          filetypes=[("ASCII-armored key", "*.asc"), ("All files", "*.*")])
        if p:
            Path(p).write_text(data + "\n", encoding="utf-8")
            self.status(f"Saved {p}", "moss")

    def keygen(self):
        if self.busy:
            return
        name = self.kg_name.get().strip()
        if not name:
            self.status("Enter a name for the key.", "ember")
            return
        bits = int(self.kg_bits.get())
        email, pw = self.kg_email.get().strip(), self.kg_pass.get()
        self.busy = True
        self.pb.start(12)
        self.status("Generating RSA keypair — this can take a few seconds…", "dim")

        def work():
            return pp.generate_key(name, email=email, passphrase=pw, bits=bits)

        def done(result):
            self.busy = False
            self.pb.stop()
            priv, pub = result
            self.priv_out.delete("1.0", "end"); self.priv_out.insert("1.0", priv)
            self.pub_out.delete("1.0", "end"); self.pub_out.insert("1.0", pub)
            self.status(f"Generated {bits}-bit RSA key for {name}.", "moss")

        def fail(exc):
            self.busy = False
            self.pb.stop()
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def inspect(self):
        src = self.pub_out.get("1.0", "end").strip() or self.priv_out.get("1.0", "end").strip()
        if not src:
            self.status("No key in either box.", "ember")
            return
        try:
            info = pp.key_info(src)
        except Exception as exc:
            self.status(str(exc), "ember")
            return
        lines = []
        for k, v in info.items():
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            lines.append(f"{k}: {v}")
        self.status(" | ".join(lines), "moss")

    def qr_backup(self):
        pub = self.pub_out.get("1.0", "end").strip()
        priv = self.priv_out.get("1.0", "end").strip()
        if not pub and not priv:
            self.status("Generate a keypair or paste an armored key first.", "ember")
            return
        if priv and not pub:
            if not messagebox.askyesno("Private key backup",
                                       "Only a private key is present. Print its QR sheets as an encrypted/offline backup?",
                                       parent=self):
                return
        target = filedialog.askdirectory(parent=self, title="Folder for QR backup sheets")
        if not target:
            return
        if pub:
            data, kind, label = pub, "public", "OPSEC-TOR PGP public key"
        else:
            data, kind, label = priv, "private", "OPSEC-TOR PGP PRIVATE key"
        if self.busy:
            return
        self.busy = True
        self.pb.start(12)
        self.status(f"Rendering QR sheets for {kind} key…", "ember")

        def work():
            return qrlib.render_sheet(data + "\n", target, prefix=f"pgp-{kind}", error="m", label=label)

        def done(paths):
            self.busy = False
            self.pb.stop()
            self.status(f"Wrote {len(paths)} QR sheet(s) to {target} — print and store offline.", "moss")

        def fail(exc):
            self.busy = False
            self.pb.stop()
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    # ------------------------------------------------------------ crypto tab
    def _tab_crypt(self):
        tab = ttk.Frame(self.nb, padding=(0, 16, 0, 0))
        self.nb.add(tab, text="Encrypt / Decrypt")

        self.c_pub, r1 = field(tab, "Public key (ASCII armored) for encryption", width=72)
        r1.pack(fill="x", pady=(0, 10))
        self.c_priv, r2 = field(tab, "Private key (for decryption)", width=72)
        r2.pack(fill="x", pady=(0, 10))
        self.c_pass, r3 = field(tab, "Private key passphrase", show="•", width=36)
        r3.pack(anchor="w", pady=(0, 10))

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(0, 8))
        ttk.Button(acts, text="Encrypt text ↓", style="Accent.TButton", command=self.encrypt).pack(side="left")
        ttk.Button(acts, text="Decrypt text ↓", command=self.decrypt).pack(side="left", padx=(10, 0))
        ttk.Button(acts, text="Swap input/output", style="Quiet.TButton", command=self.swap).pack(side="left", padx=(10, 0))

        ttk.Label(tab, text="Plaintext / ciphertext", style="Dim.TLabel").pack(anchor="w")
        self.c_io = text_area(tab, height=9, mono=True, wrap="word")
        self.c_io._frame.pack(fill="both", expand=True, pady=(4, 0))

    def swap(self):
        txt = self.c_io.get("1.0", "end").strip()
        self.c_io.delete("1.0", "end")
        self.c_io.insert("1.0", txt)
        self.status("Moved output to input.", "dim")

    def encrypt(self):
        if self.busy:
            return
        pub = self.c_pub.get().strip()
        text = self.c_io.get("1.0", "end").strip()
        if not pub or not text:
            self.status("Need a public key and some text.", "ember")
            return
        self.busy = True
        self.status("Encrypting…", "dim")

        def work():
            return pp.encrypt_text(pub, text)

        def done(out):
            self.busy = False
            self.c_io.delete("1.0", "end"); self.c_io.insert("1.0", out)
            self.status("Encrypted.", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def decrypt(self):
        if self.busy:
            return
        priv = self.c_priv.get().strip()
        text = self.c_io.get("1.0", "end").strip()
        if not priv or not text:
            self.status("Need a private key and ciphertext.", "ember")
            return
        self.busy = True
        self.status("Decrypting…", "dim")
        pw = self.c_pass.get()

        def work():
            return pp.decrypt_text(priv, pw, text)

        def done(out):
            self.busy = False
            self.c_io.delete("1.0", "end"); self.c_io.insert("1.0", out)
            self.status("Decrypted.", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    # ------------------------------------------------------------ sign tab
    def _tab_sign(self):
        tab = ttk.Frame(self.nb, padding=(0, 16, 0, 0))
        self.nb.add(tab, text="Sign / Verify")

        self.s_priv, r1 = field(tab, "Signer private key", width=72)
        r1.pack(fill="x", pady=(0, 10))
        self.s_pub, r2 = field(tab, "Signer public key (for verification)", width=72)
        r2.pack(fill="x", pady=(0, 10))
        self.s_pass, r3 = field(tab, "Private key passphrase", show="•", width=36)
        r3.pack(anchor="w", pady=(0, 10))

        acts = ttk.Frame(tab)
        acts.pack(fill="x", pady=(0, 8))
        ttk.Button(acts, text="Sign message", style="Accent.TButton", command=self.sign).pack(side="left")
        ttk.Button(acts, text="Verify signature", command=self.verify).pack(side="left", padx=(10, 0))

        ttk.Label(tab, text="Message", style="Dim.TLabel").pack(anchor="w")
        self.s_msg = text_area(tab, height=6, mono=True, wrap="word")
        self.s_msg._frame.pack(fill="both", expand=True, pady=(4, 8))
        ttk.Label(tab, text="Detached signature (armored)", style="Dim.TLabel").pack(anchor="w")
        self.s_sig = text_area(tab, height=5, mono=True, wrap="word")
        self.s_sig._frame.pack(fill="both", expand=True, pady=(4, 0))

    def sign(self):
        if self.busy:
            return
        priv = self.s_priv.get().strip()
        msg = self.s_msg.get("1.0", "end").rstrip("\n")
        if not priv or not msg:
            self.status("Need a private key and a message.", "ember")
            return
        self.busy = True
        self.status("Signing…", "dim")
        pw = self.s_pass.get()

        def work():
            return pp.sign_text(priv, pw, msg)

        def done(out):
            self.busy = False
            self.s_sig.delete("1.0", "end"); self.s_sig.insert("1.0", out)
            self.status("Signed.", "moss")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)

    def verify(self):
        if self.busy:
            return
        pub = self.s_pub.get().strip()
        msg = self.s_msg.get("1.0", "end").rstrip("\n")
        sig = self.s_sig.get("1.0", "end").strip()
        if not pub or not msg or not sig:
            self.status("Need public key, message and signature.", "ember")
            return
        self.busy = True
        self.status("Verifying…", "dim")

        def work():
            return pp.verify_text(pub, msg, sig)

        def done(ok):
            self.busy = False
            self.status("Signature VALID." if ok else "Signature INVALID.", "moss" if ok else "ember")

        def fail(exc):
            self.busy = False
            self.status(str(exc), "ember")

        self.runner.run(work, done, fail)
