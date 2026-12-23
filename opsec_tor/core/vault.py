"""Encrypted local vault (JSON -> XChaCha20 + Argon2id via core.crypto)."""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import crypto

VAULT_MAGIC = b"OPSECVAULT1\x00"
KINDS = ("password", "note", "totp", "seed")


class VaultError(Exception):
    pass


@dataclass
class Entry:
    kind: str = "password"
    title: str = ""
    username: str = ""
    secret: str = ""
    notes: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)

    def touch(self) -> None:
        self.updated = time.time()


class Vault:
    def __init__(self, entries: list[Entry] | None = None):
        self.entries: list[Entry] = entries or []

    def add(self, kind: str, title: str, secret: str = "", username: str = "", notes: str = "") -> Entry:
        if kind not in KINDS:
            raise VaultError(f"unknown kind: {kind}")
        if not title.strip():
            raise VaultError("title is required")
        entry = Entry(kind=kind, title=title.strip(), username=username, secret=secret, notes=notes)
        self.entries.append(entry)
        return entry

    def get(self, entry_id: str) -> Entry | None:
        return next((e for e in self.entries if e.id == entry_id), None)

    def update(self, entry_id: str, **fields) -> Entry:
        entry = self.get(entry_id)
        if entry is None:
            raise VaultError("entry not found")
        for key, value in fields.items():
            if key in {"kind", "title", "username", "secret", "notes"}:
                setattr(entry, key, value)
        entry.touch()
        return entry

    def delete(self, entry_id: str) -> bool:
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        return len(self.entries) != before

    def search(self, query: str) -> list[Entry]:
        q = (query or "").lower().strip()
        if not q:
            return list(self.entries)
        return [e for e in self.entries if q in e.title.lower() or q in e.username.lower() or q in e.notes.lower()]

    def to_bytes(self) -> bytes:
        payload = {"version": 1, "entries": [asdict(e) for e in self.entries]}
        return json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes) -> "Vault":
        try:
            payload = json.loads(data.decode("utf-8"))
            entries = [Entry(**item) for item in payload.get("entries", [])]
        except Exception as exc:
            raise VaultError("vault data is corrupted") from exc
        return cls(entries)


def save(path: str | os.PathLike, vault: Vault, password: str) -> Path:
    if not password:
        raise VaultError("vault password is required")
    dst = Path(path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    blob = VAULT_MAGIC + crypto.encrypt_bytes(vault.to_bytes(), password)
    tmp = dst.with_name(dst.name + ".part")
    tmp.write_bytes(blob)
    os.replace(tmp, dst)
    return dst


def load(path: str | os.PathLike, password: str) -> Vault:
    src = Path(path)
    if not src.exists():
        raise VaultError("vault file does not exist")
    blob = src.read_bytes()
    if not blob.startswith(VAULT_MAGIC):
        raise VaultError("not an OPSEC vault file")
    try:
        data = crypto.decrypt_bytes(blob[len(VAULT_MAGIC):], password)
    except crypto.CryptoError as exc:
        raise VaultError("wrong password or corrupted vault") from exc
    return Vault.from_bytes(data)
