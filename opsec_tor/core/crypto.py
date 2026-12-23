"""Authenticated file encryption: XChaCha20-Poly1305 secretstream + Argon2id.

Container layout:
    magic       8 bytes  b"OPSEC01\\x00"
    salt       16 bytes  Argon2id salt
    stream hdr 24 bytes  secretstream header
    frames      ...      pushed chunks, last frame carries TAG_FINAL
"""
from __future__ import annotations

import os
from pathlib import Path

from nacl import pwhash
from nacl.bindings import (
    crypto_secretstream_xchacha20poly1305_HEADERBYTES as _HDR,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL as _TAG_FINAL,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE as _TAG_MSG,
    crypto_secretstream_xchacha20poly1305_init_pull as _init_pull,
    crypto_secretstream_xchacha20poly1305_init_push as _init_push,
    crypto_secretstream_xchacha20poly1305_pull as _pull,
    crypto_secretstream_xchacha20poly1305_push as _push,
    crypto_secretstream_xchacha20poly1305_state as _State,
)
from nacl.exceptions import CryptoError as _NaclError
from nacl.secret import Aead

MAGIC = b"OPSEC01\x00"
SALT_BYTES = 16
CHUNK = 64 * 1024
KDF_OPS = 3
KDF_MEM = 128 * 1024 * 1024
EXT = ".opsec"


class CryptoError(Exception):
    """Raised on wrong password, corrupted container, or tampered data."""


def derive_key(password: str | bytes, salt: bytes) -> bytes:
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        raise CryptoError("empty password")
    return pwhash.argon2id.kdf(
        32, password, salt, opslimit=KDF_OPS, memlimit=KDF_MEM
    )


def encrypt_bytes(data: bytes, password: str | bytes) -> bytes:
    salt = os.urandom(SALT_BYTES)
    key = derive_key(password, salt)
    nonce = os.urandom(24)
    return salt + nonce + Aead(key).encrypt(data, nonce)


def decrypt_bytes(blob: bytes, password: str | bytes) -> bytes:
    if len(blob) < SALT_BYTES + 24 + 16:
        raise CryptoError("truncated container")
    salt, nonce, ct = blob[:SALT_BYTES], blob[SALT_BYTES:SALT_BYTES + 24], blob[SALT_BYTES + 24:]
    key = derive_key(password, salt)
    try:
        return Aead(key).decrypt(ct, nonce)
    except _NaclError as exc:
        raise CryptoError("wrong password or corrupted data") from exc


def encrypt_file(src: str | os.PathLike, dst: str | os.PathLike, password: str | bytes,
                 progress=None) -> Path:
    src, dst = Path(src), Path(dst)
    salt = os.urandom(SALT_BYTES)
    key = derive_key(password, salt)
    stream = _State()
    header = _init_push(stream, key)
    total = src.stat().st_size or 1
    done = 0
    tmp = dst.with_name(dst.name + ".part")
    try:
        with open(src, "rb") as fin, open(tmp, "wb") as fout:
            fout.write(MAGIC)
            fout.write(salt)
            fout.write(header)
            while True:
                chunk = fin.read(CHUNK)
                if not chunk:
                    tag = _TAG_FINAL
                    ct = _push(stream, b"", tag=tag)
                    fout.write(len(ct).to_bytes(4, "big") + ct)
                    break
                tag = _TAG_MSG
                ct = _push(stream, chunk, tag=tag)
                fout.write(len(ct).to_bytes(4, "big") + ct)
                done += len(chunk)
                if progress:
                    progress(min(done / total, 1.0))
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dst


def decrypt_file(src: str | os.PathLike, dst: str | os.PathLike, password: str | bytes,
                 progress=None) -> Path:
    src, dst = Path(src), Path(dst)
    size = src.stat().st_size
    total = max(size - len(MAGIC) - SALT_BYTES - _HDR, 1)
    tmp = dst.with_name(dst.name + ".part")
    try:
        with open(src, "rb") as fin:
            if fin.read(len(MAGIC)) != MAGIC:
                raise CryptoError("not an OPSEC-TOR container")
            salt = fin.read(SALT_BYTES)
            if len(salt) != SALT_BYTES:
                raise CryptoError("truncated header")
            header = fin.read(_HDR)
            if len(header) != _HDR:
                raise CryptoError("truncated header")
            key = derive_key(password, salt)
            try:
                stream = _State()
                _init_pull(stream, header, key)
            except _NaclError as exc:
                raise CryptoError("invalid stream header") from exc
            processed = 0
            with open(tmp, "wb") as fout:
                while True:
                    size_bytes = fin.read(4)
                    if len(size_bytes) < 4:
                        raise CryptoError("truncated ciphertext")
                    flen = int.from_bytes(size_bytes, "big")
                    if flen < 17 or flen > CHUNK + 32:
                        raise CryptoError("corrupted frame size")
                    frame = fin.read(flen)
                    if len(frame) != flen:
                        raise CryptoError("truncated ciphertext")
                    try:
                        plain, tag = _pull(stream, frame)
                    except _NaclError as exc:
                        raise CryptoError("wrong password or corrupted data") from exc
                    fout.write(plain)
                    processed += len(frame)
                    if progress:
                        progress(min(processed / total, 1.0))
                    if tag == _TAG_FINAL:
                        if fin.read(1):
                            raise CryptoError("trailing data after final frame")
                        break
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dst


def encrypt_folder(src_dir: str | os.PathLike, password: str | bytes,
                   progress=None) -> Path:
    """Pack a directory into a single .opsec archive (tar -> stream encrypt)."""
    import tarfile
    import tempfile

    src_dir = Path(src_dir)
    dst = src_dir.with_name(src_dir.name + EXT)
    with tempfile.TemporaryDirectory() as td:
        tar_path = Path(td) / "data.tar"
        with tarfile.open(tar_path, "w") as tf:
            for p in sorted(src_dir.rglob("*")):
                tf.add(p, arcname=p.relative_to(src_dir), recursive=False)
        return encrypt_file(tar_path, dst, password, progress)


def decrypt_folder(src: str | os.PathLike, dst_dir: str | os.PathLike,
                   password: str | bytes, progress=None) -> Path:
    import tarfile
    import tempfile

    dst_dir = Path(dst_dir)
    with tempfile.TemporaryDirectory() as td:
        tar_path = Path(td) / "data.tar"
        decrypt_file(src, tar_path, password, progress)
        dst_dir.mkdir(parents=True, exist_ok=True)
        root = dst_dir.resolve()
        with tarfile.open(tar_path, "r") as tf:
            for member in tf.getmembers():
                target = (root / member.name).resolve()
                if root not in target.parents and target != root:
                    raise CryptoError("unsafe archive path")
            tf.extractall(dst_dir, filter="data")
    return dst_dir
