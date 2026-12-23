"""Tor v3 onion address generation and vanity prefix/suffix mining."""
from __future__ import annotations

import base64
import hashlib
import multiprocessing as mp
import os
import re
import time
from typing import Callable

from nacl.bindings import crypto_sign_seed_keypair

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
ONION_LEN = 56
VERSION = b"\x03"
SECRET_TAG = b"== ed25519v1-secret-key =="
PUBLIC_TAG = b"== ed25519v1-public-key =="


class VanityError(Exception):
    pass


def onion_address(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise VanityError("ed25519 public key must be 32 bytes")
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + VERSION).digest()[:2]
    return base64.b32encode(pubkey + checksum + VERSION).decode("ascii").lower().rstrip("=")


def keypair_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise VanityError("seed must be 32 bytes")
    return crypto_sign_seed_keypair(seed)


def generate_onion() -> dict[str, str]:
    seed = os.urandom(32)
    pk, sk = keypair_from_seed(seed)
    return {
        "seed_hex": seed.hex(),
        "secret_b64": base64.b64encode(sk).decode("ascii"),
        "pubkey_hex": pk.hex(),
        "address": onion_address(pk) + ".onion",
    }


def _tag_block(tag: bytes, key: bytes) -> bytes:
    header = tag + b"\x00" * (32 - len(tag))
    body = base64.b64encode(key)
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return header + b"\n" + b"\n".join(lines) + b"\n"


def tor_secret_key_file(sk64: bytes, pk32: bytes) -> bytes:
    """Contents for <HiddenServiceDir>/hs_ed25519_secret_key."""
    return _tag_block(SECRET_TAG, sk64)


def tor_public_key_file(pk32: bytes) -> bytes:
    return _tag_block(PUBLIC_TAG, pk32)


def normalize_pattern(text: str | None) -> str:
    return (text or "").strip().lower()


def validate_pattern(prefix: str, suffix: str) -> None:
    for label, part in (("prefix", prefix), ("suffix", suffix)):
        if part and not re.fullmatch(r"[a-z2-7]+", part):
            raise VanityError(f"{label} may only contain base32 characters a-z and 2-7")
    if len(prefix) + len(suffix) > ONION_LEN:
        raise VanityError("pattern longer than the 56-character address body")
    if prefix and suffix and len(prefix) + len(suffix) > ONION_LEN:
        raise VanityError("prefix + suffix overlap")


def expected_attempts(prefix: str, suffix: str) -> float:
    n = len(prefix) + len(suffix)
    if n == 0:
        return 1.0
    return float(32 ** n)


def _check(addr: str, prefix: str, suffix: str) -> bool:
    if prefix and not addr.startswith(prefix):
        return False
    if suffix and not addr.endswith(suffix):
        return False
    return True


def _search_batch(args: tuple[str, str, int]) -> tuple[dict | None, int]:
    prefix, suffix, limit = args
    for i in range(1, limit + 1):
        seed = os.urandom(32)
        pk, sk = keypair_from_seed(seed)
        addr = onion_address(pk)
        if _check(addr, prefix, suffix):
            return {
                "seed_hex": seed.hex(),
                "secret_b64": base64.b64encode(sk).decode("ascii"),
                "pubkey_hex": pk.hex(),
                "address": addr + ".onion",
                "attempts": i,
            }, i
    return None, limit


def mine(prefix: str = "", suffix: str = "", workers: int | None = None,
         progress: Callable[[int, float], None] | None = None,
         should_stop: Callable[[], bool] | None = None,
         timeout: float | None = None,
         batch: int = 4000) -> dict | None:
    """Mine an Ed25519 key whose .onion address matches prefix and/or suffix.

    progress(attempts, elapsed_seconds) is called after each batch.
    Returns None if stopped or timed out before a match.
    """
    prefix, suffix = normalize_pattern(prefix), normalize_pattern(suffix)
    validate_pattern(prefix, suffix)
    workers = workers or max(1, os.cpu_count() or 1)
    ctx = mp.get_context("spawn")
    start = time.monotonic()
    attempts = 0
    result = None
    with ctx.Pool(workers) as pool:
        try:
            while True:
                if should_stop and should_stop():
                    break
                if timeout is not None and time.monotonic() - start >= timeout:
                    break
                tasks = [(prefix, suffix, batch) for _ in range(workers)]
                found = None
                for res, tried in pool.imap_unordered(_search_batch, tasks):
                    attempts += tried
                    if res and found is None:
                        found = res
                if progress:
                    progress(attempts, time.monotonic() - start)
                if found:
                    found["attempts"] = attempts
                    found["seconds"] = time.monotonic() - start
                    result = found
                    break
        finally:
            pool.terminate()
    return result


def decrypt_secret(secret_b64: str) -> tuple[bytes, bytes]:
    """Recover (pk32, sk64) from a stored base64 secret."""
    sk = base64.b64decode(secret_b64)
    if len(sk) != 64:
        raise VanityError("secret key must be 64 bytes")
    return sk[32:], sk
