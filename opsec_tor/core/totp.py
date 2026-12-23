"""RFC 4648 base32 secrets and RFC 6238 TOTP (SHA-1, 6 digits, 30 s)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
import urllib.parse


class TotpError(ValueError):
    pass


def generate_secret(length: int = 20) -> str:
    """Random base32 secret without padding (length bytes of entropy)."""
    if length < 10:
        raise TotpError("secret must be at least 10 bytes")
    return base64.b32encode(os.urandom(length)).decode("ascii").rstrip("=")


def normalize_secret(secret: str) -> bytes:
    raw = "".join((secret or "").upper().replace(" ", "").replace("-", "").split())
    if not raw:
        raise TotpError("empty secret")
    pad = "=" * ((8 - len(raw) % 8) % 8)
    try:
        return base64.b32decode(raw + pad)
    except Exception as exc:
        raise TotpError("secret is not valid base32") from exc


def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    if counter < 0:
        raise TotpError("negative counter")
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret: str, timestamp: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = normalize_secret(secret)
    ts = time.time() if timestamp is None else timestamp
    return hotp(key, int(ts // step), digits)


def time_remaining(timestamp: float | None = None, step: int = 30) -> int:
    ts = time.time() if timestamp is None else timestamp
    return step - int(ts) % step


def verify(secret: str, code: str, window: int = 1, timestamp: float | None = None, step: int = 30, digits: int = 6) -> bool:
    key = normalize_secret(secret)
    ts = time.time() if timestamp is None else timestamp
    counter = int(ts // step)
    code = (code or "").strip().replace(" ", "")
    if len(code) != digits or not code.isdigit():
        return False
    return any(hmac.compare_digest(hotp(key, counter + d, digits), code) for d in range(-window, window + 1))


def provisioning_uri(secret: str, account: str, issuer: str = "OPSEC-TOR") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}", safe="")
    normalized = base64.b32encode(normalize_secret(secret)).decode("ascii").rstrip("=")
    params = urllib.parse.urlencode({"secret": normalized, "issuer": issuer, "algorithm": "SHA1", "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{params}"
