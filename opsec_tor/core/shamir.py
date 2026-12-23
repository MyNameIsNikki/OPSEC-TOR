"""Shamir secret sharing over GF(256) with a self-describing text share format."""
from __future__ import annotations

import base64
import hashlib
import secrets

_POLY = 0x11B


class ShamirError(Exception):
    """Raised on invalid share data or parameters."""


def _build_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x = x ^ (x << 1)
        if x & 0x100:
            x ^= _POLY
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_EXP, _LOG = _build_tables()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ShamirError("division by zero in field")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval(poly: list[int], x: int) -> int:
    acc = 0
    for coeff in reversed(poly):
        acc = _mul(acc, x) ^ coeff
    return acc


def split_bytes(secret: bytes, threshold: int, total: int) -> list[bytes]:
    if len(secret) < 1:
        raise ShamirError("secret is empty")
    if total < 2 or total > 255:
        raise ShamirError("share count must be between 2 and 255")
    if threshold < 2 or threshold > total:
        raise ShamirError("threshold must be between 2 and the share count")
    shares = [bytearray([i + 1]) for i in range(total)]
    for byte in secret:
        coeffs = [byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for i in range(total):
            shares[i].append(_eval(coeffs, i + 1))
    return [bytes(s) for s in shares]


def combine_bytes(shares: list[bytes]) -> bytes:
    if len(shares) < 2:
        raise ShamirError("need at least two shares")
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs):
        raise ShamirError("duplicate share index")
    if any(x == 0 for x in xs):
        raise ShamirError("invalid share index 0")
    length = len(shares[0])
    if any(len(s) != length for s in shares):
        raise ShamirError("shares have mismatched lengths")
    out = bytearray()
    for pos in range(1, length):
        acc = 0
        for i, si in enumerate(shares):
            xi = xs[i]
            num = 1
            den = 1
            for j, sj in enumerate(xs):
                if i == j:
                    continue
                num = _mul(num, sj)
                den = _mul(den, xi ^ sj)
            acc ^= _mul(si[pos], _div(num, den))
        out.append(acc)
    return bytes(out)


def _checksum(version: int, threshold: int, x: int, data: bytes) -> str:
    h = hashlib.sha256(bytes([version, threshold, x]) + data).hexdigest()
    return h[:8]


def encode_share(threshold: int, raw: bytes, version: int = 1) -> str:
    if len(raw) < 2:
        raise ShamirError("share too short")
    x = raw[0]
    body = base64.b32encode(raw).decode("ascii").rstrip("=")
    chk = _checksum(version, threshold, x, raw)
    return f"OPSEC-SHARE|{version}|{threshold}|{x}|{body}|{chk}"


def decode_share(text: str) -> tuple[int, int, bytes]:
    """Returns (version, threshold, raw_share_bytes)."""
    cleaned = "".join((text or "").split())
    parts = cleaned.split("|")
    if len(parts) != 6 or parts[0] != "OPSEC-SHARE":
        raise ShamirError("not an OPSEC-SHARE line")
    try:
        version = int(parts[1])
        threshold = int(parts[2])
        x = int(parts[3])
    except ValueError as exc:
        raise ShamirError("malformed share header") from exc
    if version != 1:
        raise ShamirError(f"unsupported share version {version}")
    body = parts[4].upper()
    pad = "=" * ((8 - len(body) % 8) % 8)
    try:
        raw = base64.b32decode(body + pad, casefold=True)
    except Exception as exc:
        raise ShamirError("share payload is not valid base32") from exc
    if not raw or raw[0] != x:
        raise ShamirError("share index does not match payload")
    if _checksum(version, threshold, x, raw) != parts[5].lower():
        raise ShamirError("share checksum mismatch (typo or corrupted copy)")
    if threshold < 2:
        raise ShamirError("invalid threshold in share")
    return version, threshold, raw


def split_text(text: str, threshold: int, total: int) -> list[str]:
    raw = split_bytes(text.encode("utf-8"), threshold, total)
    return [encode_share(threshold, r) for r in raw]


def recover_text(shares: list[str]) -> str:
    raws = []
    thresholds = set()
    for line in shares:
        if not line or not line.strip():
            continue
        _, threshold, raw = decode_share(line)
        thresholds.add(threshold)
        raws.append(raw)
    if len(raws) < 2:
        raise ShamirError("give at least two shares")
    if len(thresholds) != 1:
        raise ShamirError("shares belong to different splits (threshold mismatch)")
    threshold = thresholds.pop()
    if len(raws) < threshold:
        raise ShamirError(f"need {threshold} shares, got {len(raws)}")
    return combine_bytes(raws).decode("utf-8")


def summarize(shares: list[str]) -> dict:
    """Quick metadata about a set of shares without recovering the secret."""
    out = {"total": 0, "threshold": None, "indexes": [], "errors": []}
    for i, line in enumerate(shares):
        if not line or not line.strip():
            continue
        try:
            _, threshold, raw = decode_share(line)
        except ShamirError as exc:
            out["errors"].append(f"share #{i + 1}: {exc}")
            continue
        out["total"] += 1
        out["threshold"] = threshold
        out["indexes"].append(raw[0])
    return out
