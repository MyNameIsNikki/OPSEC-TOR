"""Have I Been Pwned range API check using k-anonymity.

Only the first five hex characters of the SHA-1 digest leave the machine;
the suffix is matched locally, so the password itself is never transmitted.
"""
from __future__ import annotations

import hashlib

import requests

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "OPSEC-TOR/1.1"
DEFAULT_TIMEOUT = 12


class HibpError(Exception):
    """Breach-check request failed."""


def digest_password(password: str) -> tuple[str, str]:
    """Return (prefix5, suffix35) of the upper-case SHA-1 hex digest."""
    if not isinstance(password, str):
        raise HibpError("password must be a string")
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_body(body: str, suffix: str) -> int:
    """Find the suffix in an HIBP range response and return its count (0 if absent)."""
    suffix = suffix.strip().upper()
    for line in body.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        candidate, _, raw_count = line.partition(":")
        if candidate.strip().upper() == suffix:
            try:
                return max(0, int(raw_count.strip()))
            except ValueError:
                return 0
    return 0


def range_lookup(prefix: str, session=None, timeout: float = DEFAULT_TIMEOUT,
                 proxy: str | None = None, extra_padding: bool = True) -> str:
    """Fetch the raw range body for a 5-character SHA-1 prefix."""
    prefix = prefix.strip().upper()
    if len(prefix) != 5:
        raise HibpError("prefix must be exactly 5 hex characters")
    headers = {"User-Agent": USER_AGENT}
    if extra_padding:
        headers["Add-Padding"] = "true"
    proxies = {"http": proxy, "https": proxy} if proxy else None
    getter = session.get if session is not None else requests.get
    try:
        resp = getter(API_URL + prefix, headers=headers, timeout=timeout, proxies=proxies)
    except requests.RequestException as exc:
        raise HibpError(f"range request failed: {exc}") from exc
    if resp.status_code != 200:
        raise HibpError(f"HIBP returned HTTP {resp.status_code}")
    return resp.text


def check_password(password: str, session=None, timeout: float = DEFAULT_TIMEOUT,
                   proxy: str | None = None, extra_padding: bool = True) -> dict:
    """Return {'prefix', 'count', 'pwned'} for a password without revealing it."""
    prefix, suffix = digest_password(password)
    body = range_lookup(prefix, session=session, timeout=timeout, proxy=proxy,
                        extra_padding=extra_padding)
    count = parse_range_body(body, suffix)
    return {"prefix": prefix, "count": count, "pwned": count > 0}


def exposure_label(count: int) -> str:
    """Human wording for a breach count."""
    if count <= 0:
        return "Not found in known breaches. Still not a guarantee of safety."
    if count == 1:
        return "Seen once in public breach data. Pick something else."
    if count < 10:
        return f"Seen {count} times in public breach data. Pick something else."
    if count < 1000:
        return f"Seen {count:,} times in public breach data. Burn this password."
    return f"Seen {count:,} times in public breach data. Massively compromised."
