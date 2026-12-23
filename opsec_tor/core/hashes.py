"""File hashing and hash verification."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Callable

ALGORITHMS = ("md5", "sha1", "sha256", "sha384", "sha512", "sha3_256", "blake2b")
DEFAULT_ALGOS = ("sha256", "sha512", "blake2b", "sha3_256")
BY_HEX_LEN = {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}
CHUNK = 1024 * 1024


class HashError(Exception):
    pass


def hash_file(path: str | os.PathLike, algorithms: tuple[str, ...] | list[str] = DEFAULT_ALGOS,
              progress: Callable[[float], None] | None = None) -> dict[str, str]:
    p = Path(path)
    if not p.is_file():
        raise HashError(f"not a file: {p}")
    algos = [a.lower() for a in algorithms]
    for a in algos:
        if a not in ALGORITHMS:
            raise HashError(f"unsupported algorithm: {a}")
    hashers = {a: hashlib.new(a) for a in algos}
    total = p.stat().st_size or 1
    done = 0
    with open(p, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            done += len(chunk)
            if progress:
                progress(min(done / total, 1.0))
    return {a: hashers[a].hexdigest() for a in algos}


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    algorithm = algorithm.lower()
    if algorithm not in ALGORITHMS:
        raise HashError(f"unsupported algorithm: {algorithm}")
    return hashlib.new(algorithm, data).hexdigest()


def detect_algorithm(hex_digest: str) -> str | None:
    return BY_HEX_LEN.get(len(hex_digest.strip()))


def verify_hash(path: str | os.PathLike, expected: str,
                progress: Callable[[float], None] | None = None) -> tuple[bool, str]:
    """Compare a file against an expected hex digest. Returns (match, algorithm)."""
    exp = re.sub(r"\s+", "", expected).lower()
    if exp.startswith("0x"):
        exp = exp[2:]
    algo = detect_algorithm(exp)
    if not algo:
        raise HashError("unrecognized digest length (expected md5/sha1/sha256/sha384/sha512 hex)")
    if not re.fullmatch(r"[0-9a-f]+", exp):
        raise HashError("digest contains non-hex characters")
    actual = hash_file(path, (algo,), progress)[algo]
    return actual == exp, algo
