"""Passphrase-encrypted LSB steganography for lossless images (PNG/BMP/TIFF)."""
from __future__ import annotations

import os
import struct
from pathlib import Path

from PIL import Image

from . import crypto

MAGIC = b"STEG1"
HEADER = len(MAGIC) + 4
LOSSLESS_EXTS = {".png", ".bmp", ".tif", ".tiff"}


class StegoError(Exception):
    pass


def _capacity_bytes(width: int, height: int, channels: int = 3) -> int:
    return (width * height * channels) // 8 - HEADER


def capacity(path: str | os.PathLike) -> int:
    with Image.open(path) as img:
        if img.mode in ("RGBA", "LA", "P"):
            img = img.convert("RGB")
        return _capacity_bytes(img.width, img.height, len(img.getbands()))


def _embed_bits(buf: bytearray, payload: bytes) -> None:
    idx = 0
    for byte in payload:
        for shift in range(7, -1, -1):
            buf[idx] = (buf[idx] & 0xFE) | ((byte >> shift) & 1)
            idx += 1


def _extract_bits(buf: bytearray, nbytes: int) -> bytes:
    out = bytearray(nbytes)
    idx = 0
    for i in range(nbytes):
        val = 0
        for _ in range(8):
            val = (val << 1) | (buf[idx] & 1)
            idx += 1
        out[i] = val
    return bytes(out)


def embed(image_path: str | os.PathLike, out_path: str | os.PathLike, payload: bytes, password: str) -> dict:
    if not password:
        raise StegoError("password is required")
    src = Path(image_path)
    dst = Path(out_path)
    if dst.suffix.lower() not in LOSSLESS_EXTS:
        raise StegoError("output must be a lossless format (.png, .bmp, .tif)")
    with Image.open(src) as img:
        img.load()
        rgba = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
        work = img.convert("RGBA" if rgba else "RGB")
    bands = len(work.getbands())
    cap = _capacity_bytes(work.width, work.height, bands)
    blob = crypto.encrypt_bytes(payload, password)
    container = MAGIC + struct.pack(">I", len(blob)) + blob
    if len(container) > cap + HEADER:
        raise StegoError(f"payload too large: needs {len(container)} bytes, capacity {cap + HEADER}")
    buf = bytearray(work.tobytes())
    _embed_bits(buf, container)
    out = Image.frombytes(work.mode, work.size, bytes(buf))
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.suffix.lower() == ".bmp" and out.mode == "RGBA":
        out = out.convert("RGB")
        if len(out.getbands()) != bands:
            raise StegoError("alpha channel cannot be preserved in BMP output")
    out.save(dst, format={".png": "PNG", ".bmp": "BMP", ".tif": "TIFF", ".tiff": "TIFF"}[dst.suffix.lower()])
    return {"capacity": cap, "used": len(blob), "output": str(dst)}


def has_payload(image_path: str | os.PathLike) -> bool:
    with Image.open(image_path) as img:
        work = img.convert("RGBA" if img.mode in ("RGBA", "LA") else "RGB")
    buf = bytearray(work.tobytes())
    try:
        header = _extract_bits(buf, HEADER)
    except IndexError:
        return False
    if header[:len(MAGIC)] != MAGIC:
        return False
    size = struct.unpack(">I", header[len(MAGIC):])[0]
    return size > 0 and size <= (len(buf) // 8 - HEADER)


def extract(image_path: str | os.PathLike, password: str) -> bytes:
    if not password:
        raise StegoError("password is required")
    with Image.open(image_path) as img:
        img.load()
        work = img.convert("RGBA" if img.mode in ("RGBA", "LA") else "RGB")
    buf = bytearray(work.tobytes())
    header = _extract_bits(buf, HEADER)
    if header[:len(MAGIC)] != MAGIC:
        raise StegoError("no hidden payload found in this image")
    size = struct.unpack(">I", header[len(MAGIC):])[0]
    max_size = len(buf) // 8 - HEADER
    if size <= 0 or size > max_size:
        raise StegoError("corrupted payload header")
    blob = _extract_bits(buf, HEADER + size)[HEADER:]
    try:
        return crypto.decrypt_bytes(blob, password)
    except crypto.CryptoError as exc:
        raise StegoError("wrong password or payload was modified") from exc
