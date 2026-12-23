"""Paper backup: split text into QR frames, render PNG sheets, reassemble."""
from __future__ import annotations

import math
import re
from pathlib import Path

from PIL import Image

try:
    import qrcode
    from qrcode.constants import ERROR_CORRECT_H, ERROR_CORRECT_L, ERROR_CORRECT_M, ERROR_CORRECT_Q
except Exception as exc:  # pragma: no cover
    qrcode = None  # type: ignore[assignment]
    exc_name = exc

    def _missing(*_a, **_k):
        raise QrError(f"qrcode library is not available: {exc_name}")

    ERROR_CORRECT_H = ERROR_CORRECT_L = ERROR_CORRECT_M = ERROR_CORRECT_Q = None


class QrError(Exception):
    pass


_LEVELS = {"l": (0, 2953), "m": (1, 2331), "q": (2, 1663), "h": (3, 1273)}
_FRAME_RE = re.compile(r"^OPSEC1\|(\d+)\|(\d+)\|(.*)$", re.S)
_HEADER_ROOM = 24


def _level(error: str):
    if qrcode is None:
        _missing()
    key = (error or "m").strip().lower()
    if key not in _LEVELS:
        raise QrError("error level must be one of l, m, q, h")
    const = {"l": ERROR_CORRECT_L, "m": ERROR_CORRECT_M, "q": ERROR_CORRECT_Q, "h": ERROR_CORRECT_H}[key]
    return const, _LEVELS[key][1]


def max_chunk_size(error: str = "m", overhead: int = _HEADER_ROOM) -> int:
    _, cap = _level(error)
    return max(32, cap - overhead)


def split_payload(text: str, error: str = "m", chunk_size: int | None = None) -> list[str]:
    if not text:
        raise QrError("nothing to encode")
    size = chunk_size or max_chunk_size(error)
    if size < 32:
        raise QrError("chunk size too small")
    raw = text.encode("utf-8")
    total = max(1, math.ceil(len(raw) / size))
    frames = []
    for index in range(total):
        piece = raw[index * size:(index + 1) * size].decode("utf-8", errors="ignore")
        frames.append(f"OPSEC1|{index + 1}|{total}|{piece}")
    return frames


def reassemble(frames: list[str]) -> str:
    parsed: dict[int, str] = {}
    total = None
    for frame in frames:
        match = _FRAME_RE.match(frame.lstrip("\ufeff \t"))
        if not match:
            raise QrError("not an OPSEC1 QR frame")
        idx, cnt, data = int(match.group(1)), int(match.group(2)), match.group(3)
        if total is None:
            total = cnt
        elif total != cnt:
            raise QrError("frames disagree on total count")
        parsed[idx] = data
    if not total:
        raise QrError("no frames")
    missing = [i for i in range(1, total + 1) if i not in parsed]
    if missing:
        raise QrError(f"missing frames: {', '.join(map(str, missing))}")
    return "".join(parsed[i] for i in range(1, total + 1))


def render_image(text: str, error: str = "m", box_size: int = 8, border: int = 4) -> Image.Image:
    const, _ = _level(error)
    if _FRAME_RE.match(text.strip()):
        payload: bytes | str = text.strip().encode("utf-8")
    else:
        payload = text.encode("utf-8")
    qr = qrcode.QRCode(version=None, error_correction=const, box_size=max(2, int(box_size)), border=max(0, int(border)))
    qr.add_data(payload)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").get_image().convert("RGB")


def render_png(text: str, path: str | Path, error: str = "m", box_size: int = 8, border: int = 4) -> Path:
    out = Path(path)
    if out.suffix.lower() not in {".png"}:
        out = out.with_suffix(".png")
    out.parent.mkdir(parents=True, exist_ok=True)
    render_image(text, error=error, box_size=box_size, border=border).save(out, "PNG")
    return out


def render_sheet(text: str, out_dir: str | Path, prefix: str = "backup", error: str = "m",
                 box_size: int = 8, border: int = 4, label: str = "") -> list[Path]:
    """Render every frame as a numbered PNG. Returns list of written paths."""
    frames = split_payload(text, error=error)
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for i, frame in enumerate(frames, 1):
        path = render_png(frame, target / f"{prefix}-{i:02d}-of-{len(frames):02d}.png",
                          error=error, box_size=box_size, border=border)
        if label:
            from PIL import ImageDraw

            img = Image.open(path).convert("RGB")
            draw = ImageDraw.Draw(img)
            pad = 14
            text_label = f"{label}  [{i}/{len(frames)}]"
            canvas = Image.new("RGB", (img.width, img.height + pad * 3), "white")
            canvas.paste(img, (0, pad * 3))
            draw = ImageDraw.Draw(canvas)
            draw.text((pad, pad), text_label, fill="black")
            canvas.save(path, "PNG")
        written.append(path)
    return written
