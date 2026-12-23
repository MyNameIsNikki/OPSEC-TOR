"""Metadata inspection and removal for images, PDF, OOXML, ODF and media."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".gif", ".bmp"}
OOXML_EXT = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
ODF_EXT = {".odt", ".ods", ".odp"}
MEDIA_EXT = {".mp4", ".m4v", ".mov", ".mkv", ".mp3", ".flac", ".ogg", ".m4a", ".wav"}
OOXML_DROP = {"docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"}
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


class MetadataError(Exception):
    pass


def supported(path: str | os.PathLike) -> bool:
    return Path(path).suffix.lower() in (IMAGE_EXT | OOXML_EXT | ODF_EXT | {".pdf"} | MEDIA_EXT)


def scan_file(path: str | os.PathLike) -> dict[str, list[str]]:
    """Return discovered metadata fields by group."""
    p = Path(path)
    ext = p.suffix.lower()
    found: dict[str, list[str]] = {}
    if ext in IMAGE_EXT:
        found.update(_scan_image(p))
    elif ext == ".pdf":
        found.update(_scan_pdf(p))
    elif ext in OOXML_EXT:
        found.update(_scan_zip(p, OOXML_DROP))
    elif ext in ODF_EXT:
        found.update(_scan_zip(p, {"meta.xml"}))
    elif ext in MEDIA_EXT:
        found["media"] = _scan_media(p)
    else:
        raise MetadataError(f"unsupported file type: {ext or 'no extension'}")
    return {k: v for k, v in found.items() if v}


def _scan_image(p: Path) -> dict[str, list[str]]:
    from PIL import Image, ExifTags

    out: dict[str, list[str]] = {}
    with Image.open(p) as img:
        if img.getexif():
            exif = img.getexif()
            names = [ExifTags.TAGS.get(t, str(t)) for t in exif.keys()]
            out["exif"] = names
        text = getattr(img, "text", None) or {}
        if text:
            out["text_chunks"] = list(text.keys())
        info = {k: v for k, v in img.info.items()
                if k not in ("exif", "icc_profile", "transparency", "dpi", "jfif", "jfif_version",
                             "jfif_unit", "jfif_density", "gamma", "srgb", "chromaticity", "loop", "background")}
        if info:
            out["info"] = list(info.keys())
        if "icc_profile" in img.info:
            out["icc_profile"] = ["embedded color profile"]
        exif = getattr(img, "getexif", lambda: None)()
        if exif:
            ifd = exif.get_ifd(0x8769) if hasattr(exif, "get_ifd") else {}
            if ifd:
                out["exif_sub_ifd"] = [ExifTags.TAGS.get(t, str(t)) for t in ifd.keys()]
    return out


def _scan_pdf(p: Path) -> dict[str, list[str]]:
    from pypdf import PdfReader

    out: dict[str, list[str]] = {}
    reader = PdfReader(str(p))
    if reader.metadata:
        fields = [str(k) for k, v in reader.metadata.items() if v]
        if fields:
            out["pdf_info"] = fields
    if reader.xmp_metadata is not None:
        out["xmp"] = ["XMP metadata packet"]
    return out


def _scan_zip(p: Path, drop_names: set[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    try:
        with zipfile.ZipFile(p) as zf:
            hits = []
            for info in zf.infolist():
                name = info.filename
                if name in drop_names or any(name.endswith("/" + d) for d in drop_names):
                    if zf.read(name).strip():
                        hits.append(name)
                if info.comment:
                    out.setdefault("zip_comments", []).append(name or "archive")
                if info.extra:
                    out.setdefault("zip_extra_fields", []).append(name)
            if hits:
                out["metadata_parts"] = hits
            if zf.comment:
                out.setdefault("zip_comments", []).append("archive comment")
    except zipfile.BadZipFile as exc:
        raise MetadataError("not a valid zip container") from exc
    return out


def _scan_media(p: Path) -> list[str]:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return ["media file (ffprobe not installed for inspection)"]
    try:
        res = subprocess.run(
            [ffprobe, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", str(p)],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        return []
    return ["container/stream tags"] if res.stdout.strip() else []


def clean_file(src: str | os.PathLike, dst: str | os.PathLike | None = None,
               inplace: bool = False) -> Path:
    """Strip metadata. Writes to dst, or replaces src when inplace=True."""
    src = Path(src)
    dst = Path(dst) if dst else src
    ext = src.suffix.lower()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / ("out" + (ext if ext in MEDIA_EXT else ".tmp" + ext))
        if ext in IMAGE_EXT:
            _clean_image(src, tmp)
        elif ext == ".pdf":
            _clean_pdf(src, tmp)
        elif ext in OOXML_EXT:
            _clean_ooxml(src, tmp, ext)
        elif ext in ODF_EXT:
            _clean_odf(src, tmp)
        elif ext in MEDIA_EXT:
            _clean_media(src, tmp)
        else:
            raise MetadataError(f"unsupported file type: {ext or 'no extension'}")
        if inplace and dst.resolve() == src.resolve():
            shutil.copystat(src, tmp)
            os.replace(tmp, dst)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(tmp, dst)
    return dst


def clean_path(path: str | os.PathLike, recursive: bool = True,
               remove_originals: bool = False) -> list[tuple[Path, str | None]]:
    """Clean a file or directory tree. Returns [(path, error_or_None), ...]."""
    p = Path(path)
    files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file() and not x.name.startswith("."))
    results: list[tuple[Path, str | None]] = []
    for f in files:
        try:
            if not supported(f):
                continue
            scan = scan_file(f)
            if not scan:
                results.append((f, None))
                continue
            if remove_originals:
                clean_file(f, inplace=True)
            else:
                backup = f.with_name(f.name + ".bak")
                n = 1
                while backup.exists():
                    backup = f.with_name(f"{f.name}.{n}.bak")
                    n += 1
                shutil.copy2(f, backup)
                clean_file(f, inplace=True)
            results.append((f, None))
        except Exception as exc:
            results.append((f, str(exc)))
    if not recursive and p.is_dir():
        return results
    return results


def _clean_image(src: Path, dst: Path) -> None:
    from PIL import Image, PngImagePlugin

    with Image.open(src) as img:
        fmt = img.format or "PNG"
        save_kwargs: dict = {}
        if fmt in ("JPEG", "JPG"):
            save_kwargs = {"quality": 95, "optimize": True}
            if img.mode not in ("RGB", "L", "CMYK"):
                img = img.convert("RGB")
            clean = Image.new(img.mode, img.size)
            clean.paste(img)
        elif fmt == "PNG":
            clean = Image.new(img.mode, img.size)
            clean.paste(img)
            if img.mode == "P":
                clean.putpalette(img.getpalette())
            save_kwargs = {"optimize": True, "pnginfo": PngImagePlugin.PngInfo()}
        elif fmt == "GIF" and getattr(img, "is_animated", False):
            frames = []
            durations = []
            for i in range(img.n_frames):
                img.seek(i)
                frames.append(img.convert("RGBA").copy())
                durations.append(img.info.get("duration", 100))
            frames[0].save(dst, format="GIF", save_all=True, append_images=frames[1:],
                           duration=durations, loop=img.info.get("loop", 0), disposal=2)
            return
        else:
            clean = Image.new(img.mode, img.size)
            clean.paste(img)
        clean.info = {}
        clean.save(dst, format=fmt, **save_kwargs)


def _clean_pdf(src: Path, dst: Path) -> None:
    from pypdf import PdfReader, PdfWriter

    reader = PdfReader(str(src))
    writer = PdfWriter(clone_from=reader)
    writer.metadata = None
    writer.xmp_metadata = None
    # Remove piece-info / document IDs if present.
    try:
        writer._ID = None
    except Exception:
        pass
    with open(dst, "wb") as fh:
        writer.write(fh)


def _rewrite_zip(src: Path, dst: Path, transform) -> None:
    try:
        with zipfile.ZipFile(src) as zin:
            entries: list[tuple[zipfile.ZipInfo, bytes]] = []
            for info in zin.infolist():
                data = b"" if info.is_dir() else zin.read(info.filename)
                item = transform(info.filename, data)
                if item is None:
                    continue
                name, new_data = item
                zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.create_system = 0
                zi.external_attr = 0
                entries.append((zi, new_data))
            with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
                for zi, data in entries:
                    zout.writestr(zi, data)
    except zipfile.BadZipFile as exc:
        raise MetadataError("not a valid zip container") from exc


def _clean_ooxml(src: Path, dst: Path, ext: str) -> None:
    def transform(name: str, data: bytes):
        if name in OOXML_DROP or any(name.endswith("/" + d) for d in OOXML_DROP):
            return None
        return name, data

    _rewrite_zip(src, dst, transform)


def _clean_odf(src: Path, dst: Path) -> None:
    minimal = (b'<?xml version="1.0" encoding="UTF-8"?>'
               b'<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
               b'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" '
               b'office:version="1.2"><office:meta/></office:document-meta>')

    def transform(name: str, data: bytes):
        return (name, minimal) if name == "meta.xml" else (name, data)

    _rewrite_zip(src, dst, transform)


def _clean_media(src: Path, dst: Path) -> None:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise MetadataError("ffmpeg not found; install ffmpeg to clean media files")
    cmd = [ffmpeg, "-y", "-v", "error", "-i", str(src), "-map_metadata", "-1",
           "-map_chapters", "-1", "-c", "copy", str(dst)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if res.returncode != 0 or not dst.exists():
        raise MetadataError(f"ffmpeg failed: {res.stderr.strip()[:300]}")
