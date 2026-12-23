import zipfile
from pathlib import Path

from PIL import Image

from opsec_tor.core import metadata


def test_image_exif_stripped(tmp_path: Path):
    src = tmp_path / "photo.jpg"
    img = Image.new("RGB", (64, 48), (200, 80, 40))
    exif = img.getexif()
    exif[0x010F] = "SecretCam"  # Make
    img.save(src, "JPEG", exif=exif.tobytes())
    before = metadata.scan_file(src)
    assert before  # should find something
    dst = tmp_path / "clean.jpg"
    metadata.clean_file(src, dst)
    assert not metadata.scan_file(dst)
    assert dst.exists()


def test_ooxml_metadata_stripped(tmp_path: Path):
    doc = tmp_path / "doc.docx"
    with zipfile.ZipFile(doc, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Alice</dc:creator></cp:coreProperties>")
        z.writestr("docProps/app.xml", "<Properties><Application>Word</Application></Properties>")
    assert metadata.scan_file(doc)
    out = tmp_path / "clean.docx"
    metadata.clean_file(doc, out)
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
    assert "docProps/core.xml" not in names
    assert "docProps/app.xml" not in names
    assert "word/document.xml" in names
    assert not metadata.scan_file(out)


def test_clean_path_directory(tmp_path: Path):
    folder = tmp_path / "batch"
    folder.mkdir()
    (folder / "a.docx").write_bytes(b"not a zip")
    res = metadata.clean_path(folder, recursive=True)
    assert len(res) == 1 and isinstance(res[0][1], str)
