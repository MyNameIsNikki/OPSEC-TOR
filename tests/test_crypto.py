import pytest

from opsec_tor.core import crypto


def test_encrypt_decrypt_bytes_roundtrip():
    blob = crypto.encrypt_bytes(b"hello world", "correct horse")
    assert blob != b"hello world"
    assert crypto.decrypt_bytes(blob, "correct horse") == b"hello world"
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_bytes(blob, "wrong pass")


def test_encrypt_decrypt_file_roundtrip(tmp_path):
    src = tmp_path / "plain.bin"
    src.write_bytes(b"A" * 200_000 + b"tail")
    enc = tmp_path / "plain.bin.opsec"
    dec = tmp_path / "restored.bin"
    seen = []
    crypto.encrypt_file(src, enc, "pw", progress=seen.append)
    assert enc.read_bytes()[:8] == crypto.MAGIC
    assert seen and seen[-1] == 1.0
    crypto.decrypt_file(enc, dec, "pw")
    assert dec.read_bytes() == src.read_bytes()

    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_file(enc, tmp_path / "nope.bin", "bad")


def test_rejects_non_container(tmp_path):
    bad = tmp_path / "bad.opsec"
    bad.write_bytes(b"garbage")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_file(bad, tmp_path / "out.bin", "pw")


def test_folder_roundtrip(tmp_path):
    folder = tmp_path / "dir"
    (folder / "sub").mkdir(parents=True)
    (folder / "sub" / "a.txt").write_text("alpha")
    (folder / "b.bin").write_bytes(b"\x00\x01")
    enc = crypto.encrypt_folder(folder, "pw")
    assert enc.exists() and enc.suffix == ".opsec"
    out = tmp_path / "out"
    crypto.decrypt_folder(enc, out, "pw")
    assert (out / "sub" / "a.txt").read_text() == "alpha"
    assert (out / "b.bin").read_bytes() == b"\x00\x01"
