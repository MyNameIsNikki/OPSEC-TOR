from pathlib import Path

import pytest

from opsec_tor.core import hashes, wipe


def test_hash_file_known_values(tmp_path: Path):
    p = tmp_path / "hello.txt"
    p.write_bytes(b"hello")
    got = hashes.hash_file(p, ["sha256", "md5", "sha1", "blake2b"])
    assert got["sha256"] == hashes.hash_bytes(b"hello", "sha256")
    assert got["md5"] == "5d41402abc4b2a76b9719d911017c592"
    assert got["sha1"] == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
    assert len(got["blake2b"]) == 128


def test_hash_file_rejects_unknown(tmp_path: Path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"x")
    with pytest.raises(hashes.HashError):
        hashes.hash_file(p, ["nope"])


def test_verify_hash_and_detect(tmp_path: Path):
    p = tmp_path / "data.bin"
    p.write_bytes(b"abc123")
    digest = hashes.hash_bytes(b"abc123", "sha256")
    ok, algo = hashes.verify_hash(p, "  " + digest.upper() + "\n")
    assert ok is True and algo == "sha256"
    bad, _ = hashes.verify_hash(p, "0" * 64)
    assert bad is False
    assert hashes.detect_algorithm("a" * 40) == "sha1"
    with pytest.raises(hashes.HashError):
        hashes.verify_hash(p, "zzzz")


def test_wipe_file_removes_it(tmp_path: Path):
    p = tmp_path / "secret.txt"
    p.write_bytes(b"sensitive" * 1000)
    seen = []
    wipe.wipe_file(p, passes=2, progress=seen.append)
    assert not p.exists()
    assert seen and seen[-1] == 1.0


def test_wipe_path_recursive(tmp_path: Path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "one.txt").write_bytes(b"1")
    (tmp_path / "two.txt").write_bytes(b"2")
    count = wipe.wipe_path(tmp_path, passes=1)
    assert count == 2
    assert not (tmp_path / "a" / "one.txt").exists()
    assert not (tmp_path / "two.txt").exists()


def test_wipe_missing_file(tmp_path: Path):
    with pytest.raises(wipe.WipeError):
        wipe.wipe_file(tmp_path / "missing.bin")
