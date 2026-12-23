import base64
import time

import pytest
from PIL import Image

from opsec_tor.core import stego, totp, vault


def test_totp_rfc_vector():
    # RFC 6238 SHA-1 test secret "12345678901234567890" -> base32
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.totp(secret, 59) == "287082"
    assert totp.verify(secret, "287082", timestamp=59)
    assert not totp.verify(secret, "000000", timestamp=59)
    assert totp.time_remaining(59) == 1


def test_totp_secret_and_uri():
    s = totp.generate_secret()
    assert len(s) == 32
    uri = totp.provisioning_uri(s, "alice@example.org")
    assert uri.startswith("otpauth://totp/") and f"secret={s}" in uri
    with pytest.raises(totp.TotpError):
        totp.normalize_secret("not-base32!!")


def test_vault_roundtrip(tmp_path):
    p = tmp_path / "v.opsec"
    v = vault.Vault()
    e = v.add("password", "mail", "hunter2", "alice", "note")
    v.add("totp", "github", totp.generate_secret())
    vault.save(p, v, "correct horse")
    loaded = vault.load(p, "correct horse")
    assert len(loaded.entries) == 2
    assert loaded.get(e.id).secret == "hunter2"
    assert loaded.search("mail")[0].title == "mail"
    with pytest.raises(vault.VaultError):
        vault.load(p, "wrong")
    with pytest.raises(vault.VaultError):
        vault.load(tmp_path / "missing.opsec", "x")


def test_stego_roundtrip(tmp_path):
    src = tmp_path / "carrier.png"
    Image.new("RGB", (160, 120), (90, 140, 110)).save(src)
    dst = tmp_path / "hidden.png"
    payload = "meet at the docks at noon — bring the key".encode()
    info = stego.embed(src, dst, payload, "pass phrase")
    assert info["used"] > len(payload) and info["capacity"] > info["used"]
    assert stego.has_payload(dst) and not stego.has_payload(src)
    assert stego.extract(dst, "pass phrase") == payload
    with pytest.raises(stego.StegoError):
        stego.extract(dst, "wrong")
    with pytest.raises(stego.StegoError):
        stego.extract(src, "pass phrase")


def test_stego_capacity_and_extension(tmp_path):
    src = tmp_path / "tiny.png"
    Image.new("RGB", (10, 10), (1, 2, 3)).save(src)
    with pytest.raises(stego.StegoError):
        stego.embed(src, tmp_path / "big.png", b"x" * 500, "pw")
    with pytest.raises(stego.StegoError):
        stego.embed(src, tmp_path / "out.jpg", b"x", "pw")
