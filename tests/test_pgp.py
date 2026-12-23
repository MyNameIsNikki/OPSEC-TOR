import pytest

from opsec_tor.compat import ensure_imghdr

ensure_imghdr()

from opsec_tor.core import pgp


@pytest.fixture(scope="module")
def keypair():
    return pgp.generate_key("Test User", "test@example.com", "", bits=2048)


def test_keygen_and_info(keypair):
    priv, pub = keypair
    assert "BEGIN PGP PRIVATE KEY BLOCK" in priv
    assert "BEGIN PGP PUBLIC KEY BLOCK" in pub
    info = pgp.key_info(priv)
    assert "Test User" in str(info)


def test_encrypt_decrypt_and_sign(keypair):
    priv, pub = keypair
    ct = pgp.encrypt_text(pub, "secret message")
    assert "BEGIN PGP MESSAGE" in ct
    assert pgp.decrypt_text(priv, "", ct) == "secret message"
    sig = pgp.sign_text(priv, "", "signed body")
    assert pgp.verify_text(pub, "signed body", sig) is True
    assert pgp.verify_text(pub, "tampered body", sig) is False
