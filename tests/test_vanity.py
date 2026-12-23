import pytest

from opsec_tor.core import vanity


def test_onion_address_format_and_determinism():
    seed = bytes(range(32))
    pk, sk = vanity.keypair_from_seed(seed)
    assert len(pk) == 32 and len(sk) == 64
    body = vanity.onion_address(pk)
    assert len(body) == 56
    assert body == vanity.onion_address(pk)
    assert all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in body)


def test_generate_onion_roundtrip():
    r = vanity.generate_onion()
    assert r["address"].endswith(".onion")
    pk, sk = vanity.decrypt_secret(r["secret_b64"])
    assert len(pk) == 32 and len(sk) == 64
    assert vanity.onion_address(pk) + ".onion" == r["address"]
    assert pk.hex() == r["pubkey_hex"]


def test_tor_key_files():
    seed = bytes(32)
    pk, sk = vanity.keypair_from_seed(seed)
    sec = vanity.tor_secret_key_file(sk, pk)
    pub = vanity.tor_public_key_file(pk)
    assert sec.startswith(b"== ed25519v1-secret-key ==")
    assert b"== ed25519v1-public-key ==" in pub


def test_pattern_validation():
    vanity.validate_pattern("abc", "xyz")
    with pytest.raises(vanity.VanityError):
        vanity.validate_pattern("ABC", "")
    with pytest.raises(vanity.VanityError):
        vanity.validate_pattern("1l0", "")


def test_mine_short_prefix():
    res = vanity.mine("a", None, workers=1, timeout=20)
    assert res is not None
    assert res["address"].startswith("a")


def test_mine_stop_flag():
    assert vanity.mine("zzzzzz", None, workers=1, should_stop=lambda: True) is None
