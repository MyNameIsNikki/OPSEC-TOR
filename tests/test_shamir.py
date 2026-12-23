import pytest

from opsec_tor.core import shamir


def test_split_and_recover_threshold():
    secret = "correct horse battery staple / seed phrase"
    shares = shamir.split_text(secret, 3, 5)
    assert len(shares) == 5
    assert all(s.startswith("OPSEC-SHARE|1|3|") for s in shares)
    assert shamir.recover_text([shares[0], shares[2], shares[4]]) == secret
    assert shamir.recover_text(shares[:4]) == secret
    assert shamir.recover_text([shares[1], shares[3], shares[2], shares[0], shares[4]]) == secret


def test_two_of_two_and_randomness():
    a = shamir.split_text("hello", 2, 2)
    b = shamir.split_text("hello", 2, 2)
    assert a != b
    assert shamir.recover_text(a) == "hello"
    assert shamir.recover_text(b) == "hello"


def test_unicode_and_long_secret():
    text = "привет мир " * 200
    shares = shamir.split_text(text, 3, 6)
    assert shamir.recover_text(shares[1:4]) == text


def test_insufficient_shares():
    shares = shamir.split_text("secret", 3, 5)
    with pytest.raises(shamir.ShamirError):
        shamir.recover_text(shares[:2])


def test_tampered_share_detected():
    shares = shamir.split_text("secret", 2, 3)
    bad = shares[0][:-1] + ("0" if shares[0][-1] != "0" else "1")
    with pytest.raises(shamir.ShamirError):
        shamir.decode_share(bad)


def test_mixed_splits_rejected():
    a = shamir.split_text("one", 2, 3)
    b = shamir.split_text("two", 3, 4)
    with pytest.raises(shamir.ShamirError):
        shamir.recover_text([a[0], b[0], b[1]])


def test_bad_parameters():
    with pytest.raises(shamir.ShamirError):
        shamir.split_text("x", 1, 3)
    with pytest.raises(shamir.ShamirError):
        shamir.split_text("x", 4, 3)
    with pytest.raises(shamir.ShamirError):
        shamir.split_text("", 2, 3)
    with pytest.raises(shamir.ShamirError):
        shamir.decode_share("not a share")


def test_summarize_and_whitespace_tolerance():
    shares = shamir.split_text("abc", 3, 4)
    wrapped = "\n".join(" " + s[:20] + " " + s[20:] + " " for s in shares[:3])
    info = shamir.summarize(wrapped.split("\n"))
    assert info["total"] == 3 and info["threshold"] == 3 and not info["errors"]
    assert sorted(info["indexes"]) == [1, 2, 3]
    assert shamir.recover_text(wrapped.split("\n")) == "abc"
