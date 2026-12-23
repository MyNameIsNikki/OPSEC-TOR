import math

from opsec_tor.core import passphrase


def test_generate_shape_and_bits():
    phrase, bits = passphrase.generate(count=6, separator="-")
    assert len(phrase.split("-")) == 6
    assert bits == 6 * passphrase.BITS_PER_WORD


def test_generate_options():
    phrase, bits = passphrase.generate(count=4, separator=" ", capitalize=True, number=True, symbol=True)
    parts = phrase.split(" ")
    assert len(parts) == 6  # 4 words + digit + symbol
    assert any(p.isdigit() for p in parts)
    assert any(p and not p[0].isalnum() for p in parts)
    assert bits > 4 * passphrase.BITS_PER_WORD


def test_strength_labels():
    assert passphrase.strength_label(40) != passphrase.strength_label(140)
