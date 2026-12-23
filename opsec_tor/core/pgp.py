"""OpenPGP operations (keygen, encrypt, decrypt, sign, verify) via pgpy."""
from __future__ import annotations

import warnings
from typing import Callable

from ..compat import ensure_imghdr

ensure_imghdr()
warnings.filterwarnings("ignore")

import pgpy  # noqa: E402
from pgpy.constants import (  # noqa: E402
    CompressionAlgorithm,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    SymmetricKeyAlgorithm,
)


class PGPError(Exception):
    pass


def _load_priv(armored: str) -> pgpy.PGPKey:
    try:
        key, _ = pgpy.PGPKey.from_blob(armored)
    except Exception as exc:
        raise PGPError(f"cannot parse private key: {exc}") from exc
    if key.is_public:
        raise PGPError("that is a public key, private key required")
    return key


def _load_pub(armored: str) -> pgpy.PGPKey:
    try:
        key, _ = pgpy.PGPKey.from_blob(armored)
    except Exception as exc:
        raise PGPError(f"cannot parse public key: {exc}") from exc
    return key


def generate_key(name: str, email: str = "", passphrase: str = "",
                 bits: int = 3072,
                 progress: Callable[[str], None] | None = None) -> tuple[str, str]:
    """Return (private_armored, public_armored). Private key is passphrase-protected."""
    if bits not in (2048, 3072, 4096):
        raise PGPError("bits must be 2048, 3072 or 4096")
    if progress:
        progress(f"generating RSA-{bits} key...")
    try:
        key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, bits)
        uid = pgpy.PGPUID.new(name or "Anonymous", email=email or "")
        key.add_uid(
            uid,
            usage={KeyFlags.Sign, KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
            hashes=[HashAlgorithm.SHA256, HashAlgorithm.SHA512],
            ciphers=[SymmetricKeyAlgorithm.AES256],
            compression=[CompressionAlgorithm.ZLIB],
        )
        if passphrase:
            key.protect(passphrase, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
        return str(key), str(key.pubkey)
    except PGPError:
        raise
    except Exception as exc:
        raise PGPError(f"key generation failed: {exc}") from exc


def public_from_private(private_armored: str) -> str:
    return str(_load_priv(private_armored).pubkey)


def key_info(armored: str) -> dict:
    key = _load_priv(armored) if "PRIVATE KEY" in armored else _load_pub(armored)
    uids = []
    for uid in key.userids:
        uids.append({"name": uid.name, "email": uid.email, "comment": uid.comment})
    return {
        "fingerprint": str(key.fingerprint),
        "bits": key.key_size,
        "algorithm": getattr(key.key_algorithm, "name", str(key.key_algorithm)),
        "protected": bool(key.is_protected),
        "private": bool(not key.is_public),
        "uids": uids,
    }


def encrypt_text(pub_armored: str, text: str) -> str:
    key = _load_pub(pub_armored)
    try:
        msg = pgpy.PGPMessage.new(text)
        return str(key.encrypt(msg))
    except Exception as exc:
        raise PGPError(f"encryption failed: {exc}") from exc


def decrypt_text(priv_armored: str, passphrase: str, armored: str) -> str:
    key = _load_priv(priv_armored)
    try:
        msg = pgpy.PGPMessage.from_blob(armored)
        if key.is_protected:
            with key.unlock(passphrase):
                plain = key.decrypt(msg)
        else:
            plain = key.decrypt(msg)
        if plain.is_encrypted:
            raise PGPError("wrong key")
        return str(plain.message) if isinstance(plain.message, str) else plain.message.decode("utf-8", "replace")
    except PGPError:
        raise
    except Exception as exc:
        raise PGPError(f"decryption failed: {exc}") from exc


def sign_text(priv_armored: str, passphrase: str, text: str) -> str:
    key = _load_priv(priv_armored)
    try:
        if key.is_protected:
            with key.unlock(passphrase):
                sig = key.sign(text)
        else:
            sig = key.sign(text)
        return str(sig)
    except Exception as exc:
        raise PGPError(f"signing failed: {exc}") from exc


def verify_text(pub_armored: str, text: str, sig_armored: str) -> bool:
    key = _load_pub(pub_armored)
    if not ("PUBLIC KEY" in sig_armored or "SIGNATURE" in sig_armored):
        raise PGPError("not a signature block")
    try:
        sig = pgpy.PGPSignature.from_blob(sig_armored)
        result = key.verify(text, sig)
        return bool(result)
    except Exception as exc:
        raise PGPError(f"verification failed: {exc}") from exc
