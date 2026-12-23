# Security Policy

OPSEC-TOR is an OPSEC tool, so we take reports about the tool itself seriously.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | yes |
| < 1.1 | no |

## What to report

- Cryptographic misuse in file encryption, the vault, PGP text handling or steganography.
- Wrong onion key generation or address derivation.
- Password, key or clipboard leakage beyond what the README describes.
- GUI/CLI injection or path traversal (for example in folder encryption/decryption or metadata cleaning).
- Breach check sending more than the 5-character SHA-1 prefix.
- Build/CI supply-chain issues.

## How to report

Use a GitHub private vulnerability report (Security tab -> Report a vulnerability) or open an issue that does not include exploit details. Include the version, OS, Python version and a minimal reproduction. Do not attach real keys, real seed phrases or real identity documents.

## What is out of scope

- The fact that `Secure wipe` overwrites files logically (journaling filesystems, SSDs, TRIM and snapshots may keep copies).
- Tor Browser or operating-system vulnerabilities.
- Network-based attacks against the user.
- Metadata fields that a third-party format does not expose through its library.

## Design notes

- Everything is local. No telemetry, no accounts, no update checks.
- Network access happens only on explicit user action: Tor check, full leak check, and the optional breach check on the Passphrase page.
- File encryption: XChaCha20-Poly1305 secretstream, Argon2id (ops 3, 128 MB memory), random per-file salt.
- Vault: same AEAD + Argon2id, atomic `.part` writes.
- Onion keys are generated locally from OS randomness; keys are never sent anywhere.
