# OPSEC-TOR

Offline-first desktop toolkit for people who take their anonymity seriously. Single warm-dark Tkinter GUI, nine modules, everything local except the explicit network checks.

## Modules

| Page | What it does |
|---|---|
| Passphrase | Diceware-style passphrases from a 2001-word list with entropy readout. |
| PGP | Generate RSA keypairs, encrypt/decrypt, sign/verify, inspect keys. |
| File encryption | XChaCha20-Poly1305 streaming with Argon2id; whole folders via tar. |
| Metadata | Scan and strip EXIF, PDF info, OOXML/ODF properties, media tags. |
| Leak check | Tor status, public IP, DNS leak, STUN/UDP exposure, local interfaces. |
| Tor check | Quick "Am I on Tor?" verdict through the check.torproject.org API. |
| Secure wipe | Multi-pass random/zero overwrite, recursive wipe, free-space wipe. |
| Hashes | MD5/SHA-1/SHA-2/SHA-3/BLAKE2b plus verify-against-expected. |
| Vanity onion | Real v3 Ed25519 onion keys mined for custom prefix/suffix, Tor HS key files. |

## Run from source

```
python -m pip install -r requirements.txt
python run.pyw
```

Requires Python 3.10+ (tested on 3.14) with Tk.

## Tests

```
python -m pytest -q
```

## Build executable

```
python build.py
```

Produces `dist/OPSEC-TOR.exe` (one file, no console).

## Notes

- File encryption format: magic `OPSEC01\0`, 16-byte salt, Argon2id (3 passes, 128 MB), 24-byte nonce, length-prefixed secretstream frames.
- Vanity mining uses all CPU cores via multiprocessing; 4-char prefix averages ~1.1M attempts.
- Leak check honours `--proxy socks5h://127.0.0.1:9050` field or `OPSEC_SOCKS_PROXY` env var. Tor check works without a proxy too.
- Media metadata cleaning shells out to `ffmpeg` if it is on PATH.

## License

MIT
