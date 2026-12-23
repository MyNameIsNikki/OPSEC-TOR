<div align="center">

# OPSEC-TOR

**Your anonymity toolbox. One window. Zero telemetry. Nothing leaves your machine.**

[![License: MIT](https://img.shields.io/badge/license-MIT-d4713a?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-e7dfd1?style=flat-square&logo=python&logoColor=e7dfd1&labelColor=24201b)](https://www.python.org/)
[![Platform: Windows · Linux · macOS](https://img.shields.io/badge/platform-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-93a268?style=flat-square&labelColor=24201b)](#run-from-source)
[![Tests: 34 passed](https://img.shields.io/badge/tests-68%20passed-93a268?style=flat-square&labelColor=24201b)](#tests)
[![No telemetry](https://img.shields.io/badge/telemetry-none-8a8175?style=flat-square&labelColor=24201b)](#privacy-by-design)

</div>

![OPSEC-TOR screenshot](docs/screenshot.png)

---

## What this is

OPSEC-TOR is a desktop toolkit for people who move through Tor, darknet markets, investigative work, or just value their privacy. It gathers the boring, error-prone hygiene tasks — key generation, metadata scrubbing, passphrases, leak checks, secure wiping, hashing, vanity onion minting — into one warm, dark, keyboard-friendly window.

No accounts. No cloud. No background daemon. No crash reporting. Thirteen of the fourteen modules run entirely offline; only **Leak check**, **Tor check**, and the optional breach check on the Passphrase page touch the network, and only when you press the button. Every module is also available from a scriptable CLI.

**Russian / По-русски:** офлайн-тулкит для анонимности: PGP, шифрование файлов, чистка метаданных, проверка утечек DNS/STUN/IP, генератор парольных фраз, безопасное стирание, хеши, vanity `.onion` и проверка Tor. Всё в одном окне, без телеметрии.

---

## The fourteen modules

| | Module | What you get |
|---|---|---|
| 🔑 | **Passphrase** | Diceware-style phrases from a built-in 2001-word list, live entropy in bits, optional numbers/symbols/capitals. Cryptographically random. Clipboard auto-clears after 30 seconds; optional k-anonymity breach check sends only a 5-char SHA-1 prefix. |
| 🗄️ | **Vault & TOTP** | Local encrypted store (XChaCha20 + Argon2id) for passwords, notes and seed phrases, with a built-in RFC 6238 TOTP generator, live countdown bar, secret generator and `otpauth://` export. |
| ✉️ | **OpenPGP** | Generate RSA 2048/3072/4096 keypairs with a passphrase, encrypt/decrypt messages, sign/verify, inspect key metadata. Powered by PGPy. |
| 🔐 | **File encryption** | XChaCha20-Poly1305 streaming via libsodium secretstream, Argon2id key derivation (128 MB, 3 passes). Encrypt single files or whole folders (tar + encrypt) with progress and `.part` safety. |
| 🖼️ | **Steganography** | Hide an encrypted payload in the LSBs of PNG/BMP/TIFF images. Carrier capacity preview, "has payload?" check, clean failure on wrong passphrase or edited pixels. |
| 🧹 | **Metadata** | Scan and strip EXIF/GPS from images, PDF info + XMP + IDs, OOXML/ODF author & property fields, and media tags via `ffmpeg`. Recursive clearing supported. |
| 🕵️ | **Leak check** | Tor verdict, public IP, DNS leak probe, STUN/UDP exposure, local interfaces and hostname, system DNS servers — a one-click OPSEC audit report. Honours a SOCKS5 proxy. |
| 🧅 | **Tor check** | Fast "Am I on Tor?" verdict against `check.torproject.org` with your exit IP. |
| 🛡️ | **Hardening** | Generates a hardened `torrc` fragment (country-limited exits, IPv6 off, stream isolation, bridges), a `proxychains.conf` with remote DNS, and a deny-by-default kill-switch ruleset for nftables, ufw, Windows Firewall or macOS pf. Text only — nothing is applied automatically. |
| **OPSEC audit** | Offline read-only audit of a Tor Browser profile (`prefs.js`): WebRTC, remote DNS, JS, WebGL, RFP, private mode, sandbox level, extensions, custom homepage, download dir — scored 0-100% — plus local host hygiene notes (hostname, DNS, proxy env, local IP). Exports JSON. |
| 🧩 | **Paper backup** | Shamir secret sharing over GF(256): split a seed phrase, recovery key or note into `OPSEC-SHARE` shares with any threshold `k of n`, rendered as printable QR sheets (or text files). Checksum on every share, duplicate/mixed-split detection, paste shares to recover. |
| 🗑️ | **Secure wipe** | Multi-pass overwrite (random → zero → random), file/directory recursive wipe, and free-space wipe. fsync + rename before unlink. |
| #️⃣ | **Hashes** | MD5, SHA-1, SHA-256/384/512, SHA3-256, BLAKE2b with verify-against-expected and automatic algorithm detection. |
| 🧅 | **Vanity onion** | Real v3 Ed25519 onion service keys, mined across all CPU cores until the address matches your prefix and/or suffix. Exports `hs_ed25519_secret_key`, `hs_ed25519_public_key`, `hostname`, and a raw seed. |

---

## How it compares

| | **OPSEC-TOR** | mkp224o | Snowblind | SpecterNet | Frogglass |
|---|---|---|---|---|---|
| Desktop GUI | ✅ Tkinter, cross-platform | ❌ CLI | ❌ CLI/TUI | ❌ TUI | ✅ PyQt6 |
| Vanity v3 onion + key export | ✅ | ✅ (faster C/SIMD) | ❌ | ❌ | ❌ |
| PGP + XChaCha20/Argon2id encryption | ✅ | ❌ | ❌ | ❌ | ❌ |
| Vault + TOTP | ✅ | ❌ | ❌ | ❌ | ❌ |
| Metadata scrub (images/PDF/Office/media) | ✅ | ❌ | ❌ | ❌ | ⚠️ images only |
| DNS / STUN / WebRTC leak audit | ✅ | ❌ | ✅ Linux-only | ✅ | ❌ |
| Steganography | ✅ | ❌ | ❌ | ❌ | ❌ |
| torrc / proxychains / kill-switch generator | ✅ | ❌ | ✅ partial | ✅ routing only | ❌ |
| Secure wipe + hashes | ✅ | ❌ | ❌ | ⚠️ cleanup | ❌ |
| Offline by default | ✅ | ✅ | ⚠️ | ⚠️ | ✅ |
| CLI mode | ✅ | ✅ | ✅ | ✅ | ❌ |

**Why not just X?** mkp224o is the gold standard for raw onion mining, and we happily recommend it for 6+ character patterns — OPSEC-TOR adds a GUI, multi-core workers, Tor HS key export and the rest of the hygiene chain. Snowblind and SpecterNet are great Linux routing layers; they do not touch keys, metadata or files. VeraCrypt, KeePassXC, MAT2 and ExifTool each solve one slice — OPSEC-TOR is the pocket hygiene center for people already in Tor: generate → encrypt → scrub → audit → wipe → mint an onion, without switching between six tools.

---

## Quick start

### Windows executable

Grab `dist/OPSEC-TOR.exe` from a build (or build it yourself in one command) and double-click. No install, no console window, ~45 MB.

```
python build.py
```

### From source

```bash
git clone https://github.com/MyNameIsNikki/OPSEC-TOR.git
cd OPSEC-TOR
python -m pip install -r requirements.txt
python run.pyw          # Windows
python -m opsec_tor     # any platform
```

Requires Python 3.10+ (tested on 3.14) with Tkinter. On Debian/Ubuntu: `sudo apt install python3-tk`.

### CLI mode

Every action is scriptable — no window required:

```bash
python -m opsec_tor passphrase -n 6
python -m opsec_tor hash README.md -a sha256,blake2b
python -m opsec_tor encrypt secret.zip
python -m opsec_tor decrypt secret.zip.opsec
python -m opsec_tor scrub photo.jpg
python -m opsec_tor wipe old-keys.txt --yes
python -m opsec_tor totp --secret JBSWY3DPEHPK3PXP
python -m opsec_tor vanity myname -w 8 --secret-out hs_ed25519_secret_key
python -m opsec_tor hibp --password 'correct horse battery staple'
python -m opsec_tor torrc torrc --bridges "obfs4 1.2.3.4:443 ABCD cert=... iat-mode=0" -o torrc-opsec.conf
python -m opsec_tor torrc proxychains --chain strict -o proxychains.conf
python -m opsec_tor torrc firewall --platform nftables -o opsec-killswitch.nft
python -m opsec_tor audit --profile "$HOME/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default" --json
python -m opsec_tor qr --file public.asc --dir ./paper-backup --label "PGP public key"

# split a seed phrase 3-of-5 as printable QR share sheets, then recover
python -m opsec_tor shamir --text "witch collapse practice feed shame open despair creek road again sister" -t 3 -n 5 --qr ./shares
cat share-01*.png  # print any 3 sheets; paste their share lines below
python -m opsec_tor shamir --combine --file three-shares.txt
```

---

## Gallery of the things people ask about

**Vanity onion math** — each additional character multiplies expected work by 32 (alphabet `a-z2-7`). A 3-char prefix averages ~33k attempts (instant), 4 chars ~1.1M (seconds on 8 cores), 5 chars ~35M (a minute or two), 6 chars ~1.1B (hours). The miner reports attempts/second and elapsed time live and is safe to Stop; nothing is written until you press **Save keys…**.

**Encryption container** — `OPSEC01\0` magic, 16-byte random salt, Argon2id-derived key (24-byte random nonce), 64 KiB length-prefixed secretstream frames with authentication tags, final frame tagged `FINAL` so truncation is detectable. Passphrase never leaves memory.

**Metadata reality check** — photos: strip EXIF/XMP/IPTC/ICC/PNG text, keep animation, re-encode at quality 95. PDFs: rebuild clone with cleared document info, cleared XMP and fresh file ID. Office: drop `docProps/*`, normalise zip timestamps to 1980-01-01. Media: `ffmpeg -map_metadata -1 -map_chapters -1 -c copy` when ffmpeg is on PATH.

**Leak check** — measures whether your browser/app traffic actually exits through Tor; probes DNS via `bash.ws` random subdomains, STUN over UDP, and lists every local interface so you can spot a NIC that will betray you.

---

## Privacy by design

- **Offline by default.** Only the two network pages make outbound requests, and only on click.
- **No accounts, no analytics, no auto-update, no telemetry.**
- **Standard crypto libraries**: libsodium via PyNaCl, `cryptography`, PGPy, Pillow, pypdf. No homebrew ciphers.
- **Tests included** — `python -m pytest -q`, 49 passed in ~16s.

---

## Tests

```bash
python -m pytest -q
```

Covers file/folder encryption round-trips and wrong-password rejection, PGP generate/encrypt/decrypt/sign/verify, metadata stripping on JPEG and DOCX, multi-pass wipe, hash verify, vanity onion address derivation and key export, passphrase entropy, vault save/load, RFC 6238 TOTP vectors, LSB steganography round-trip, QR paper-backup split/reassemble and PNG rendering, Shamir split/recover/tamper/mixed-split handling, Tor Browser prefs audit scoring, and network leak-check helpers.

---

## Roadmap

- [x] TOTP / one-time-password vault page
- [ ] YubiKey / FIDO2 support for unlocking encrypted vaults
- [x] Tor Browser profile audit (prefs, addons, fingerprint)
- [x] QR + paper backup sheets for PGP keys
- [x] Shamir secret sharing with threshold QR shares (Paper backup page + `shamir` CLI)
- [x] Steganography page (lossless PNG embed/extract with passphrase)
- [x] HIBP k-anonymity breach check, clipboard auto-clear, live mining ETA
- [x] Hardening page: torrc, proxychains and kill-switch generators
- [x] Linux binary + macOS `.app` builds in CI (Windows `.exe`, Linux ELF, macOS app zip)

Ideas and PRs are welcome. Open an issue or start a discussion.

---

## Disclaimer

OPSEC-TOR is a general-purpose privacy tool. You are responsible for how you use it and for complying with the laws of your jurisdiction. Cryptography is math, not a lawyer.

## License

MIT — see [LICENSE](LICENSE).
