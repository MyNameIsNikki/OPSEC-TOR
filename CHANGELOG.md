# Changelog

All notable changes to OPSEC-TOR. Format loosely follows Keep a Changelog; versions follow SemVer.

## [1.3.0] - 2026-12-23

### Added
- **Paper backup page**: split seed phrases, recovery keys or notes with Shamir secret sharing over GF(256) — any `k of n` shares restore the secret, fewer reveal nothing. Shares are self-describing `OPSEC-SHARE|1|k|x|base32|checksum` lines; the page prints per-share QR sheets with the threshold and index, checks a pasted set (valid/total/threshold/indexes), detects typos and mixed splits, and recovers the secret. Copied secrets auto-clear the clipboard after 30 seconds.
- **CLI `shamir`**: `--text/--file`, `-t`, `-n`, `--qr DIR` (one QR sheet per share), `-o`, `--combine` to recover from a pasted share file or stdin.
- **`core/shamir.py`**: `split_bytes`, `combine_bytes`, `encode_share`, `decode_share`, `split_text`, `recover_text`, `summarize`, `ShamirError`. Checksum covers version, threshold, index and payload.
- Tests for split/recover, threshold edge cases, randomness, unicode/long secrets, tampering, mixed splits and whitespace tolerance (68 total).
- Version bumped to `1.3.0`.

## [1.2.0] - 2026-12-23

### Added
- **OPSEC audit page** (GUI + CLI `audit`): offline, read-only audit of a Tor Browser `prefs.js` — WebRTC, remote DNS, DNS prefetch, JavaScript, WebGL, RFP, private mode, sandbox level, referrer policy, extensions, custom homepage, auto-save downloads — with a 0-100% profile score, host hygiene notes (hostname, system DNS, proxy env, local IP) and JSON export. Auto-detects profiles in common install locations.
- **QR paper backup** (PGP page button + CLI `qr`): splits any armored key (public or private) or arbitrary text into `OPSEC1|i|n|data` frames, renders numbered PNG sheets sized to fit QR version 40, and reassembles frames back to text. `qr.render_sheet`, `qr.split_payload`, `qr.reassemble`.
- **CI:** Linux ELF binary and macOS `.app` (zipped) build jobs alongside Windows `.exe`; all three attach to GitHub Releases.
- Tests for QR framing/round-trip/rendering and the Tor Browser prefs audit (60 total).

## [1.1.0] - 2026-12-23

### Added
- **Hardening page** (GUI + CLI `torrc`): generates a hardened `torrc` fragment (country-limited exits, IPv6 off, stream isolation, bridges, cookie auth), a `proxychains.conf` with remote DNS, and a deny-by-default kill-switch ruleset for nftables, ufw, Windows Firewall and macOS pf. Pure text output; nothing is applied automatically.
- **Breach check** on the Passphrase page and CLI `hibp`: Have I Been Pwned range API with k-anonymity (only the 5-character SHA-1 prefix is sent, optional `Add-Padding`).
- **Clipboard auto-clear** helper: passphrase copies wipe themselves after 30 seconds if unchanged.
- **Live ETA** while mining vanity onion addresses (based on current keys/s and expected attempts).
- Project files: `CHANGELOG.md`, `SECURITY.md`, GitHub issue templates.
- Tests for HIBP range parsing, torrc/proxychains/firewall generators, ETA formatting.

### Changed
- Version bumped to `1.1.0`.
- README updated: twelve modules, new CLI examples, comparison rows, roadmap ticks.

## [1.0.0] - 2026-12-22

### Added
- Initial release: Passphrase, Vault & TOTP, OpenPGP, File encryption, Steganography, Metadata, Leak check, Tor check, Secure wipe, Hashes and Vanity onion modules in a Tkinter GUI.
- Full CLI (`python -m opsec_tor`), PyInstaller build script, CI matrix (Linux/Windows/macOS), 34 tests, README + launch kit.
