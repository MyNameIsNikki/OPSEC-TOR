# Changelog

All notable changes to OPSEC-TOR. Format loosely follows Keep a Changelog; versions follow SemVer.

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
