"""Command-line interface: `python -m opsec_tor <command>`."""
from __future__ import annotations

import argparse
import getpass
import sys
import time
from pathlib import Path

from .compat import ensure_imghdr

ensure_imghdr()


def _ask_password(confirm: bool = False) -> str:
    pw = getpass.getpass("Passphrase: ")
    if confirm and pw != getpass.getpass("Repeat passphrase: "):
        raise SystemExit("passphrases do not match")
    return pw


def _cmd_hash(args) -> int:
    from .core import hashes
    algos = [a.strip() for a in args.algorithms.split(",") if a.strip()] or list(hashes.DEFAULT_ALGOS)
    try:
        result = hashes.hash_file(args.file, algos)
    except hashes.HashError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for name, digest in result.items():
        print(f"{name}: {digest}")
    return 0


def _cmd_wipe(args) -> int:
    from .core import wipe
    target = Path(args.path)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return 2
    if not args.yes:
        print(f"About to wipe {target} with {args.passes} pass(es). Re-run with --yes to confirm.", file=sys.stderr)
        return 1
    try:
        if target.is_dir():
            n = wipe.wipe_path(target, passes=args.passes)
            print(f"wiped {n} file(s) in {target}")
        else:
            wipe.wipe_file(target, passes=args.passes)
            print(f"wiped {target}")
    except wipe.WipeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_encrypt(args) -> int:
    from .core import crypto
    src = Path(args.src)
    pw = _ask_password(confirm=True)
    try:
        if src.is_dir():
            out = crypto.encrypt_folder(src, pw, progress=lambda d, t: None)
            print(out)
        else:
            dst = Path(args.dst) if args.dst else src.with_name(src.name + crypto.EXT)
            crypto.encrypt_file(src, dst, pw, progress=lambda d, t: None)
            print(dst)
    except crypto.CryptoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_decrypt(args) -> int:
    from .core import crypto
    src = Path(args.src)
    pw = _ask_password()
    try:
        if args.out:
            dst = Path(args.out)
            if dst.is_dir() or args.folder:
                crypto.decrypt_folder(src, dst, pw, progress=lambda d, t: None)
            else:
                crypto.decrypt_file(src, dst, pw, progress=lambda d, t: None)
            print(dst)
        else:
            name = src.name[:-len(crypto.EXT)] if src.name.endswith(crypto.EXT) else src.name + ".dec"
            dst = src.with_name(name)
            crypto.decrypt_file(src, dst, pw, progress=lambda d, t: None)
            print(dst)
    except crypto.CryptoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_scrub(args) -> int:
    from .core import metadata
    target = Path(args.path)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return 2
    if target.is_dir():
        results = metadata.clean_path(target, recursive=args.recursive, remove_originals=not args.inplace)
    else:
        try:
            dst = None if args.inplace else (Path(args.out) if args.out else target.with_name(target.stem + ".clean" + target.suffix))
            metadata.clean_file(target, dst, inplace=args.inplace)
            results = [(target, None)]
        except metadata.MetadataError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    ok = sum(1 for _, err in results if err is None)
    bad = len(results) - ok
    print(f"cleaned {ok}, failed {bad}")
    for path, err in results:
        if err:
            print(f"fail: {path}: {err}", file=sys.stderr)
    return 0 if bad == 0 else 1


def _cmd_passphrase(args) -> int:
    from .core import passphrase
    phrase, bits = passphrase.generate(args.words, args.separator, args.capitalize, args.number, args.symbol)
    print(phrase)
    print(f"{bits:.1f} bits - {passphrase.strength_label(bits)}", file=sys.stderr)
    return 0


def _cmd_totp(args) -> int:
    from .core import totp
    secret = args.secret or totp.generate_secret()
    if args.verify:
        ok = totp.verify(secret, args.verify)
        print("valid" if ok else "invalid")
        return 0 if ok else 1
    print(totp.totp(secret))
    if not args.secret:
        print(f"secret: {secret}", file=sys.stderr)
    print(f"{totp.time_remaining()}s remaining", file=sys.stderr)
    return 0


def _cmd_vanity(args) -> int:
    from .core import vanity
    pattern = vanity.normalize_pattern(args.prefix)
    suffix = vanity.normalize_pattern(args.suffix)
    vanity.validate_pattern(pattern)
    vanity.validate_pattern(suffix)
    def cb(attempts: int, elapsed: float) -> None:
        if elapsed > 0:
            print(f"\r{attempts:,} attempts, {attempts / elapsed:,.0f}/s", end="", file=sys.stderr, flush=True)
    result = vanity.mine(pattern, suffix, workers=args.workers, progress=cb, timeout=args.timeout or None)
    print(file=sys.stderr)
    if not result:
        print("no match found", file=sys.stderr)
        return 1
    print(result["address"])
    if args.secret_out:
        pk32, sk64 = vanity.decrypt_secret(result["secret_b64"])
        Path(args.secret_out).write_bytes(vanity.tor_secret_key_file(sk64, pk32))
        Path(args.secret_out).with_name("hostname").write_text(result["address"] + "\n", encoding="utf-8")
        Path(args.secret_out).with_name("hs_ed25519_public_key").write_bytes(vanity.tor_public_key_file(pk32))
        print(f"keys written to {Path(args.secret_out).parent}", file=sys.stderr)
    return 0


def _cmd_hibp(args) -> int:
    from .core import hibp
    pw = args.password if args.password is not None else getpass.getpass("Password to check: ")
    if not pw:
        print("error: empty password", file=sys.stderr)
        return 2
    try:
        res = hibp.check_password(pw, proxy=args.proxy or None)
    except hibp.HibpError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"sha1 prefix: {res['prefix']}")
    print(f"count: {res['count']}")
    print(hibp.exposure_label(res["count"]))
    return 0 if not res["pwned"] else 1


def _cmd_torrc(args) -> int:
    from .core import torrc
    try:
        if args.kind == "torrc":
            bridges = [line.strip() for line in (args.bridges or "").split(";") if line.strip()]
            text = torrc.build_torrc(torrc.TorrcOptions(
                socks_port=args.socks_port, control_port=args.control_port,
                use_bridges=bool(bridges), bridges=bridges, log_level=args.log_level,
                strict_exit=not args.no_strict_exit, disable_ipv6=not args.allow_ipv6))
        elif args.kind == "proxychains":
            text = torrc.build_proxychains(args.chain, args.socks_port)
        else:
            text = torrc.build_firewall_rules(args.platform, args.socks_port)
    except (torrc.TorrcError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def _cmd_qr(args) -> int:
    from .core import qr
    if args.text is not None:
        text = args.text
    elif args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        print("error: pass --text, --file or pipe text on stdin", file=sys.stderr)
        return 2
    if not text.strip():
        print("error: empty input", file=sys.stderr)
        return 2
    try:
        if args.dir:
            label = args.label or "OPSEC-TOR paper backup"
            paths = qr.render_sheet(text, args.dir, prefix=args.prefix, error=args.error,
                                    box_size=args.box_size, label=label)
            for path in paths:
                print(path)
        else:
            single = qr.split_payload(text, error=args.error)
            if len(single) > 1 and not args.first_page:
                print(f"note: payload needs {len(single)} QR frames; writing frame 1 only (use --dir for all, or --first-page to silence)",
                      file=sys.stderr)
            out = args.out or f"{args.prefix}.png"
            print(qr.render_png(single[0], out, error=args.error, box_size=args.box_size))
    except (qr.QrError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_audit(args) -> int:
    import json

    from .core import audit
    result = audit.run_audit(profile=args.profile, browser_root=args.root)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if not result["errors"] else 1
    print(f"profiles found: {len(result['profiles'])}")
    for p in result["profiles"]:
        print(f"  {p}")
    if result["profile"]:
        print(f"auditing: {result['profile']}  (prefs: {result.get('prefs_count', 0)})")
        for f in result["findings"]:
            print(f"[{f['severity']:>4}] {f['title']} — {f['detail']}  (value={f['value']}, expected={f['expected']})")
        print(f"profile score: {result['score']}%")
    for f in result["system"]:
        print(f"[{f['severity']:>4}] {f['title']} — {f['detail']}  (value={f['value']})")
    for err in result["errors"]:
        print(f"error: {err}", file=sys.stderr)
    return 0 if result["profile"] else 1


def _cmd_shamir(args) -> int:
    from .core import qr, shamir

    def read_input() -> str | None:
        if args.text is not None:
            return args.text
        if args.file:
            return Path(args.file).read_text(encoding="utf-8", errors="replace")
        if not sys.stdin.isatty():
            return sys.stdin.read()
        return None

    data = read_input()
    if not data or not data.strip():
        print("error: pass --text, --file or pipe text on stdin", file=sys.stderr)
        return 2
    try:
        if args.combine:
            chunks = ["OPSEC-SHARE|" + c.strip() for c in data.replace("\r", "\n").replace("\n", " ").split("OPSEC-SHARE|") if c.strip()]
            secret = shamir.recover_text(chunks)
            if args.out:
                Path(args.out).write_text(secret, encoding="utf-8")
                print(f"recovered {len(secret)} characters -> {args.out}")
            else:
                print(secret)
            return 0
        shares = shamir.split_text(data, args.threshold, args.total)
        if args.out:
            Path(args.out).write_text("\n\n".join(shares) + "\n", encoding="utf-8")
            print(f"wrote {len(shares)} shares -> {args.out}")
        else:
            for s in shares:
                print(s)
                print()
        if args.qr_dir:
            for i, share in enumerate(shares, 1):
                label = f"OPSEC-TOR share {i} of {len(shares)} - threshold {args.threshold}"
                for path in qr.render_sheet(share + "\n", args.qr_dir, prefix=f"{args.prefix}-{i:02d}", error="m", label=label):
                    print(f"qr: {path}", file=sys.stderr)
        return 0
    except (shamir.ShamirError, qr.QrError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="opsec-tor", description="OPSEC-TOR command line")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hash", help="hash a file")
    p.add_argument("file")
    p.add_argument("-a", "--algorithms", default="", help="comma-separated: md5,sha1,sha256,sha512,sha3_256,blake2b")
    p.set_defaults(func=_cmd_hash)

    p = sub.add_parser("wipe", help="securely overwrite a file or directory")
    p.add_argument("path")
    p.add_argument("-n", "--passes", type=int, default=3)
    p.add_argument("-y", "--yes", action="store_true")
    p.set_defaults(func=_cmd_wipe)

    p = sub.add_parser("encrypt", help="encrypt a file or folder")
    p.add_argument("src")
    p.add_argument("dst", nargs="?")
    p.set_defaults(func=_cmd_encrypt)

    p = sub.add_parser("decrypt", help="decrypt a .opsec file or folder")
    p.add_argument("src")
    p.add_argument("out", nargs="?")
    p.add_argument("--folder", action="store_true", help="treat output as a directory for an encrypted folder")
    p.set_defaults(func=_cmd_decrypt)

    p = sub.add_parser("scrub", help="strip metadata")
    p.add_argument("path")
    p.add_argument("-o", "--out")
    p.add_argument("--inplace", action="store_true")
    p.add_argument("--recursive", action="store_true")
    p.set_defaults(func=_cmd_scrub)

    p = sub.add_parser("passphrase", help="generate a passphrase")
    p.add_argument("-n", "--words", type=int, default=6)
    p.add_argument("-s", "--separator", default="-")
    p.add_argument("--capitalize", action="store_true")
    p.add_argument("--number", action="store_true")
    p.add_argument("--symbol", action="store_true")
    p.set_defaults(func=_cmd_passphrase)

    p = sub.add_parser("totp", help="generate a TOTP code")
    p.add_argument("--secret", help="base32 secret (random if omitted)")
    p.add_argument("--verify", help="verify a code against the secret")
    p.set_defaults(func=_cmd_totp)

    p = sub.add_parser("vanity", help="mine a v3 onion address")
    p.add_argument("prefix", nargs="?", default="")
    p.add_argument("--suffix", default="")
    p.add_argument("-w", "--workers", type=int, default=0)
    p.add_argument("-t", "--timeout", type=float, default=0)
    p.add_argument("--secret-out", help="write hs_ed25519_secret_key to this path")
    p.set_defaults(func=_cmd_vanity)

    p = sub.add_parser("hibp", help="k-anonymity breach check for a password (only SHA-1 prefix5 sent)")
    p.add_argument("--password", help="password to check (prompted if omitted)")
    p.add_argument("--proxy", help="optional HTTP/SOCKS proxy URL")
    p.set_defaults(func=_cmd_hibp)

    p = sub.add_parser("torrc", help="generate hardened torrc / proxychains / kill-switch config")
    p.add_argument("kind", choices=["torrc", "proxychains", "firewall"])
    p.add_argument("--socks-port", type=int, default=9050)
    p.add_argument("--control-port", type=int, default=9051)
    p.add_argument("--log-level", default="notice")
    p.add_argument("--bridges", default="", help="semicolon-separated bridge lines")
    p.add_argument("--no-strict-exit", action="store_true")
    p.add_argument("--allow-ipv6", action="store_true")
    p.add_argument("--chain", default="strict", choices=["strict", "dynamic", "random"])
    p.add_argument("--platform", default="nftables", choices=["nftables", "ufw", "windows", "pf"])
    p.add_argument("-o", "--out", help="write to a file instead of stdout")
    p.set_defaults(func=_cmd_torrc)

    p = sub.add_parser("qr", help="render text/keys as paper-backup QR PNG sheets")
    p.add_argument("--text")
    p.add_argument("--file")
    p.add_argument("-o", "--out", help="output PNG for a single-frame payload")
    p.add_argument("-d", "--dir", help="output directory; writes one PNG per frame")
    p.add_argument("--prefix", default="backup")
    p.add_argument("--label", default="")
    p.add_argument("--error", default="m", choices=["l", "m", "q", "h"])
    p.add_argument("--box-size", type=int, default=8)
    p.add_argument("--first-page", action="store_true")
    p.set_defaults(func=_cmd_qr)

    p = sub.add_parser("audit", help="offline OPSEC audit of a Tor Browser profile and local host")
    p.add_argument("--profile", help="path to a profile dir or prefs.js")
    p.add_argument("--root", help="root directory to search for Tor Browser profiles")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_audit)

    p = sub.add_parser("shamir", help="split a secret into Shamir shares (optionally as QR sheets) or combine shares")
    p.add_argument("--text", help="secret text to split")
    p.add_argument("--file", help="read secret from file (split) or shares from file (--combine)")
    p.add_argument("-t", "--threshold", type=int, default=3)
    p.add_argument("-n", "--total", type=int, default=5)
    p.add_argument("--qr", dest="qr_dir", help="also render one QR sheet per share into this directory")
    p.add_argument("--prefix", default="share")
    p.add_argument("--combine", action="store_true", help="recover the secret from shares instead of splitting")
    p.add_argument("-o", "--out", help="write shares (split) or recovered secret (--combine) to a file")
    p.set_defaults(func=_cmd_shamir)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
