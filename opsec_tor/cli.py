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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
