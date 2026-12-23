"""python -m opsec_tor            -> GUI
python -m opsec_tor <command>  -> CLI (hash, wipe, encrypt, decrypt, scrub, passphrase, totp, vanity)
"""
from __future__ import annotations

import multiprocessing
import sys

from .compat import ensure_imghdr

ensure_imghdr()


def _run():
    if len(sys.argv) > 1:
        from .cli import main as cli_main
        raise SystemExit(cli_main(sys.argv[1:]))
    from .app import main
    main()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    _run()
