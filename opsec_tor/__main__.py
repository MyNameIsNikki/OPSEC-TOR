"""python -m opsec_tor"""
from __future__ import annotations

import multiprocessing

from .compat import ensure_imghdr

ensure_imghdr()


def _run():
    from .app import main
    main()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    _run()
