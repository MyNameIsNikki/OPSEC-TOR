"""Double-click launcher for OPSEC-TOR on Windows (no console window)."""
import multiprocessing
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from opsec_tor.compat import ensure_imghdr  # noqa: E402

ensure_imghdr()

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from opsec_tor.app import main
    main()
