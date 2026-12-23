"""Python 3.13+ compatibility shims for third-party packages (pgpy needs imghdr)."""
import sys
import types


def ensure_imghdr() -> None:
    if "imghdr" in sys.modules:
        return
    try:
        import imghdr  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    mod = types.ModuleType("imghdr")
    mod.what = lambda *a, **k: None
    mod.tests = []
    sys.modules["imghdr"] = mod
