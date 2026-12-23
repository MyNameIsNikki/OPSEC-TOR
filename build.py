"""Builds a single-file windowed OPSEC-TOR executable via PyInstaller."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    if not shutil.which("pyinstaller"):
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", "OPSEC-TOR",
        "--paths", str(ROOT),
        "--collect-submodules", "opsec_tor",
        "--collect-all", "pgpy",
        "--hidden-import", "nacl.bindings",
        "--hidden-import", "nacl.pwhash.argon2id",
        "--hidden-import", "nacl.secret",
        "--hidden-import", "nacl.signing",
        "--hidden-import", "socks",
        "--hidden-import", "qrcode",
        str(ROOT / "run.pyw"),
    ]
    subprocess.check_call(cmd, cwd=ROOT)
    candidates = [ROOT / "dist" / "OPSEC-TOR.exe", ROOT / "dist" / "OPSEC-TOR",
                  ROOT / "dist" / "OPSEC-TOR.app" / "Contents" / "MacOS" / "OPSEC-TOR"]
    exe = next((p for p in candidates if p.exists()), None)
    if exe is not None and exe.is_file():
        print(f"built: {exe} ({exe.stat().st_size / 1_048_576:.1f} MB)")
    elif exe is not None:
        print(f"built: {exe}")
    else:
        print("build finished")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
