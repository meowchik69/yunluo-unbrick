"""Shared helpers for the yunluo (Redmi Pad MT6789) unbrick toolkit."""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FW_DIR_NAME = "yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0"

_mtk_path_ready = False


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(0x100000), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_mtkclient():
    """Make the external bkerler/mtkclient checkout importable.

    Search order:
      1. $MTKCLIENT_DIR
      2. <repo>/third_party/mtkclient   (created by setup.sh)
      3. <repo>/mtkclient               (legacy layout)
      4. an already-installed `mtkclient` Python package
    """
    global _mtk_path_ready
    if _mtk_path_ready:
        return
    candidates = []
    env = os.environ.get("MTKCLIENT_DIR")
    if env:
        candidates.append(Path(env))
    candidates += [REPO_ROOT / "third_party" / "mtkclient", REPO_ROOT / "mtkclient"]
    for cand in candidates:
        if (cand / "mtkclient" / "Library" / "mtk_class.py").is_file():
            if str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
            _mtk_path_ready = True
            return cand
    try:
        import mtkclient  # noqa: F401
        _mtk_path_ready = True
        return Path("installed")
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            "mtkclient checkout not found. Run ./setup.sh or clone "
            "https://github.com/bkerler/mtkclient into third_party/mtkclient "
            "(or set MTKCLIENT_DIR)."
        ) from exc


def find_fw_dir(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("YUNLUO_FW_DIR")
    if env:
        return Path(env).expanduser()
    cands = sorted(REPO_ROOT.glob("yunluo_global_images_*"))
    if cands:
        return cands[0]
    return REPO_ROOT / DEFAULT_FW_DIR_NAME


class Logger:
    """Timestamped stdout + log file logger (appendable for the DA1 phase)."""

    def __init__(self, path: Path, append: bool = False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "a" if append else "w", encoding="utf-8")
        self.start = time.time()

    def __call__(self, msg: str = ""):
        ts = dt.datetime.now(dt.timezone.utc).strftime("%H:%M:%SZ")
        line = f"[{ts}] {msg}"
        print(line, flush=True)
        try:
            self.fh.write(line + "\n")
            self.fh.flush()
        except ValueError:
            pass

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass
