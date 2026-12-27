from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

_FORMULA_PREFIXES = {"=", "+", "-", "@"}
_FORMULA_LEADERS = {"=", "+", "-", "@", "\t", "\r", "\n"}
_FORMULA_WHITESPACE = " \t\r\n"


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


def _target_mode(path: Path) -> int:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return 0o666 & ~_umask()


def atomic_write_text(path: str | Path, text: str, encoding: str = "utf-8") -> Path:
    """Write text atomically via a same-directory temp file + os.replace.

    Existing files keep their permission bits. New files follow the process umask
    instead of inheriting tempfile's restrictive 0600 mode.
    """
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    mode = _target_mode(out)
    fd, tmp_name = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, out)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return out


def _is_formula_injection(value: str) -> bool:
    if not value:
        return False
    if value[0] in _FORMULA_LEADERS:
        return True
    stripped = value.lstrip(_FORMULA_WHITESPACE)
    return bool(stripped) and stripped[0] in _FORMULA_PREFIXES


def csv_neutralize(value: str) -> str:
    """Prefix spreadsheet formula metacharacters to reduce CSV injection risk."""
    if _is_formula_injection(value):
        return f"'{value}"
    return value


def csv_unescape(value: str) -> str:
    """Undo export neutralization without stripping legitimate leading apostrophes."""
    if value.startswith("'") and _is_formula_injection(value[1:]):
        return value[1:]
    return value
