import os
from pathlib import Path


class ParseError(ValueError):
    """Tool output was not the expected machine-readable format."""


def relativize(path_str: object, root: Path) -> str | None:
    """Project-relative POSIX path, or None if the path is invalid / outside ``root``."""
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        return None
    p = Path(path_str)
    candidate = os.path.normpath(p if p.is_absolute() else root / p)
    root_s = os.path.normpath(root)
    if candidate == root_s or not candidate.startswith(root_s + os.sep):
        return None
    return Path(candidate).relative_to(root_s).as_posix()


def as_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value
