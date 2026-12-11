"""Safe, bounded repository traversal. Never executes or modifies project files."""

import os
import stat
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

EXCLUDED_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "dist", "build",
        ".next", ".nuxt", "coverage", "__pycache__", ".pytest_cache", ".mypy_cache",
        ".ruff_cache", ".tox", ".cache", "target", ".gradle", ".idea", ".terraform",
    }
)  # fmt: skip

# Files whose content must never be read into results.
SENSITIVE_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")

LOCKFILES = frozenset(
    {
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
        "Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "go.sum",
    }
)  # fmt: skip


def is_sensitive(name: str) -> bool:
    lower = name.lower()
    return (
        lower == ".env"
        or lower.startswith(".env.")
        or lower in SENSITIVE_NAMES
        or lower.endswith(SENSITIVE_SUFFIXES)
    )


@dataclass
class WalkLimits:
    max_file_size: int = 1_048_576
    max_files: int = 20_000
    max_seconds: float = 300.0


@dataclass
class WalkStats:
    skipped: Counter = field(default_factory=Counter)
    lockfiles: list[str] = field(default_factory=list)
    excluded_dirs_seen: Counter = field(default_factory=Counter)
    truncated: bool = False
    truncated_reason: str = ""


@dataclass(frozen=True)
class EligibleFile:
    path: Path
    relative: str
    size: int


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def walk_repository(
    root: Path,
    limits: WalkLimits,
    stats: WalkStats,
    *,
    include_oversized: bool = False,
) -> Iterator[EligibleFile]:
    """Yield eligible text files under ``root``.

    - skips generated/dependency dirs, sensitive files, binaries, symlinks;
    - never follows symlinks (they are counted as skipped);
    - stops at ``max_files`` eligible files or ``max_seconds``.
    Files larger than ``max_file_size`` are skipped unless ``include_oversized``
    (used only to report them as large files, never to read them).
    """
    root = root.resolve()
    deadline = time.monotonic() + limits.max_seconds
    yielded = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                stats.skipped["symlink"] += 1
            elif d in EXCLUDED_DIRS:
                stats.excluded_dirs_seen[d] += 1
            else:
                kept.append(d)
        dirnames[:] = kept

        for name in sorted(filenames):
            if time.monotonic() > deadline:
                stats.truncated, stats.truncated_reason = True, "time limit reached"
                return
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()

            if full.is_symlink():
                stats.skipped["symlink"] += 1
                continue
            if name in LOCKFILES:
                stats.lockfiles.append(rel)
                stats.skipped["lockfile"] += 1
                continue
            if is_sensitive(name):
                stats.skipped["sensitive"] += 1
                continue
            try:
                st = full.lstat()  # never follows; never opens
            except OSError:
                stats.skipped["unreadable"] += 1
                continue
            if not stat.S_ISREG(st.st_mode):  # FIFO/socket/device: opening could block forever
                stats.skipped["special"] += 1
                continue
            size = st.st_size
            if size > limits.max_file_size:
                stats.skipped["too_large"] += 1
                if include_oversized and not _looks_binary(full):
                    yield EligibleFile(full, rel, size)
                continue
            if _looks_binary(full):
                stats.skipped["binary"] += 1
                continue
            if yielded >= limits.max_files:
                stats.truncated, stats.truncated_reason = True, "file count limit reached"
                return
            yielded += 1
            yield EligibleFile(full, rel, size)
