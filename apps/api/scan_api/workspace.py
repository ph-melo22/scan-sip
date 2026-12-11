"""Workspace boundary enforcement.

Projects are registered with a path *relative* to the configured workspace.
The final canonical path must stay inside the workspace, including after
symlink resolution.
"""

from pathlib import Path, PurePosixPath, PureWindowsPath

# Root of the Scan-SIP repository itself (apps/api/scan_api/workspace.py -> repo root).
SCAN_REPO_ROOT = Path(__file__).resolve().parents[3]


class WorkspaceError(ValueError):
    """Raised when a requested path violates the workspace boundary."""


def resolve_project_path(workspace: Path, relative: str) -> Path:
    """Return the canonical absolute path for ``relative`` inside ``workspace``.

    Raises WorkspaceError (with a message safe to show to API clients and no
    host paths) when the path is empty, absolute, contains traversal or NUL
    bytes, does not exist, is not a directory, escapes the workspace through a
    symlink, or is the workspace / the Scan-SIP repository itself.
    """
    if not isinstance(relative, str) or not relative.strip():
        raise WorkspaceError("Path must not be empty.")
    if "\x00" in relative:
        raise WorkspaceError("Path contains invalid characters.")
    if len(relative) > 1024:
        raise WorkspaceError("Path is too long.")

    posix = PurePosixPath(relative)
    windows = PureWindowsPath(relative)
    if posix.is_absolute() or windows.is_absolute() or windows.drive or relative.startswith("~"):
        raise WorkspaceError("Path must be relative to the workspace.")
    if ".." in posix.parts or ".." in windows.parts:
        raise WorkspaceError("Path must not contain '..'.")

    workspace_real = workspace.resolve()
    if not workspace_real.is_dir():
        raise WorkspaceError("The configured workspace directory does not exist.")

    candidate = workspace_real / relative
    try:
        resolved = candidate.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        raise WorkspaceError("Path does not exist inside the workspace.") from None
    except (OSError, RuntimeError):
        raise WorkspaceError("Path could not be resolved.") from None

    if not resolved.is_relative_to(workspace_real):
        raise WorkspaceError("Path resolves outside the workspace.")
    if resolved == workspace_real:
        raise WorkspaceError("Path must point to a project directory inside the workspace.")
    if not resolved.is_dir():
        raise WorkspaceError("Path is not a directory.")
    if resolved == SCAN_REPO_ROOT or SCAN_REPO_ROOT.is_relative_to(resolved):
        raise WorkspaceError("The Scan-SIP repository itself cannot be scanned.")
    return resolved


def to_relative(workspace: Path, absolute: Path) -> str:
    """Workspace-relative POSIX path, for API responses (never absolute)."""
    return absolute.resolve().relative_to(workspace.resolve()).as_posix()
