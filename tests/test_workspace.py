import pytest
from scan_api.workspace import SCAN_REPO_ROOT, WorkspaceError, resolve_project_path, to_relative


@pytest.fixture
def ws(tmp_path):
    w = tmp_path / "ws"
    (w / "proj").mkdir(parents=True)
    (w / "nested" / "app").mkdir(parents=True)
    (w / "file.txt").write_text("x")
    return w


def test_valid_relative_path(ws):
    p = resolve_project_path(ws, "proj")
    assert p == (ws / "proj").resolve()
    assert resolve_project_path(ws, "nested/app").name == "app"
    assert to_relative(ws, p) == "proj"


@pytest.mark.parametrize(
    "bad",
    ["", "   ", "../outside", "proj/../../outside", "/etc", "/", "~", "~/x", "C:\\Windows",
     "..\\x", "proj\x00x", "a" * 2000, "."],
)  # fmt: skip
def test_rejects_unsafe_paths(ws, bad):
    with pytest.raises(WorkspaceError):
        resolve_project_path(ws, bad)


def test_rejects_missing_and_non_directory(ws):
    with pytest.raises(WorkspaceError):
        resolve_project_path(ws, "nope")
    with pytest.raises(WorkspaceError):
        resolve_project_path(ws, "file.txt")


def test_rejects_symlink_escaping_workspace(ws, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(WorkspaceError, match="outside"):
        resolve_project_path(ws, "link")


def test_allows_symlink_staying_inside_workspace(ws):
    (ws / "alias").symlink_to(ws / "proj", target_is_directory=True)
    assert resolve_project_path(ws, "alias") == (ws / "proj").resolve()


def test_rejects_missing_workspace(tmp_path):
    with pytest.raises(WorkspaceError):
        resolve_project_path(tmp_path / "missing", "x")


def test_rejects_scan_repository_itself(tmp_path):
    # A workspace that contains the Scan-SIP repo must still refuse to scan it (or its parents).
    link_ws = tmp_path / "ws"
    link_ws.mkdir()
    (link_ws / "self").symlink_to(SCAN_REPO_ROOT, target_is_directory=True)
    # symlink escapes the workspace -> rejected either way
    with pytest.raises(WorkspaceError):
        resolve_project_path(link_ws, "self")


def test_error_messages_do_not_leak_host_paths(ws):
    with pytest.raises(WorkspaceError) as e:
        resolve_project_path(ws, "nope")
    assert str(ws) not in str(e.value)
