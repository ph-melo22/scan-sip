from pathlib import Path

import pytest
from scan_engineering import run_engineering
from scan_engineering.walker import WalkLimits, WalkStats, walk_repository
from scan_schemas import EngineStatus


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "node_modules" / "dep").mkdir(parents=True)
    (r / ".git").mkdir()
    (r / "src" / "a.py").write_text("# TODO: first\nx = 1\n# FIXME later\n# TODO TODO\n")
    (r / "src" / "b.js").write_text("console.log(1)\n")
    (r / "README.md").write_text("hello\n")
    (r / "node_modules" / "dep" / "x.js").write_text("// TODO ignored\n")
    (r / ".git" / "config").write_text("[core]\n")
    (r / ".env").write_text("SECRET=fake-value-for-test\n")
    (r / "id_rsa").write_text("not a real key\n")
    (r / "blob.bin").write_bytes(b"\x00\x01\x02TODO")
    (r / "package-lock.json").write_text("{}\n")
    return r


def names(r: Path, **kw):
    stats = WalkStats()
    files = [f.relative for f in walk_repository(r, WalkLimits(**kw), stats)]
    return files, stats


def test_walker_excludes_generated_sensitive_binary(repo):
    files, stats = names(repo)
    assert sorted(files) == ["README.md", "src/a.py", "src/b.js"]
    assert stats.skipped["sensitive"] == 2
    assert stats.skipped["binary"] == 1
    assert stats.skipped["lockfile"] == 1
    assert stats.lockfiles == ["package-lock.json"]
    assert "node_modules" in stats.excluded_dirs_seen


def test_walker_never_follows_symlinks(repo, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TODO outside")
    (repo / "linkdir").symlink_to(outside, target_is_directory=True)
    (repo / "linkfile").symlink_to(outside / "secret.txt")
    files, stats = names(repo)
    assert not any("secret" in f or f.startswith("link") for f in files)
    assert stats.skipped["symlink"] == 2


def test_walker_file_count_limit(repo):
    files, stats = names(repo, max_files=2)
    assert len(files) == 2
    assert stats.truncated and "file count" in stats.truncated_reason


def test_walker_size_limit(repo):
    (repo / "big.txt").write_text("a" * 5000)
    files, stats = names(repo, max_file_size=1000)
    assert "big.txt" not in files
    assert stats.skipped["too_large"] == 1


def test_engine_counts_and_line_numbers(repo):
    res = run_engineering(repo)
    assert res.status == EngineStatus.COMPLETED
    m = res.metrics
    assert m["file_count"] == 3
    assert m["extension_counts"] == {".py": 1, ".js": 1, ".md": 1}
    assert m["todo_count"] == 3
    assert m["fixme_count"] == 1
    markers = [(f.file_path, f.line_start, f.rule_id) for f in res.findings]
    assert ("src/a.py", 1, "todo-marker") in markers
    assert ("src/a.py", 3, "fixme-marker") in markers
    assert markers.count(("src/a.py", 4, "todo-marker")) == 2
    assert all(f.file_path.startswith(("src", "README")) for f in res.findings)
    assert m["skipped"]["sensitive"] == 2


def test_engine_evidence_never_includes_source_line(repo):
    (repo / "src" / "c.py").write_text("# TODO remove password=hunter2hunter2hunter2\n")
    res = run_engineering(repo)
    ev = [f.evidence for f in res.findings if f.file_path == "src/c.py"]
    assert ev == ["TODO"]


def test_large_file_detection_and_oversized_not_read(repo):
    (repo / "mid.txt").write_text("x" * 600)
    (repo / "huge.txt").write_text("TODO " + "y" * 3000)
    res = run_engineering(repo, large_file_bytes=500, max_file_size=2000)
    large = {f.file_path for f in res.findings if f.rule_id == "large-file"}
    assert large == {"mid.txt", "huge.txt"}
    # huge.txt exceeds max_file_size: reported as large but its content is never scanned
    assert not any(f.file_path == "huge.txt" and f.rule_id.endswith("marker") for f in res.findings)
    assert res.metrics["large_file_count"] == 2


def test_binary_oversized_file_is_not_reported_as_large(repo):
    (repo / "img.png").write_bytes(b"\x89PNG\x00" + b"0" * 5000)
    res = run_engineering(repo, large_file_bytes=500, max_file_size=2000)
    assert not any(f.file_path == "img.png" for f in res.findings)


def test_todo_findings_are_capped_but_counted(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    (r / "many.py").write_text("# TODO\n" * 700)
    res = run_engineering(r)
    assert res.metrics["todo_count"] == 700
    assert sum(1 for f in res.findings if f.rule_id == "todo-marker") == 500
    assert "first 500 of 700" in res.message


def test_special_files_are_skipped_and_never_opened(repo):
    """A FIFO in a hostile repo must not hang the scan (opening it would block forever)."""
    import os
    import signal

    os.mkfifo(repo / "trap.fifo")

    def on_alarm(*_):
        raise AssertionError("walker blocked on a FIFO")

    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(5)
    try:
        files, stats = names(repo)
        res = run_engineering(repo)
    finally:
        signal.alarm(0)
    assert "trap.fifo" not in files
    assert stats.skipped["special"] == 1
    assert res.status == EngineStatus.COMPLETED
