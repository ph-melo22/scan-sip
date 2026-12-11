import json
import stat
import sys
import textwrap
from pathlib import Path

import pytest
from scan_schemas import EngineStatus, Severity
from scan_security import run_gitleaks, run_semgrep
from scan_security.adapters.common import ParseError, relativize
from scan_security.adapters.gitleaks import parse_gitleaks_report
from scan_security.adapters.semgrep import map_severity, parse_semgrep_output
from scan_security.redact import redact
from scan_security.runner import build_env, run_tool

FAKE_SECRET = "FAKE_NOT_A_REAL_SECRET_0123456789abcdef"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "proj"
    r.mkdir()
    return r


@pytest.fixture
def bindir(tmp_path: Path) -> Path:
    d = tmp_path / "bin"
    d.mkdir()
    return d


def make_exe(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    p.chmod(p.stat().st_mode | stat.S_IXUSR)


def semgrep_json(root: Path, **over) -> str:
    item = {
        "check_id": "python.lang.security.audit.eval-detected",
        "path": str(root / "src" / "app.py"),
        "start": {"line": 3, "col": 1},
        "end": {"line": 3, "col": 20},
        "extra": {
            "message": "Detected eval() on user input.",
            "severity": "ERROR",
            "lines": 'password = "hunter2hunter2hunter2hunter2"',
            "metadata": {
                "cwe": ["CWE-95"],
                "confidence": "HIGH",
                "references": ["https://x.test/r"],
            },
        },
    }
    item.update(over)
    return json.dumps({"results": [item], "errors": []})


# ---- parsers ---------------------------------------------------------------------------


def test_semgrep_parse_normalizes(root):
    findings, errs, dropped = parse_semgrep_output(semgrep_json(root), root)
    assert (errs, dropped) == (0, 0)
    f = findings[0]
    assert f.file_path == "src/app.py"  # relative, never absolute
    assert (f.line_start, f.line_end) == (3, 3)
    assert f.severity == Severity.HIGH
    assert f.tool == "semgrep" and f.engine == "security"
    assert "hunter2" not in f.evidence  # secret-like value redacted
    assert f.metadata["cwe"] == "CWE-95"
    assert str(root) not in f.model_dump_json()


def test_semgrep_empty_results(root):
    assert parse_semgrep_output('{"results": [], "errors": []}', root) == ([], 0, 0)


@pytest.mark.parametrize("bad", ["", "not json", "[]", '{"results": "x"}', "{}", "null"])
def test_semgrep_malformed_raises(root, bad):
    with pytest.raises(ParseError):
        parse_semgrep_output(bad, root)


def test_semgrep_drops_paths_outside_project(root):
    text = semgrep_json(root, path="/etc/passwd")
    findings, _, dropped = parse_semgrep_output(text, root)
    assert findings == [] and dropped == 1
    text = semgrep_json(root, path=str(root / ".." / "other.py"))
    assert parse_semgrep_output(text, root)[0] == []


def test_semgrep_counts_tool_errors(root):
    text = json.dumps({"results": [], "errors": [{"x": 1}, {"x": 2}]})
    assert parse_semgrep_output(text, root)[1] == 2


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("ERROR", Severity.HIGH), ("warning", Severity.MEDIUM), ("INFO", Severity.LOW),
     ("CRITICAL", Severity.CRITICAL), ("INVENTORY", Severity.UNKNOWN), (None, Severity.UNKNOWN),
     ("", Severity.UNKNOWN), ("banana", Severity.UNKNOWN)],
)  # fmt: skip
def test_severity_mapping(raw, expected):
    assert map_severity(raw) == expected


def gitleaks_json(root: Path, **over) -> str:
    item = {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "StartLine": 7,
        "EndLine": 7,
        "Match": f"api_key = {FAKE_SECRET}",
        "Secret": FAKE_SECRET,
        "Line": f"api_key = {FAKE_SECRET}",
        "File": str(root / "config.py"),
    }
    item.update(over)
    return json.dumps([item])


def test_gitleaks_parse_never_returns_secret(root):
    findings, dropped = parse_gitleaks_report(gitleaks_json(root), root)
    assert dropped == 0
    f = findings[0]
    assert (f.file_path, f.line_start, f.rule_id) == ("config.py", 7, "generic-api-key")
    dumped = f.model_dump_json()
    assert FAKE_SECRET not in dumped
    assert "[REDACTED]" in f.evidence
    assert f.severity == Severity.UNKNOWN


def test_gitleaks_empty_and_null(root):
    assert parse_gitleaks_report("[]", root) == ([], 0)
    assert parse_gitleaks_report("null", root) == ([], 0)


@pytest.mark.parametrize("bad", ["{", "{}", '"x"', "[1, 2"])
def test_gitleaks_malformed(root, bad):
    with pytest.raises(ParseError):
        parse_gitleaks_report(bad, root)


def test_gitleaks_drops_invalid_entries(root):
    text = json.dumps([1, {"RuleID": "", "File": str(root / "a")}, {"RuleID": "r", "File": "/x/y"}])
    findings, dropped = parse_gitleaks_report(text, root)
    assert findings == [] and dropped == 3


def test_relativize_blocks_prefix_tricks(root):
    assert relativize(str(root) + "-evil/a.py", root) is None
    assert relativize(str(root), root) is None
    assert relativize("a/b.py", root) == "a/b.py"
    assert relativize("../a.py", root) is None
    assert relativize(None, root) is None


# ---- redaction -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        f"token = '{FAKE_SECRET}'",
        "password: hunter2hunter2",
        "Authorization: Bearer abcdefghijklmnop123456",
        "key " + "AKIA" + "ABCDEFGHIJKLMNOP" + " end",
        "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
        "-----BEGIN RSA " + "PRIVATE KEY-----",
        "x = '" + "AbCdEfGhIjKlMnOpQrSt" + "UvWxYz0123456789abcd" + "'",
    ],
)
def test_redact_masks_secret_like_values(line):
    out = redact(line)
    assert "hunter2" not in out and FAKE_SECRET not in out
    assert "abcdefghijklmnop123456" not in out and ("AKIA" + "ABCDEFGHIJKLMNOP") not in out
    assert "0123456789abcd" not in out and "BEGIN RSA PRIVATE KEY" not in out


def test_redact_is_bounded_and_single_line():
    out = redact("a " * 500 + "\nsecond line")
    assert len(out) <= 200 and "\n" not in out


# ---- runner ----------------------------------------------------------------------------


def test_runner_timeout_kills_process(tmp_path, bindir):
    make_exe(bindir, "slow", "import time\ntime.sleep(30)\n")
    run = run_tool([str(bindir / "slow")], timeout=0.5, cwd=tmp_path, env=build_env(tmp_path))
    assert run.timed_out and run.returncode is None


def test_runner_bounds_output(tmp_path, bindir):
    make_exe(bindir, "noisy", "import sys\nsys.stdout.write('x' * 500000)\n")
    run = run_tool(
        [str(bindir / "noisy")], timeout=10, cwd=tmp_path, env=build_env(tmp_path), max_stdout=1000
    )
    assert len(run.stdout) == 1000 and run.output_truncated


def test_runner_environment_is_minimal_and_redirected(tmp_path, bindir, monkeypatch):
    monkeypatch.setenv("SUPER_SECRET_TOKEN", "leak-me")
    make_exe(bindir, "envdump", "import os, json\nprint(json.dumps(dict(os.environ)))\n")
    run = run_tool([str(bindir / "envdump")], timeout=10, cwd=tmp_path, env=build_env(tmp_path))
    env = json.loads(run.stdout)
    assert "SUPER_SECRET_TOKEN" not in env
    assert env["HOME"].startswith(str(tmp_path))
    assert env["GIT_CONFIG_KEY_0"] == "core.fsmonitor" and env["GIT_CONFIG_VALUE_0"] == "false"


def test_runner_does_not_use_a_shell(tmp_path, bindir):
    make_exe(bindir, "echoargs", "import sys, json\nprint(json.dumps(sys.argv[1:]))\n")
    nasty = "$(touch pwned); `touch pwned2`; && echo hi"
    run = run_tool(
        [str(bindir / "echoargs"), nasty], timeout=10, cwd=tmp_path, env=build_env(tmp_path)
    )
    assert json.loads(run.stdout) == [nasty]
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "pwned2").exists()


# ---- adapters with fake executables ----------------------------------------------------


def test_semgrep_unavailable_is_not_clean(root, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    res = run_semgrep(root, search_path=str(empty))
    assert res.status == EngineStatus.UNAVAILABLE
    assert "NOT a clean result" in res.message and res.findings == []


def test_gitleaks_unavailable_is_not_clean(root, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    res = run_gitleaks(root, search_path=str(empty))
    assert res.status == EngineStatus.UNAVAILABLE


def test_semgrep_end_to_end_with_fake_binary(root, bindir):
    payload = semgrep_json(root)
    make_exe(
        bindir, "semgrep",
        f"""
        import sys
        if "--version" in sys.argv:
            print("1.99.0")
        else:
            assert "--metrics=off" in sys.argv and "--json" in sys.argv
            print({payload!r})
        """,
    )  # fmt: skip
    res = run_semgrep(root, search_path=str(bindir))
    assert res.status == EngineStatus.COMPLETED
    assert res.tool_version == "1.99.0"
    assert len(res.findings) == 1 and res.findings[0].severity == Severity.HIGH


def test_semgrep_nonzero_exit_is_failed_not_clean(root, bindir):
    make_exe(bindir, "semgrep", "import sys\nprint('{\"results\": []}')\nsys.exit(2)\n")
    res = run_semgrep(root, search_path=str(bindir))
    assert res.status == EngineStatus.FAILED and res.findings == []


def test_semgrep_malformed_output_is_failed(root, bindir):
    make_exe(bindir, "semgrep", 'print("garbage")\n')
    assert run_semgrep(root, search_path=str(bindir)).status == EngineStatus.FAILED


def test_semgrep_timeout_is_failed(root, bindir):
    make_exe(
        bindir, "semgrep",
        'import sys, time\nif "--version" in sys.argv:\n    print("1")\n'
        "else:\n    time.sleep(30)\n",
    )  # fmt: skip
    res = run_semgrep(root, search_path=str(bindir), timeout=0.5)
    assert res.status == EngineStatus.FAILED and "timed out" in res.message


def test_gitleaks_end_to_end_with_fake_binary(root, bindir):
    payload = gitleaks_json(root)
    make_exe(
        bindir, "gitleaks",
        f"""
        import sys
        a = sys.argv
        if a[1] == "version":
            print("8.30.0")
        else:
            assert "--redact" in a and "--no-git" in a
            open(a[a.index("--report-path") + 1], "w").write({payload!r})
        """,
    )  # fmt: skip
    res = run_gitleaks(root, search_path=str(bindir))
    assert res.status == EngineStatus.COMPLETED and res.tool_version == "8.30.0"
    assert len(res.findings) == 1
    assert FAKE_SECRET not in res.model_dump_json()


def test_gitleaks_no_report_is_failed(root, bindir):
    make_exe(bindir, "gitleaks", "pass\n")
    res = run_gitleaks(root, search_path=str(bindir))
    assert res.status == EngineStatus.FAILED and "no report" in res.message


def test_gitleaks_nonzero_exit_is_failed(root, bindir):
    make_exe(bindir, "gitleaks", "import sys\nsys.exit(1)\n")
    assert run_gitleaks(root, search_path=str(bindir)).status == EngineStatus.FAILED


# ---- regressions found while validating against real semgrep 1.189 ---------------------


def test_semgrep_evidence_falls_back_to_redacted_source_line(root):
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text('x = 1\ny = 2\npassword = "hunter2hunter2hunter2"\n')
    text = semgrep_json(root, start={"line": 3}, end={"line": 3})
    data = json.loads(text)
    data["results"][0]["extra"]["lines"] = "requires login"  # what semgrep returns w/o account
    findings, _, _ = parse_semgrep_output(json.dumps(data), root)
    assert findings[0].evidence.startswith("password")
    assert "hunter2" not in findings[0].evidence


def test_semgrep_evidence_fallback_refuses_symlinks_and_escapes(root, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("TOP_SECRET_LINE\n")
    (root / "src").mkdir()
    (root / "src" / "app.py").symlink_to(outside)
    data = json.loads(semgrep_json(root))
    data["results"][0]["extra"]["lines"] = "requires login"
    findings, _, _ = parse_semgrep_output(json.dumps(data), root)
    assert findings[0].evidence == ""


def test_semgrep_local_rule_prefix_is_stripped(root, tmp_path):
    from scan_security.adapters.semgrep import config_rule_prefix

    rules = tmp_path / "rules" / "r.yml"
    rules.parent.mkdir()
    rules.write_text("rules: []\n")
    prefix = config_rule_prefix(str(rules))
    assert prefix and prefix.endswith("rules.")
    assert config_rule_prefix("p/default") is None
    data = json.loads(semgrep_json(root, check_id=prefix + "demo.no-eval"))
    findings, _, _ = parse_semgrep_output(json.dumps(data), root, prefix)
    assert findings[0].rule_id == "demo.no-eval"


def test_semgrep_evidence_fallback_does_not_open_fifos(root):
    import os
    import signal

    (root / "src").mkdir()
    os.mkfifo(root / "src" / "app.py")
    data = json.loads(semgrep_json(root))
    data["results"][0]["extra"]["lines"] = "requires login"

    def on_alarm(*_):
        raise AssertionError("blocked reading a FIFO")

    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(5)
    try:
        findings, _, _ = parse_semgrep_output(json.dumps(data), root)
    finally:
        signal.alarm(0)
    assert findings[0].evidence == ""
