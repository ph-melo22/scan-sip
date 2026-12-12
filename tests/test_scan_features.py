"""Cancel, export (JSON/SARIF) and scan comparison."""

import threading
import time

from conftest import fake_findings_engines, make_client, wait_for_scan
from scan_schemas import EngineResult, EngineStatus
from scan_security.runner import build_env, run_tool
from test_api import register


def start(client, pid) -> str:
    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["id"]
    return sid


# ---- cancel -----------------------------------------------------------------------------
def test_run_tool_cancel_kills_the_process_quickly(tmp_path):
    cancel = threading.Event()
    threading.Timer(0.4, cancel.set).start()
    t0 = time.monotonic()
    run = run_tool(
        ["sleep", "30"], timeout=60, cwd=tmp_path, env=build_env(tmp_path), cancel=cancel
    )
    assert run.cancelled and not run.timed_out and run.returncode is None
    assert time.monotonic() - t0 < 5


def test_cancel_running_scan(settings):
    def blocked(root, s, d, cancel):
        cancel.wait(15)  # a well-behaved engine stops when asked
        return [EngineResult(engine="security/semgrep", status=EngineStatus.CANCELLED)]

    with make_client(settings, blocked) as client:
        pid = register(client).json()["id"]
        sid = start(client, pid)
        r = client.post(f"/api/v1/scans/{sid}/cancel")
        assert r.status_code == 202
        done = wait_for_scan(client, sid)
        assert done["status"] == "cancelled"
        assert done["summary"]["analysis_complete"] is False
        assert client.get(f"/api/v1/scans/{sid}/findings").json()["total"] == 0
        # finished scans cannot be cancelled again; the project can be scanned again
        assert client.post(f"/api/v1/scans/{sid}/cancel").status_code == 409
        assert client.post(f"/api/v1/projects/{pid}/scans").status_code == 202


def test_cancel_unknown_scan_is_404(client):
    r = client.post("/api/v1/scans/00000000-0000-4000-8000-000000000000/cancel")
    assert r.status_code == 404


def test_cancel_completed_scan_is_409(client):
    pid = register(client).json()["id"]
    sid = start(client, pid)
    wait_for_scan(client, sid)
    assert client.post(f"/api/v1/scans/{sid}/cancel").status_code == 409


# ---- export -----------------------------------------------------------------------------
def finished(client, workspace):
    pid = register(client).json()["id"]
    sid = start(client, pid)
    wait_for_scan(client, sid)
    return pid, sid


def test_export_json(client, workspace):
    _, sid = finished(client, workspace)
    r = client.get(f"/api/v1/scans/{sid}/export?format=json")
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith("attachment;")
    body = r.json()
    assert body["format"] == "scan-sip-export/1"
    assert body["scan"]["analysis_complete"] is False  # gitleaks unavailable in the fixture
    assert {f["tool"] for f in body["findings"]} >= {"semgrep", "scan-engineering"}
    assert str(workspace) not in r.text


def test_export_sarif_structure(client, workspace):
    _, sid = finished(client, workspace)
    r = client.get(f"/api/v1/scans/{sid}/export?format=sarif")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/sarif+json")
    doc = r.json()
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    runs = {run["tool"]["driver"]["name"]: run for run in doc["runs"]}
    assert {"semgrep", "scan-engineering"} <= set(runs)
    result = runs["semgrep"]["results"][0]
    assert result["level"] == "error"  # severity high
    assert result["ruleId"] == "demo.rule"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "src/app.py", "uriBaseId": "%SRCROOT%"}
    assert loc["region"]["startLine"] == 2
    assert result["partialFingerprints"]["scanSipFingerprint/v1"]
    rule_ids = {r["id"] for r in runs["semgrep"]["tool"]["driver"]["rules"]}
    assert rule_ids == {"demo.rule"}
    assert str(workspace) not in r.text
    # every result references a declared rule
    for run in doc["runs"]:
        declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
        assert {x["ruleId"] for x in run["results"]} <= declared


def test_export_sarif_without_findings_is_still_valid(settings, workspace):
    def nothing(root, s, d, cancel=None):
        return [EngineResult(engine="engineering", status=EngineStatus.COMPLETED)]

    with make_client(settings, nothing) as client:
        _, sid = finished(client, workspace)
        doc = client.get(f"/api/v1/scans/{sid}/export?format=sarif").json()
        assert doc["runs"] and doc["runs"][0]["results"] == []


def test_export_rejects_bad_format_and_active_scan(settings, workspace):
    gate = threading.Event()

    def blocked(root, s, d, cancel=None):
        gate.wait(10)
        return fake_findings_engines(root, s, d, cancel)

    with make_client(settings, blocked) as client:
        pid = register(client).json()["id"]
        sid = start(client, pid)
        assert client.get(f"/api/v1/scans/{sid}/export").status_code == 409
        assert client.get(f"/api/v1/scans/{sid}/export?format=xml").status_code == 422
        gate.set()
        wait_for_scan(client, sid)


# ---- diff -------------------------------------------------------------------------------
def test_diff_new_fixed_unchanged(client, workspace):
    pid = register(client).json()["id"]
    first = start(client, pid)
    wait_for_scan(client, first)
    time.sleep(0.01)
    (workspace / "demo" / "src" / "app.py").write_text("print('hi')\n# FIXME: later\n")
    second = start(client, pid)
    wait_for_scan(client, second)

    r = client.get(f"/api/v1/scans/{second}/diff")
    assert r.status_code == 200
    d = r.json()
    assert d["base_scan_id"] == first
    assert d["counts"]["new"] >= 1 and d["counts"]["fixed"] >= 1
    assert any("FIXME" in f["title"] or f["rule_id"] for f in d["new"])
    assert d["comparable"] is False  # gitleaks was unavailable -> do not trust "fixed"
    # the explicit base gives the same answer
    assert (
        client.get(f"/api/v1/scans/{second}/diff?base_id={first}").json()["counts"] == d["counts"]
    )


def test_diff_identical_scans_have_no_changes(client):
    pid = register(client).json()["id"]
    first = start(client, pid)
    wait_for_scan(client, first)
    second = start(client, pid)
    wait_for_scan(client, second)
    d = client.get(f"/api/v1/scans/{second}/diff").json()
    assert d["counts"]["new"] == 0 and d["counts"]["fixed"] == 0
    assert d["counts"]["unchanged"] > 0


def test_diff_errors(client, workspace):
    pid = register(client).json()["id"]
    only = start(client, pid)
    wait_for_scan(client, only)
    assert client.get(f"/api/v1/scans/{only}/diff").status_code == 404  # nothing earlier
    assert client.get(f"/api/v1/scans/{only}/diff?base_id={only}").status_code == 422

    other = workspace / "other"
    other.mkdir()
    (other / "a.py").write_text("x = 1\n")
    pid2 = register(client, name="Other", path="other").json()["id"]
    other_scan = start(client, pid2)
    wait_for_scan(client, other_scan)
    r = client.get(f"/api/v1/scans/{only}/diff?base_id={other_scan}")
    assert r.status_code == 422
