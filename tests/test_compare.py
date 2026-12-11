"""Scan comparison: new / fixed / unchanged (see scan_api.compare for the design)."""

from dataclasses import dataclass
from datetime import timedelta

import pytest
from conftest import make_client, wait_for_scan
from scan_api.compare import Change, diff_findings
from scan_api.db import EngineRun, Finding, Project, Scan, utcnow
from scan_api.orchestrator import _fingerprint
from scan_schemas import EngineResult, EngineStatus, RawFinding, Severity


@dataclass
class FakeFinding:
    id: str
    rule_id: str = "demo.rule"
    tool: str = "semgrep"
    engine: str = "security"
    file_path: str = "src/app.py"
    line_start: int | None = 1
    fingerprint: str = ""

    def __post_init__(self):
        if not self.fingerprint:
            self.fingerprint = _fingerprint(
                self.tool, self.rule_id, self.file_path, self.line_start
            )


def by_change(results, change):
    return [r for r in results if r.change is change]


# ---- pure diff logic -------------------------------------------------------


def test_diff_exact_new_fixed_unchanged():
    base = [FakeFinding("b1", line_start=1), FakeFinding("b2", rule_id="gone", line_start=5)]
    curr = [FakeFinding("c1", line_start=1), FakeFinding("c2", rule_id="fresh", line_start=9)]
    results = diff_findings(base, curr)
    assert [r.finding.id for r in by_change(results, Change.UNCHANGED)] == ["c1"]
    assert [r.finding.id for r in by_change(results, Change.FIXED)] == ["b2"]
    assert [r.finding.id for r in by_change(results, Change.NEW)] == ["c2"]
    unchanged = by_change(results, Change.UNCHANGED)[0]
    assert unchanged.moved is False and unchanged.line_shift is None


def test_diff_line_shift_is_unchanged_moved_not_new_and_fixed():
    # Same tool/rule/path, line moved 10 -> 13 (e.g. three lines inserted above):
    # the fingerprint changes, but this must not read as fixed + new.
    base = [FakeFinding("b1", line_start=10)]
    curr = [FakeFinding("c1", line_start=13)]
    assert base[0].fingerprint != curr[0].fingerprint
    results = diff_findings(base, curr)
    assert len(results) == 1
    (only,) = results
    assert only.change is Change.UNCHANGED
    assert only.moved is True
    assert only.line_shift == 3
    assert only.baseline_line_start == 10
    assert only.finding.id == "c1"


def test_diff_line_shift_upwards_is_negative():
    results = diff_findings([FakeFinding("b1", line_start=20)], [FakeFinding("c1", line_start=7)])
    (only,) = results
    assert only.change is Change.UNCHANGED and only.moved is True and only.line_shift == -13


def test_diff_duplicate_fingerprints_pair_one_to_one():
    fp = _fingerprint("semgrep", "demo.rule", "src/app.py", 4)
    base = [
        FakeFinding("b1", line_start=4, fingerprint=fp),
        FakeFinding("b2", line_start=4, fingerprint=fp),
    ]
    curr = [FakeFinding("c1", line_start=4, fingerprint=fp)]
    results = diff_findings(base, curr)
    assert len(by_change(results, Change.UNCHANGED)) == 1
    assert len(by_change(results, Change.FIXED)) == 1


def test_diff_greedy_nearest_line_pairing():
    base = [FakeFinding("b10", line_start=10), FakeFinding("b20", line_start=20)]
    curr = [FakeFinding("c19", line_start=19), FakeFinding("c30", line_start=30)]
    results = by_change(diff_findings(base, curr), Change.UNCHANGED)
    assert len(results) == 2 and all(r.moved for r in results)
    by_current = {r.finding.id: r.baseline_line_start for r in results}
    assert by_current == {"c19": 20, "c30": 10}  # nearest line wins, not list order


def test_diff_different_path_is_fixed_plus_new_not_moved():
    base = [FakeFinding("b1", file_path="src/a.py", line_start=10)]
    curr = [FakeFinding("c1", file_path="src/b.py", line_start=11)]
    results = diff_findings(base, curr)
    assert [r.change for r in results] == [Change.FIXED, Change.NEW]


def test_diff_no_line_findings_match_exactly():
    base = [FakeFinding("b1", rule_id="large-file", line_start=None)]
    curr = [FakeFinding("c1", rule_id="large-file", line_start=None)]
    results = diff_findings(base, curr)
    assert len(results) == 1 and results[0].change is Change.UNCHANGED
    assert results[0].moved is False


def test_diff_empty_and_identical_scans():
    assert diff_findings([], []) == []
    same = [FakeFinding("b1", line_start=2)]
    results = diff_findings(same, [FakeFinding("c1", line_start=2)])
    assert len(results) == 1 and results[0].change is Change.UNCHANGED


# ---- API-level helpers (direct DB rows) ------------------------------------


def _finding(
    scan_id,
    fid,
    *,
    rule="demo.rule",
    tool="semgrep",
    engine="security",
    path="src/app.py",
    line=1,
    severity="high",
):
    return Finding(
        id=fid, scan_id=scan_id, engine=engine, tool=tool, rule_id=rule,
        title=rule, severity=severity, file_path=path, line_start=line, line_end=line,
        fingerprint=_fingerprint(tool, rule, path, line),
    )  # fmt: skip


def _db_scan(client, project_id, *, status="completed", age_seconds=0, findings=(), runs=None):
    """Insert a scan (age_seconds before now) with findings/engine runs; return its id."""
    runs = runs if runs is not None else {"security/semgrep": "completed"}
    with client.app.state.session_factory() as s:
        scan = Scan(
            project_id=project_id,
            status=status,
            created_at=utcnow() - timedelta(seconds=age_seconds),
            started_at=utcnow() - timedelta(seconds=age_seconds),
            finished_at=utcnow() - timedelta(seconds=age_seconds),
        )
        s.add(scan)
        s.flush()
        for engine_name, run_status in runs.items():
            s.add(EngineRun(scan_id=scan.id, engine=engine_name, status=run_status))
        for f in findings:
            f.scan_id = scan.id
            s.add(f)
        s.commit()
        return scan.id


def _project(client, path="demo"):
    with client.app.state.session_factory() as s:
        p = Project(name="Demo", path=f"/internal/{path}", relative_path=path)
        s.add(p)
        s.commit()
        return p.id


def _compare(client, current_id, baseline_id=None, **params):
    q = {}
    if baseline_id is not None:
        q["baseline_id"] = baseline_id
    q.update(params)
    return client.get(f"/api/v1/scans/{current_id}/compare", params=q)


# ---- API tests --------------------------------------------------------------


def test_compare_endpoint_new_fixed_unchanged_and_moved(client):
    pid = _project(client)
    base = _db_scan(
        client,
        pid,
        age_seconds=120,
        findings=[
            _finding("x", "b-same", line=1),
            _finding("x", "b-moved", rule="moved.rule", line=10),
            _finding("x", "b-gone", rule="gone.rule", line=5),
        ],
    )
    curr = _db_scan(
        client,
        pid,
        age_seconds=60,
        findings=[
            _finding("x", "c-same", line=1),
            _finding("x", "c-moved", rule="moved.rule", line=14),
            _finding("x", "c-new", rule="new.rule", line=3),
        ],
    )
    r = _compare(client, curr, base)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["baseline_scan_id"] == base and body["current_scan_id"] == curr
    assert body["project_id"] == pid
    assert body["summary"] == {
        "new": 1,
        "fixed": 1,
        "unchanged": 2,
        "moved": 1,
        "engines_compared": ["security/semgrep"],
        "baseline_incomplete_engines": [],
        "current_incomplete_engines": [],
        "excluded_baseline_findings": 0,
        "excluded_current_findings": 0,
        "comparison_complete": True,
    }
    by_rule = {i["finding"]["rule_id"]: i for i in body["items"]}
    assert by_rule["moved.rule"]["change"] == "unchanged"
    assert by_rule["moved.rule"]["moved"] is True
    assert by_rule["moved.rule"]["line_shift"] == 4
    assert by_rule["moved.rule"]["baseline_line_start"] == 10
    assert by_rule["moved.rule"]["finding"]["line_start"] == 14
    assert by_rule["gone.rule"]["change"] == "fixed"
    assert by_rule["gone.rule"]["finding"]["id"] == "b-gone"
    assert by_rule["new.rule"]["change"] == "new"
    assert by_rule["new.rule"]["baseline_line_start"] is None
    assert "metadata" in body["items"][0]["finding"]  # alias, as on findings endpoint


def test_compare_defaults_to_previous_scan(client):
    pid = _project(client)
    base = _db_scan(client, pid, age_seconds=120, findings=[_finding("x", "b1", line=1)])
    curr = _db_scan(client, pid, age_seconds=60, findings=[])
    r = _compare(client, curr)
    assert r.status_code == 200, r.text
    assert r.json()["baseline_scan_id"] == base
    assert r.json()["summary"]["fixed"] == 1


def test_compare_without_earlier_scan_is_422(client):
    pid = _project(client)
    only = _db_scan(client, pid, findings=[])
    r = _compare(client, only)
    assert r.status_code == 422
    assert "No earlier scan" in r.json()["error"]["message"]


def test_compare_rejects_missing_self_cross_project_and_newer_baseline(client):
    pid = _project(client)
    other_pid = _project(client, path="other")
    base = _db_scan(client, pid, age_seconds=120)
    curr = _db_scan(client, pid, age_seconds=60)
    foreign = _db_scan(client, other_pid, age_seconds=180)

    assert _compare(client, curr, "00000000-0000-0000-0000-000000000000").status_code == 404
    assert _compare(client, "00000000-0000-0000-0000-000000000000", base).status_code == 404
    assert _compare(client, curr, curr).status_code == 422
    assert _compare(client, curr, foreign).status_code == 422
    assert _compare(client, base, curr).status_code == 422  # baseline newer than current


def test_compare_rejects_active_and_failed_scans(client):
    pid = _project(client)
    base = _db_scan(client, pid, age_seconds=120)
    running = _db_scan(client, pid, age_seconds=60, status="running")
    failed = _db_scan(client, pid, age_seconds=30, status="failed")
    assert _compare(client, running, base).status_code == 409
    assert _compare(client, failed, base).status_code == 422
    assert _compare(client, running).status_code in (409, 422)  # default-baseline path too


def test_compare_excludes_engines_not_completed_in_both(client):
    pid = _project(client)
    runs_base = {"security/semgrep": "completed", "security/gitleaks": "completed"}
    runs_curr = {"security/semgrep": "completed", "security/gitleaks": "unavailable"}
    base = _db_scan(
        client,
        pid,
        age_seconds=120,
        runs=runs_base,
        findings=[
            _finding("x", "b-semgrep", line=1),
            _finding("x", "b-gitleaks", rule="secret", tool="gitleaks", line=2),
        ],
    )
    curr = _db_scan(
        client,
        pid,
        age_seconds=60,
        runs=runs_curr,
        findings=[
            _finding("x", "c-semgrep", line=1),
            _finding("x", "c-gitleaks", rule="secret2", tool="gitleaks", line=3),
        ],
    )
    r = _compare(client, curr, base)
    assert r.status_code == 200, r.text
    body = r.json()
    summary = body["summary"]
    # The vanished/appeared gitleaks findings are excluded, NOT fixed/new:
    # an unavailable scanner must never read as a clean result.
    assert summary["new"] == 0 and summary["fixed"] == 0 and summary["unchanged"] == 1
    assert summary["excluded_baseline_findings"] == 1
    assert summary["excluded_current_findings"] == 1
    assert summary["engines_compared"] == ["security/semgrep"]
    assert summary["current_incomplete_engines"] == ["security/gitleaks"]
    assert summary["comparison_complete"] is False
    assert [i["finding"]["id"] for i in body["items"]] == ["c-semgrep"]


def test_compare_change_filter_severity_filter_and_pagination(client):
    pid = _project(client)
    base = _db_scan(
        client,
        pid,
        age_seconds=120,
        findings=[
            _finding("x", "b1", rule="a.rule", line=1),
            _finding("x", "b2", rule="b.rule", line=2, severity="low"),
        ],
    )
    curr = _db_scan(
        client,
        pid,
        age_seconds=60,
        findings=[
            _finding("x", "c1", rule="c.rule", line=1),
            _finding("x", "c2", rule="d.rule", line=2, severity="low"),
            _finding("x", "c3", rule="e.rule", line=3),
        ],
    )
    only_new = _compare(client, curr, base, change="new").json()
    assert only_new["total"] == 3 and only_new["summary"]["new"] == 3
    assert {i["change"] for i in only_new["items"]} == {"new"}

    high_new = _compare(client, curr, base, change="new", severity="high").json()
    assert high_new["total"] == 2

    page = _compare(client, curr, base, limit=2, offset=4).json()
    assert page["total"] == 5 and len(page["items"]) == 1
    assert _compare(client, curr, base, change="bogus").status_code == 422


def test_compare_via_real_scan_workflow(settings):
    """End-to-end: two orchestrated scans, second with a shifted + a new finding."""

    def result(findings):
        return EngineResult(
            engine="security/semgrep", status=EngineStatus.COMPLETED,
            findings=findings,
        )  # fmt: skip

    scripted = [
        [
            result(
                [
                    RawFinding(
                        engine="security",
                        tool="semgrep",
                        rule_id="keep.rule",
                        title="Keep",
                        severity=Severity.HIGH,
                        file_path="src/app.py",
                        line_start=2,
                    ),
                    RawFinding(
                        engine="security",
                        tool="semgrep",
                        rule_id="gone.rule",
                        title="Gone",
                        severity=Severity.LOW,
                        file_path="src/app.py",
                        line_start=5,
                    ),
                ]
            )
        ],
        [
            result(
                [
                    RawFinding(
                        engine="security",
                        tool="semgrep",
                        rule_id="keep.rule",
                        title="Keep",
                        severity=Severity.HIGH,
                        file_path="src/app.py",
                        line_start=4,
                    ),
                    RawFinding(
                        engine="security",
                        tool="semgrep",
                        rule_id="fresh.rule",
                        title="Fresh",
                        severity=Severity.MEDIUM,
                        file_path="src/app.py",
                        line_start=9,
                    ),
                ]
            )
        ],
    ]

    def sequence(root, s, d):
        return scripted.pop(0)

    with make_client(settings, sequence) as c:
        pid = c.post("/api/v1/projects", json={"name": "Demo", "path": "demo"}).json()["id"]
        first = wait_for_scan(c, c.post(f"/api/v1/projects/{pid}/scans").json()["id"])
        second = wait_for_scan(c, c.post(f"/api/v1/projects/{pid}/scans").json()["id"])

    with make_client(settings, sequence) as c:
        r = c.get(f"/api/v1/scans/{second['id']}/compare?baseline_id={first['id']}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["new"] == 1
    assert body["summary"]["fixed"] == 1
    assert body["summary"]["unchanged"] == 1
    assert body["summary"]["moved"] == 1
    moved = [i for i in body["items"] if i["finding"]["rule_id"] == "keep.rule"][0]
    assert moved["change"] == "unchanged" and moved["line_shift"] == 2


@pytest.mark.parametrize("path", ["/api/v1/scans/{scan_id}/compare"])
def test_openapi_documents_compare_route(client, path):
    assert path in client.get("/openapi.json").json()["paths"]
