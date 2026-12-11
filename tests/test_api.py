import threading
from pathlib import Path

import pytest
from conftest import (
    fake_findings_engines,
    make_client,
    real_engines_without_scanners,
    wait_for_scan,
)
from scan_api.db import Scan


def register(client, name="Demo", path="demo"):
    return client.post("/api/v1/projects", json={"name": name, "path": path})


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert set(r.json()) == {"status", "version"}


def test_register_project_returns_relative_path_only(client, workspace):
    r = register(client)
    assert r.status_code == 201
    body = r.json()
    assert body["relative_path"] == "demo"
    assert str(workspace) not in r.text
    assert client.get("/api/v1/projects").json()["total"] == 1
    assert client.get(f"/api/v1/projects/{body['id']}").json()["name"] == "Demo"


@pytest.mark.parametrize(
    "path", ["../escape", "/etc", "missing", "", "demo/../../x", "~", "src/../.."]
)
def test_register_rejects_bad_paths(client, path):
    r = register(client, path=path)
    assert r.status_code == 422
    assert r.json()["error"]["code"] in {"http_error", "validation_error"}


def test_register_rejects_symlink_escape(client, workspace, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (workspace / "evil").symlink_to(outside, target_is_directory=True)
    assert register(client, path="evil").status_code == 422


def test_register_validation(client):
    assert client.post("/api/v1/projects", json={"name": "x"}).status_code == 422
    assert client.post("/api/v1/projects", json={"name": " ", "path": "demo"}).status_code == 422
    assert (
        client.post("/api/v1/projects", json={"name": "x", "path": "demo", "extra": 1}).status_code
        == 422
    )
    assert (
        client.post("/api/v1/projects", json={"name": "a" * 101, "path": "demo"}).status_code == 422
    )


def test_duplicate_project_conflict(client):
    assert register(client).status_code == 201
    assert register(client, name="Other").status_code == 409


def test_request_size_limit(client):
    big = {"name": "x", "path": "demo" + "a" * 40_000}
    assert client.post("/api/v1/projects", json=big).status_code == 413


def test_invalid_ids_and_pagination(client):
    assert client.get("/api/v1/projects/not-a-uuid").status_code == 422
    assert client.get("/api/v1/projects/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/v1/scans/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/v1/projects?limit=0").status_code == 422
    assert client.get("/api/v1/projects?limit=1000").status_code == 422
    assert client.get("/api/v1/projects?offset=-1").status_code == 422


def test_full_scan_workflow(client):
    pid = register(client).json()["id"]
    r = client.post(f"/api/v1/projects/{pid}/scans")
    assert r.status_code == 202
    scan = wait_for_scan(client, r.json()["id"])

    # unavailable engine => completed_with_errors, never "completed"
    assert scan["status"] == "completed_with_errors"
    assert scan["started_at"] and scan["finished_at"]
    runs = {e["engine"]: e for e in scan["engine_runs"]}
    assert runs["security/gitleaks"]["status"] == "unavailable"
    assert runs["security/semgrep"]["status"] == "completed"
    assert runs["engineering"]["status"] == "completed"
    summary = scan["summary"]
    assert summary["analysis_complete"] is False
    assert summary["incomplete_engines"] == ["security/gitleaks"]
    assert summary["severity_counts"]["high"] == 1
    assert summary["engineering"]["file_count"] == 1
    assert summary["engineering"]["todo_count"] == 1

    f = client.get(f"/api/v1/scans/{scan['id']}/findings").json()
    assert f["total"] == 2
    assert f["items"][0]["severity"] == "high"  # sorted most severe first
    assert f["items"][0]["file_path"] == "src/app.py"
    assert "metadata" in f["items"][0]

    only_high = client.get(f"/api/v1/scans/{scan['id']}/findings?severity=high").json()
    assert only_high["total"] == 1
    assert (
        client.get(f"/api/v1/scans/{scan['id']}/findings?engine=engineering").json()["total"] == 1
    )
    assert client.get(f"/api/v1/scans/{scan['id']}/findings?tool=nope").json()["total"] == 0
    assert client.get(f"/api/v1/scans/{scan['id']}/findings?severity=bogus").status_code == 422
    paged = client.get(f"/api/v1/scans/{scan['id']}/findings?limit=1&offset=1").json()
    assert len(paged["items"]) == 1 and paged["total"] == 2

    listing = client.get("/api/v1/scans").json()
    assert listing["total"] == 1 and listing["items"][0]["project_name"] == "Demo"
    assert client.get(f"/api/v1/scans?project_id={pid}").json()["total"] == 1


def test_missing_scanners_are_reported_unavailable_not_clean(settings):
    with make_client(settings, real_engines_without_scanners) as client:
        pid = register(client).json()["id"]
        scan = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    statuses = {e["engine"]: e["status"] for e in scan["engine_runs"]}
    assert statuses["security/semgrep"] == "unavailable"
    assert statuses["security/gitleaks"] == "unavailable"
    assert statuses["engineering"] == "completed"
    assert scan["status"] == "completed_with_errors"
    assert scan["summary"]["analysis_complete"] is False


def test_all_engines_failing_marks_scan_failed(settings):
    from scan_schemas import EngineResult, EngineStatus

    def boom(root, s, d):
        return [EngineResult(engine="engineering", status=EngineStatus.FAILED, message="x")]

    with make_client(settings, boom) as client:
        pid = register(client).json()["id"]
        scan = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    assert scan["status"] == "failed" and scan["error_message"]


def test_engine_crash_is_persisted_as_failed_with_sanitized_message(settings, workspace):
    def crash(root, s, d):
        raise RuntimeError(f"secret detail at {root}")

    with make_client(settings, crash) as client:
        pid = register(client).json()["id"]
        scan = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    assert scan["status"] == "failed"
    assert str(workspace) not in str(scan) and "secret detail" not in str(scan)


def test_history_survives_restart(settings):
    with make_client(settings, fake_findings_engines) as c1:
        pid = register(c1).json()["id"]
        sid = wait_for_scan(c1, c1.post(f"/api/v1/projects/{pid}/scans").json()["id"])["id"]
    with make_client(settings, fake_findings_engines) as c2:
        assert c2.get("/api/v1/projects").json()["total"] == 1
        assert c2.get(f"/api/v1/scans/{sid}").json()["status"] == "completed_with_errors"
        assert c2.get(f"/api/v1/scans/{sid}/findings").json()["total"] == 2


def test_interrupted_scans_are_failed_on_restart(settings):
    gate = threading.Event()

    def blocked(root, s, d):
        gate.wait(10)
        return fake_findings_engines(root, s, d)

    c1 = make_client(settings, blocked)
    with c1:
        pid = register(c1).json()["id"]
        sid = c1.post(f"/api/v1/projects/{pid}/scans").json()["id"]
        # simulate a crash: new process starts while the row is still active
        with make_client(settings, fake_findings_engines) as c2:
            data = c2.get(f"/api/v1/scans/{sid}").json()
            assert data["status"] == "failed"
            assert "restart" in data["error_message"]
        gate.set()


def test_only_one_active_scan_per_project(settings):
    gate = threading.Event()

    def blocked(root, s, d):
        gate.wait(10)
        return fake_findings_engines(root, s, d)

    with make_client(settings, blocked) as client:
        pid = register(client).json()["id"]
        first = client.post(f"/api/v1/projects/{pid}/scans")
        assert first.status_code == 202
        assert client.post(f"/api/v1/projects/{pid}/scans").status_code == 409
        assert client.delete(f"/api/v1/projects/{pid}").status_code == 409
        gate.set()
        wait_for_scan(client, first.json()["id"])
        assert client.post(f"/api/v1/projects/{pid}/scans").status_code == 202


def test_delete_project_removes_records_but_not_files(client, workspace):
    pid = register(client).json()["id"]
    wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    assert client.delete(f"/api/v1/projects/{pid}").status_code == 204
    assert client.get(f"/api/v1/projects/{pid}").status_code == 404
    assert client.get("/api/v1/scans").json()["total"] == 0
    assert (workspace / "demo" / "src" / "app.py").exists()


def test_path_revalidated_at_scan_time(client, workspace, tmp_path):
    pid = register(client).json()["id"]
    import shutil

    shutil.rmtree(workspace / "demo")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (workspace / "demo").symlink_to(outside, target_is_directory=True)  # swapped for a symlink
    scan = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    assert scan["status"] == "failed"
    assert "no longer valid" in scan["error_message"]


def test_unhandled_errors_do_not_leak(settings, monkeypatch):
    with make_client(settings, fake_findings_engines, raise_server_exceptions=False) as client:
        import scan_api.main as m

        monkeypatch.setattr(
            m, "select", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("/etc/x"))
        )
        r = client.get("/api/v1/projects")
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "internal_error", "message": "Internal server error."}}


def test_scan_row_timestamps_are_utc(client):
    pid = register(client).json()["id"]
    scan = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])
    assert scan["created_at"].endswith(("Z", "+00:00"))
    with client.app.state.session_factory() as s:
        row = s.get(Scan, scan["id"])
        assert row.finished_at.tzinfo is not None


def test_cors_only_configured_origin(client):
    ok = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    bad = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_openapi_documents_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    for p in (
        "/health",
        "/api/v1/projects",
        "/api/v1/scans",
        "/api/v1/scans/{scan_id}/findings",
        "/api/v1/scans/{scan_id}/compare",
    ):
        assert p in paths


def test_findings_never_expose_workspace_paths(client, workspace):
    pid = register(client).json()["id"]
    sid = wait_for_scan(client, client.post(f"/api/v1/projects/{pid}/scans").json()["id"])["id"]
    for url in (f"/api/v1/scans/{sid}", f"/api/v1/scans/{sid}/findings", "/api/v1/projects"):
        assert str(workspace) not in client.get(url).text
    assert isinstance(workspace, Path)
