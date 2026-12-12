"""Finding triage: false positive / accepted risk, stored per project and fingerprint."""

from conftest import wait_for_scan
from scan_api.db import Triage
from sqlalchemy import select
from test_api import register


def scan_project(client, pid) -> str:
    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["id"]
    wait_for_scan(client, sid)
    return sid


def semgrep_finding(client, sid) -> dict:
    items = client.get(f"/api/v1/scans/{sid}/findings", params={"limit": 200}).json()["items"]
    return next(f for f in items if f["tool"] == "semgrep")


def triage_url(sid, fid) -> str:
    return f"/api/v1/scans/{sid}/findings/{fid}/triage"


def test_set_triage_shows_on_the_finding_and_filters(client):
    pid = register(client).json()["id"]
    sid = scan_project(client, pid)
    f = semgrep_finding(client, sid)
    assert f["triage"] is None

    r = client.put(triage_url(sid, f["id"]), json={"status": "false_positive", "note": "  test  "})
    assert r.status_code == 200
    assert r.json()["status"] == "false_positive" and r.json()["note"] == "test"

    assert semgrep_finding(client, sid)["triage"]["status"] == "false_positive"
    base = f"/api/v1/scans/{sid}/findings"
    total = client.get(base).json()["total"]
    opened = client.get(base, params={"triage": "open"}).json()
    done = client.get(base, params={"triage": "triaged"}).json()
    assert done["total"] == 1 and done["items"][0]["id"] == f["id"]
    assert opened["total"] == total - 1
    assert f["id"] not in {x["id"] for x in opened["items"]}


def test_triage_can_be_updated_and_cleared(client):
    pid = register(client).json()["id"]
    sid = scan_project(client, pid)
    f = semgrep_finding(client, sid)
    client.put(triage_url(sid, f["id"]), json={"status": "false_positive"})
    client.put(triage_url(sid, f["id"]), json={"status": "accepted_risk", "note": "ticket 42"})
    t = semgrep_finding(client, sid)["triage"]
    assert (t["status"], t["note"]) == ("accepted_risk", "ticket 42")
    assert (
        client.get(f"/api/v1/scans/{sid}/findings", params={"triage": "triaged"}).json()["total"]
        == 1
    )  # still a single record, not a duplicate

    assert client.delete(triage_url(sid, f["id"])).status_code == 204
    assert semgrep_finding(client, sid)["triage"] is None
    assert client.delete(triage_url(sid, f["id"])).status_code == 204  # idempotent


def test_triage_applies_to_later_scans_of_the_same_project_only(client, workspace):
    pid = register(client).json()["id"]
    first = scan_project(client, pid)
    client.put(
        triage_url(first, semgrep_finding(client, first)["id"]), json={"status": "false_positive"}
    )

    second = scan_project(client, pid)
    assert semgrep_finding(client, second)["triage"]["status"] == "false_positive"

    other = workspace / "other"
    other.mkdir()
    (other / "a.py").write_text("x = 1\n")
    pid2 = register(client, name="Other", path="other").json()["id"]
    unrelated = scan_project(client, pid2)
    assert semgrep_finding(client, unrelated)["triage"] is None


def test_triage_validation_and_not_found(client):
    pid = register(client).json()["id"]
    sid = scan_project(client, pid)
    f = semgrep_finding(client, sid)
    url = triage_url(sid, f["id"])
    assert client.put(url, json={"status": "ignored"}).status_code == 422
    assert client.put(url, json={"status": "false_positive", "note": "x" * 501}).status_code == 422
    assert client.put(url, json={"status": "false_positive", "extra": 1}).status_code == 422
    assert client.put(url, json={}).status_code == 422
    assert client.put(triage_url(sid, "nope"), json={"status": "false_positive"}).status_code == 404
    assert client.get(f"/api/v1/scans/{sid}/findings", params={"triage": "bad"}).status_code == 422

    other = scan_project(client, pid)  # a finding id belongs to one scan only
    assert (
        client.put(triage_url(other, f["id"]), json={"status": "false_positive"}).status_code == 404
    )


def test_exports_carry_the_triage_decision(client):
    pid = register(client).json()["id"]
    sid = scan_project(client, pid)
    f = semgrep_finding(client, sid)
    client.put(triage_url(sid, f["id"]), json={"status": "accepted_risk", "note": "legacy code"})

    js = client.get(f"/api/v1/scans/{sid}/export?format=json").json()
    mine = next(x for x in js["findings"] if x["id"] == f["id"])
    assert mine["triage"] == {"status": "accepted_risk", "note": "legacy code"}
    assert any(x["triage"] is None for x in js["findings"])

    sarif = client.get(f"/api/v1/scans/{sid}/export?format=sarif").json()
    results = [r for run in sarif["runs"] for r in run["results"]]
    suppressed = [r for r in results if "suppressions" in r]
    assert len(suppressed) == 1
    assert suppressed[0]["ruleId"] == "demo.rule"
    assert suppressed[0]["suppressions"] == [
        {"kind": "external", "status": "accepted", "justification": "accepted_risk: legacy code"}
    ]


def test_deleting_a_project_deletes_its_triage(client, settings):
    pid = register(client).json()["id"]
    sid = scan_project(client, pid)
    client.put(
        triage_url(sid, semgrep_finding(client, sid)["id"]), json={"status": "false_positive"}
    )
    with client.app.state.session_factory() as s:
        assert len(s.scalars(select(Triage)).all()) == 1
    assert client.delete(f"/api/v1/projects/{pid}").status_code == 204
    with client.app.state.session_factory() as s:
        assert s.scalars(select(Triage)).all() == []
