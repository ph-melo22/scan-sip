"""End-to-end scan with the REAL Semgrep and Gitleaks against examples/vulnerable-demo.

Skipped automatically when either tool is not installed, so a plain `pytest` works on any
machine. CI installs both and runs this file (see .github/workflows/python.yml). Semgrep
downloads its ruleset, so this needs network access.
"""

import shutil
import time
from pathlib import Path

import pytest
from conftest import make_client, wait_for_scan
from scan_api.config import Settings

DEMO = Path(__file__).resolve().parents[2] / "examples" / "vulnerable-demo"
# The fake demo credentials. None of them may ever appear in any API response.
DEMO_SECRETS = [
    "Zq8rT1vN5xKd3LmW9pYc2HsB7eUf4GjA",
    "k9Xv2LmQ7pR4sT8uW1yZ3aB6cD0eF5gH",
    "q7W2eR5tY8uI1oP4aS6dF9gH3jK0lZxC",
]

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (shutil.which("semgrep") and shutil.which("gitleaks")),
        reason="semgrep and gitleaks must both be installed",
    ),
]


@pytest.fixture
def real_client(tmp_path):
    ws = tmp_path / "ws"
    shutil.copytree(DEMO, ws / "demo")
    settings = Settings(
        env="development",
        database_url=f"sqlite:///{tmp_path / 'it.db'}",
        workspace=ws,
        max_scan_seconds=600,
    )
    with make_client(settings) as client:  # default engines = the real ones
        yield client


def test_real_scan_of_the_demo_project(real_client):
    c = real_client
    pid = c.post("/api/v1/projects", json={"name": "demo", "path": "demo"}).json()["id"]
    sid = c.post(f"/api/v1/projects/{pid}/scans").json()["id"]
    scan = wait_for_scan(c, sid, timeout=600)

    assert scan["status"] == "completed", scan
    assert scan["summary"]["analysis_complete"] is True
    runs = {r["engine"]: r for r in scan["engine_runs"]}
    assert runs["security/semgrep"]["status"] == "completed"
    assert runs["security/gitleaks"]["status"] == "completed"
    assert runs["security/gitleaks"]["finding_count"] >= 3  # the three fake credentials
    assert scan["summary"]["severity_counts"]["high"] >= 1

    findings = c.get(f"/api/v1/scans/{sid}/findings", params={"limit": 200}).json()
    assert {"semgrep", "gitleaks"} <= {f["tool"] for f in findings["items"]}

    # SARIF from real tool output keeps the tool versions and relative paths only
    sarif = c.get(f"/api/v1/scans/{sid}/export?format=sarif")
    names = {run["tool"]["driver"]["name"] for run in sarif.json()["runs"]}
    assert {"semgrep", "gitleaks"} <= names

    everything = (
        c.get(f"/api/v1/scans/{sid}/findings", params={"limit": 200}).text
        + sarif.text
        + c.get(f"/api/v1/scans/{sid}/export?format=json").text
        + c.get(f"/api/v1/scans/{sid}").text
    )
    for secret in DEMO_SECRETS:
        assert secret not in everything, "a secret value leaked through the API"
    assert str(real_client.app.state.settings.workspace) not in everything


def test_real_scan_can_be_cancelled(real_client):
    c = real_client
    pid = c.post("/api/v1/projects", json={"name": "demo", "path": "demo"}).json()["id"]
    sid = c.post(f"/api/v1/projects/{pid}/scans").json()["id"]
    time.sleep(1.0)
    assert c.post(f"/api/v1/scans/{sid}/cancel").status_code in (202, 409)  # 409 if it was fast
    scan = wait_for_scan(c, sid, timeout=60)
    assert scan["status"] in {"cancelled", "completed"}
