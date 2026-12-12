import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scan_api.config import Settings
from scan_api.main import create_app
from scan_api.orchestrator import Orchestrator
from scan_engineering import run_engineering
from scan_schemas import EngineResult, EngineStatus, RawFinding, Severity
from scan_security import run_gitleaks, run_semgrep


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "workspace"
    proj = ws / "demo"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "app.py").write_text("# TODO: tidy\nprint('hi')\n")
    return ws


@pytest.fixture
def settings(tmp_path: Path, workspace: Path) -> Settings:
    return Settings(
        env="development",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        workspace=workspace,
        max_scan_seconds=30,
    )


def fake_findings_engines(
    root: Path, settings: Settings, deadline: float, cancel=None
) -> list[EngineResult]:
    """Real engineering engine + a stubbed semgrep result + gitleaks unavailable."""
    stub = EngineResult(
        engine="security/semgrep",
        status=EngineStatus.COMPLETED,
        tool_version="stub",
        findings=[
            RawFinding(
                engine="security", tool="semgrep", rule_id="demo.rule", title="Demo",
                severity=Severity.HIGH, file_path="src/app.py", line_start=2, line_end=2,
                evidence="print('hi')", remediation="Fix it.",
            )
        ],
    )  # fmt: skip
    missing = EngineResult(
        engine="security/gitleaks", status=EngineStatus.UNAVAILABLE, message="not installed"
    )
    return [stub, missing, run_engineering(root)]


def real_engines_without_scanners(root: Path, settings: Settings, deadline: float, cancel=None):
    nowhere = str(root)  # an empty PATH-like dir: no scanners can be found
    return [
        run_semgrep(root, search_path=nowhere),
        run_gitleaks(root, search_path=nowhere),
        run_engineering(root),
    ]


def make_client(settings: Settings, engines=None, **kw) -> TestClient:
    orch = Orchestrator(settings, None, engines)  # session factory patched in below
    app = create_app(settings, orch)
    orch.session_factory = app.state.session_factory
    return TestClient(app, **kw)


@pytest.fixture
def client(settings):
    with make_client(settings, fake_findings_engines) as c:
        yield c


def wait_for_scan(client: TestClient, scan_id: str, timeout: float = 15.0) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        data = client.get(f"/api/v1/scans/{scan_id}").json()
        if data["status"] not in ("queued", "running"):
            return data
        time.sleep(0.05)
    raise AssertionError("scan did not finish in time")
