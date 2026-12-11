"""Scan orchestration: persisted status transitions + engine execution.

Engines run sequentially in a background thread. Scanned code is never executed.
"""

import hashlib
import logging
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from scan_engineering import run_engineering
from scan_schemas import EngineResult, EngineStatus, ScanStatus, Severity
from scan_security import run_gitleaks, run_semgrep
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .db import EngineRun, Finding, Project, Scan, utcnow
from .workspace import WorkspaceError, resolve_project_path

log = logging.getLogger("scan.orchestrator")

ACTIVE = (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value)
SEVERITY_ORDER = [s.value for s in Severity]


class ScanAlreadyActive(Exception):
    pass


def final_status(results: list[EngineResult]) -> ScanStatus:
    """No engine completed -> failed; any engine not completed -> completed_with_errors."""
    completed = [r for r in results if r.status == EngineStatus.COMPLETED]
    if not completed:
        return ScanStatus.FAILED
    if len(completed) < len(results):
        return ScanStatus.COMPLETED_WITH_ERRORS
    return ScanStatus.COMPLETED


def build_summary(results: list[EngineResult]) -> dict:
    sev = Counter({s: 0 for s in SEVERITY_ORDER})
    for r in results:
        for f in r.findings:
            sev[f.severity.value] += 1
    not_ok = [r.engine for r in results if r.status != EngineStatus.COMPLETED]
    return {
        "total_findings": sum(sev.values()),
        "severity_counts": dict(sev),
        "engine_statuses": {r.engine: r.status.value for r in results},
        "incomplete_engines": not_ok,
        "analysis_complete": not not_ok,
        "engineering": next((r.metrics for r in results if r.engine == "engineering"), {}),
    }


def _fingerprint(tool: str, rule: str, path: str, line: int | None) -> str:
    return hashlib.sha256(f"{tool}|{rule}|{path}|{line or 0}".encode()).hexdigest()


def persist_results(session: Session, scan: Scan, results: list[EngineResult]) -> None:
    seen: Counter[str] = Counter()
    for r in results:
        session.add(
            EngineRun(
                scan_id=scan.id, engine=r.engine, status=r.status.value,
                tool_version=r.tool_version, duration_ms=r.duration_ms,
                finding_count=len(r.findings), message=r.message[:1000],
            )
        )  # fmt: skip
        for f in r.findings:
            fp = _fingerprint(f.tool, f.rule_id, f.file_path, f.line_start)
            seen[fp] += 1  # same rule twice on one line -> distinct stable IDs
            fid = hashlib.sha256(f"{scan.id}|{fp}|{seen[fp]}".encode()).hexdigest()[:40]
            session.add(
                Finding(
                    id=fid, scan_id=scan.id, engine=f.engine, tool=f.tool, rule_id=f.rule_id,
                    title=f.title, description=f.description, severity=f.severity.value,
                    file_path=f.file_path, line_start=f.line_start, line_end=f.line_end,
                    evidence=f.evidence, remediation=f.remediation, fingerprint=fp,
                    meta=dict(f.metadata),
                )
            )  # fmt: skip


class Orchestrator:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        engines: Callable[[Path, Settings, float], list[EngineResult]] | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self._engines = engines or default_engines
        self._lock = threading.Lock()

    def recover_interrupted(self) -> int:
        """Scans left queued/running by a previous process can never finish: fail them."""
        with self.session_factory() as s:
            stale = s.scalars(select(Scan).where(Scan.status.in_(ACTIVE))).all()
            for scan in stale:
                scan.status = ScanStatus.FAILED.value
                scan.finished_at = utcnow()
                scan.error_message = "Interrupted by service restart."
            s.commit()
            return len(stale)

    def create_scan(self, project_id: str) -> Scan:
        with self._lock, self.session_factory() as s:
            active = s.scalar(
                select(Scan.id).where(Scan.project_id == project_id, Scan.status.in_(ACTIVE))
            )
            if active:
                raise ScanAlreadyActive
            scan = Scan(project_id=project_id, status=ScanStatus.QUEUED.value)
            s.add(scan)
            s.commit()
            s.refresh(scan)
            return scan

    def start_background(self, scan_id: str) -> threading.Thread:
        t = threading.Thread(
            target=self.execute, args=(scan_id,), name=f"scan-{scan_id}", daemon=True
        )
        t.start()
        return t

    def execute(self, scan_id: str) -> None:
        """Run a scan to completion. Never raises; failures are persisted."""
        try:
            self._execute(scan_id)
        except Exception:  # noqa: BLE001 - last-resort guard; detail goes to the log only
            log.exception("scan %s crashed", scan_id)
            self._fail(scan_id, "Internal error while running the scan.")

    def _fail(self, scan_id: str, message: str) -> None:
        with self.session_factory() as s:
            scan = s.get(Scan, scan_id)
            if scan and scan.status in ACTIVE:
                scan.status = ScanStatus.FAILED.value
                scan.finished_at = utcnow()
                scan.error_message = message
                s.commit()

    def _execute(self, scan_id: str) -> None:
        with self.session_factory() as s:
            scan = s.get(Scan, scan_id)
            project = s.get(Project, scan.project_id) if scan else None
            if scan is None or project is None:
                return
            scan.status = ScanStatus.RUNNING.value
            scan.started_at = utcnow()
            s.commit()
            relative = project.relative_path

        try:  # re-validate: the directory may have changed since registration
            root = resolve_project_path(self.settings.workspace, relative)
        except WorkspaceError as exc:
            self._fail(scan_id, f"Project path is no longer valid: {exc}")
            return

        deadline = time.monotonic() + self.settings.max_scan_seconds
        results = self._engines(root, self.settings, deadline)

        with self.session_factory() as s:
            scan = s.get(Scan, scan_id)
            persist_results(s, scan, results)
            scan.summary = build_summary(results)
            scan.status = final_status(results).value
            scan.finished_at = utcnow()
            if scan.status == ScanStatus.FAILED.value:
                scan.error_message = "No engine completed successfully."
            s.commit()


def default_engines(root: Path, settings: Settings, deadline: float) -> list[EngineResult]:
    def remaining() -> float:
        return max(1.0, deadline - time.monotonic())

    return [
        run_semgrep(
            root, config=settings.semgrep_config, timeout=remaining(),
            max_file_size=settings.max_file_size_bytes,
        ),
        run_gitleaks(root, timeout=remaining()),
        run_engineering(
            root, max_file_size=settings.max_file_size_bytes, max_files=settings.max_files,
            max_seconds=remaining(), large_file_bytes=settings.large_file_bytes,
        ),
    ]  # fmt: skip
