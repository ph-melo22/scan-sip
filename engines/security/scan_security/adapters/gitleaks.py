"""Gitleaks adapter. Secret values are never read into Scan-SIP results."""

import json
import tempfile
import threading
import time
from pathlib import Path

from scan_schemas import EngineResult, EngineStatus, RawFinding, Severity

from ..runner import build_env, find_executable, run_tool, tool_version
from .common import ParseError, as_int, relativize

TOOL = "gitleaks"
ENGINE = "security/gitleaks"
MAX_REPORT_BYTES = 20 * 1024 * 1024


def parse_gitleaks_report(text: str, root: Path) -> tuple[list[RawFinding], int]:
    """Parse a gitleaks JSON report. Only RuleID/Description/File/line fields are used:
    ``Secret``, ``Match`` and ``Line`` are intentionally never read."""
    try:
        data = json.loads(text) if text.strip() else None
    except (json.JSONDecodeError, RecursionError):
        raise ParseError("Gitleaks report was not valid JSON.") from None
    if data is None:  # some versions write `null` for "no leaks"
        return [], 0
    if not isinstance(data, list):
        raise ParseError("Gitleaks report was not a JSON list.")

    findings: list[RawFinding] = []
    dropped = 0
    for item in data:
        if not isinstance(item, dict):
            dropped += 1
            continue
        rel = relativize(item.get("File"), root)
        rule_id = item.get("RuleID")
        if rel is None or not isinstance(rule_id, str) or not rule_id:
            dropped += 1
            continue
        desc = item.get("Description") if isinstance(item.get("Description"), str) else ""
        findings.append(
            RawFinding(
                engine="security",
                tool=TOOL,
                rule_id=rule_id[:300],
                title=(desc or rule_id)[:200],
                description="Potential hardcoded secret detected. The value has been redacted.",
                severity=Severity.UNKNOWN,  # gitleaks does not report a severity; not guessed
                file_path=rel,
                line_start=as_int(item.get("StartLine")),
                line_end=as_int(item.get("EndLine")),
                evidence=f"[REDACTED] matched rule '{rule_id[:100]}'",
                remediation=(
                    "Treat the credential as compromised: revoke/rotate it, remove it from the "
                    "code and git history, and load it from environment or a secrets manager."
                ),
            )
        )
    return findings, dropped


def run_gitleaks(
    root: Path,
    *,
    timeout: float = 300,
    search_path: str | None = None,
    cancel: threading.Event | None = None,
) -> EngineResult:
    started = time.monotonic()

    def result(status: EngineStatus, message: str, **kw) -> EngineResult:
        return EngineResult(
            engine=ENGINE, status=status, message=message,
            duration_ms=int((time.monotonic() - started) * 1000), **kw,
        )  # fmt: skip

    exe = find_executable("gitleaks", search_path)
    if exe is None:
        return result(
            EngineStatus.UNAVAILABLE,
            "gitleaks is not installed. This is NOT a clean result: no analysis was performed.",
        )

    with tempfile.TemporaryDirectory(prefix="scan-gitleaks-") as tmp:
        workdir = Path(tmp)
        report = workdir / "report.json"
        version = tool_version(exe, ["version"], workdir)
        argv = [
            exe, "detect", "--no-git", "--source", str(root), "--redact",
            "--report-format", "json", "--report-path", str(report),
            "--exit-code", "0", "--no-banner", "--log-level", "error",
        ]  # fmt: skip
        try:
            run = run_tool(
                argv, timeout=timeout, cwd=workdir, env=build_env(workdir), cancel=cancel
            )
        except OSError as exc:
            return result(EngineStatus.FAILED, f"Could not start gitleaks: {type(exc).__name__}",
                          tool_version=version)  # fmt: skip
        if run.cancelled:
            return result(EngineStatus.CANCELLED, "Cancelled by user.", tool_version=version)
        if run.timed_out:
            return result(EngineStatus.FAILED, f"gitleaks timed out after {int(timeout)}s.",
                          tool_version=version)  # fmt: skip
        if run.returncode != 0:
            return result(EngineStatus.FAILED, f"gitleaks exited with status {run.returncode}.",
                          tool_version=version)  # fmt: skip
        if not report.is_file():
            return result(EngineStatus.FAILED, "gitleaks produced no report file.",
                          tool_version=version)  # fmt: skip
        if report.stat().st_size > MAX_REPORT_BYTES:
            return result(EngineStatus.FAILED, "gitleaks report exceeded the size limit.",
                          tool_version=version)  # fmt: skip
        text = report.read_text(encoding="utf-8", errors="replace")

    try:
        findings, dropped = parse_gitleaks_report(text, root)
    except ParseError as exc:
        return result(EngineStatus.FAILED, str(exc), tool_version=version)
    msg = "Scan completed."
    if dropped:
        msg += f" {dropped} result(s) discarded (invalid or outside project)."
    return result(EngineStatus.COMPLETED, msg, tool_version=version, findings=findings)
