"""Scan exports: a plain JSON document and SARIF 2.1.0.

Both are built only from data already stored (redacted evidence, project-relative paths):
no absolute host paths and no secret values can appear.
"""

from collections.abc import Sequence

from .config import VERSION
from .db import Finding, Scan, Triage

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "warning",  # unrated is never silently downgraded (e.g. leaked secrets)
}
# GitHub code scanning ranks results by this CVSS-like score (string, 0.0-10.0).
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _iso(dt) -> str | None:
    return dt.isoformat() if dt else None


def build_json(
    scan: Scan, findings: Sequence[Finding], triage: dict[str, Triage] | None = None
) -> dict:
    triage = triage or {}
    return {
        "format": "scan-sip-export/1",
        "scan": {
            "id": scan.id,
            "project": scan.project.name if scan.project else None,
            "status": scan.status,
            "started_at": _iso(scan.started_at),
            "finished_at": _iso(scan.finished_at),
            "summary": scan.summary,
            "analysis_complete": bool(scan.summary.get("analysis_complete")),
            "engine_runs": [
                {
                    "engine": r.engine,
                    "status": r.status,
                    "tool_version": r.tool_version,
                    "duration_ms": r.duration_ms,
                    "finding_count": r.finding_count,
                    "message": r.message,
                }
                for r in scan.engine_runs
            ],
        },
        "findings": [
            {
                "id": f.id,
                "engine": f.engine,
                "tool": f.tool,
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "fingerprint": f.fingerprint,
                "metadata": f.meta,
                "triage": (
                    {"status": triage[f.fingerprint].status, "note": triage[f.fingerprint].note}
                    if f.fingerprint in triage
                    else None
                ),
            }
            for f in findings
        ],
    }


def build_sarif(
    scan: Scan, findings: Sequence[Finding], triage: dict[str, Triage] | None = None
) -> dict:
    """One SARIF run per tool, so each tool's rules stay separate. Triaged findings carry a
    SARIF ``suppressions`` entry (code-scanning UIs then treat them as dismissed)."""
    triage = triage or {}
    by_tool: dict[str, list[Finding]] = {}
    for f in findings:
        by_tool.setdefault(f.tool, []).append(f)

    runs = []
    for tool, items in sorted(by_tool.items()):
        version = next(
            (
                r.tool_version
                for r in scan.engine_runs
                if r.engine.endswith(tool) and r.tool_version
            ),
            None,
        )
        rules: dict[str, dict] = {}
        results = []
        for f in items:
            rule = rules.setdefault(
                f.rule_id,
                {
                    "id": f.rule_id,
                    "name": f.title[:100],
                    "shortDescription": {"text": f.title},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "note")},
                },
            )
            if f.remediation:
                rule["help"] = {"text": f.remediation}
            if f.severity in SECURITY_SEVERITY:
                rule.setdefault("properties", {})["security-severity"] = SECURITY_SEVERITY[
                    f.severity
                ]
            region = {}
            if f.line_start:
                region["startLine"] = f.line_start
                if f.line_end and f.line_end >= f.line_start:
                    region["endLine"] = f.line_end
            location = {
                "artifactLocation": {"uri": f.file_path, "uriBaseId": "%SRCROOT%"},
            }
            if region:
                location["region"] = region
            result = {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f.description or f.title},
                "locations": [{"physicalLocation": location}],
                "partialFingerprints": {"scanSipFingerprint/v1": f.fingerprint},
                "properties": {"scan-sip-severity": f.severity, "engine": f.engine},
            }
            t = triage.get(f.fingerprint)
            if t:
                result["suppressions"] = [
                    {
                        "kind": "external",
                        "status": "accepted",
                        "justification": t.status + (f": {t.note}" if t.note else ""),
                    }
                ]
            results.append(result)
        driver = {
            "name": tool,
            "informationUri": "https://github.com/ph-melo22/scan-sip",
            "rules": list(rules.values()),
        }
        if version:
            driver["version"] = version
        runs.append(
            {
                "tool": {"driver": driver},
                "results": results,
                "properties": {
                    "scan-sip-version": VERSION,
                    "analysis_complete": bool(scan.summary.get("analysis_complete")),
                },
            }
        )
    if not runs:  # a valid SARIF file with no findings still needs one run
        runs.append(
            {
                "tool": {"driver": {"name": "scan-sip", "version": VERSION, "rules": []}},
                "results": [],
                "properties": {"analysis_complete": bool(scan.summary.get("analysis_complete"))},
            }
        )
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}
