"""Semgrep adapter. Runs `semgrep scan --json` and normalizes the results."""

import json
import stat
import tempfile
import threading
import time
from pathlib import Path

from scan_schemas import EngineResult, EngineStatus, RawFinding, Severity

from ..redact import redact
from ..runner import build_env, find_executable, run_tool, tool_version
from .common import ParseError, as_int, relativize

TOOL = "semgrep"
ENGINE = "security/semgrep"

# Documented severity mapping. Anything else is "unknown" (never guessed).
SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

EXCLUDES = [
    ".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "coverage",
    "__pycache__", ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
]  # fmt: skip

MAX_EVIDENCE_FILE_BYTES = 2 * 1024 * 1024
SAFE_METADATA_KEYS = ("confidence", "category", "technology", "likelihood", "impact")


def map_severity(value: object) -> Severity:
    return SEVERITY_MAP.get(str(value).upper(), Severity.UNKNOWN) if value else Severity.UNKNOWN


def _safe_metadata(meta: object) -> dict:
    out: dict = {}
    if not isinstance(meta, dict):
        return out
    for key in SAFE_METADATA_KEYS:
        v = meta.get(key)
        if isinstance(v, str | int | float | bool):
            out[key] = v if not isinstance(v, str) else v[:100]
        elif isinstance(v, list) and v and all(isinstance(i, str) for i in v):
            out[key] = ", ".join(v)[:200]
    for key in ("cwe", "owasp"):
        v = meta.get(key)
        if isinstance(v, str):
            out[key] = v[:200]
        elif isinstance(v, list):
            out[key] = ", ".join(str(i) for i in v)[:200]
    refs = meta.get("references")
    if isinstance(refs, list) and refs and isinstance(refs[0], str):
        out["reference"] = refs[0][:300]
    return out


def _read_source_line(root: Path, rel: str, line: int | None) -> str:
    """Read one line of a project file (read-only, bounded) when semgrep withholds `lines`
    (it returns "requires login" without an account). The caller redacts it."""
    if line is None:
        return ""
    try:
        target = root / rel
        if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
            return ""
        st = target.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_EVIDENCE_FILE_BYTES:
            return ""  # never open FIFOs/devices: that can block forever
        with target.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, text in enumerate(fh, start=1):
                if lineno == line:
                    return text[:1000]
    except OSError:
        pass
    return ""


def config_rule_prefix(config: str) -> str | None:
    """Semgrep prefixes rule IDs from a local rules path with that path, dot-joined.
    Return that prefix (with trailing dot) so it can be stripped; None for registry configs."""
    path = Path(config).expanduser()
    if not path.exists():
        return None
    base = path.resolve().parent if path.is_file() else path.resolve()
    parts = [p for p in base.parts if p not in ("/", "")]
    return ".".join(parts) + "." if parts else None


def parse_semgrep_output(
    text: str, root: Path, rule_prefix: str | None = None
) -> tuple[list[RawFinding], int, int]:
    """Parse `semgrep --json` stdout.

    Returns (findings, tool_error_count, dropped_count). Raises ParseError for
    anything that is not the expected JSON object.
    """
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise ParseError("Semgrep output was not valid JSON.") from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ParseError("Semgrep output did not contain a 'results' list.")

    findings: list[RawFinding] = []
    dropped = 0
    for item in data["results"]:
        if not isinstance(item, dict):
            dropped += 1
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        rel = relativize(item.get("path"), root)
        rule_id = item.get("check_id")
        if rule_prefix and isinstance(rule_id, str) and rule_id.startswith(rule_prefix):
            rule_id = rule_id[len(rule_prefix) :]  # don't leak host paths via local rule files
        if rel is None or not isinstance(rule_id, str) or not rule_id:
            dropped += 1
            continue
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        end = item.get("end") if isinstance(item.get("end"), dict) else {}
        message = extra.get("message") if isinstance(extra.get("message"), str) else ""
        meta = _safe_metadata(extra.get("metadata"))
        fix = extra.get("fix") if isinstance(extra.get("fix"), str) else ""
        remediation = (
            f"Suggested fix: {redact(fix, 200)}"
            if fix
            else "Review the flagged code and follow the guidance in the rule message"
            + (f" and reference: {meta['reference']}." if "reference" in meta else ".")
        )
        lines = extra.get("lines") if isinstance(extra.get("lines"), str) else ""
        line_start = as_int(start.get("line"))
        if not lines.strip() or lines.strip() == "requires login":
            lines = _read_source_line(root, rel, line_start)
        findings.append(
            RawFinding(
                engine="security",
                tool=TOOL,
                rule_id=rule_id[:300],
                title=rule_id.rsplit(".", 1)[-1][:200],
                description=message[:1000],
                severity=map_severity(extra.get("severity")),
                file_path=rel,
                line_start=line_start,
                line_end=as_int(end.get("line")),
                evidence=redact(lines),
                remediation=remediation[:500],
                metadata=meta,
            )
        )
    errors = data.get("errors")
    return findings, len(errors) if isinstance(errors, list) else 0, dropped


def run_semgrep(
    root: Path,
    *,
    config: str = "p/default",
    timeout: float = 300,
    max_file_size: int = 1_048_576,
    search_path: str | None = None,
    cancel: threading.Event | None = None,
) -> EngineResult:
    started = time.monotonic()

    def result(status: EngineStatus, message: str, **kw) -> EngineResult:
        return EngineResult(
            engine=ENGINE, status=status, message=message,
            duration_ms=int((time.monotonic() - started) * 1000), **kw,
        )  # fmt: skip

    exe = find_executable("semgrep", search_path)
    if exe is None:
        return result(
            EngineStatus.UNAVAILABLE,
            "semgrep is not installed. This is NOT a clean result: no analysis was performed.",
        )

    with tempfile.TemporaryDirectory(prefix="scan-semgrep-") as tmp:
        workdir = Path(tmp)
        version = tool_version(exe, ["--version"], workdir)
        argv = [
            exe, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
            "--no-git-ignore", "--config", config, "--max-target-bytes", str(max_file_size),
            "--timeout", "30",
        ]  # fmt: skip
        for pattern in EXCLUDES:
            argv += ["--exclude", pattern]
        argv.append(str(root))
        try:
            run = run_tool(
                argv, timeout=timeout, cwd=workdir, env=build_env(workdir), cancel=cancel
            )
        except OSError as exc:
            return result(EngineStatus.FAILED, f"Could not start semgrep: {type(exc).__name__}",
                          tool_version=version)  # fmt: skip

    if run.cancelled:
        return result(EngineStatus.CANCELLED, "Cancelled by user.", tool_version=version)
    if run.timed_out:
        return result(EngineStatus.FAILED, f"semgrep timed out after {int(timeout)}s.",
                      tool_version=version)  # fmt: skip
    if run.output_truncated:
        return result(EngineStatus.FAILED, "semgrep output exceeded the size limit.",
                      tool_version=version)  # fmt: skip
    if run.returncode != 0:
        # Non-zero is never treated as "clean". stderr is not echoed (may contain paths).
        return result(EngineStatus.FAILED, f"semgrep exited with status {run.returncode}.",
                      tool_version=version)  # fmt: skip
    try:
        findings, tool_errors, dropped = parse_semgrep_output(
            run.stdout.decode("utf-8", "replace"), root, config_rule_prefix(config)
        )
    except ParseError as exc:
        return result(EngineStatus.FAILED, str(exc), tool_version=version)

    notes = []
    if tool_errors:
        notes.append(f"semgrep reported {tool_errors} non-fatal error(s); coverage may be partial")
    if dropped:
        notes.append(f"{dropped} result(s) discarded (invalid or outside project)")
    return result(
        EngineStatus.COMPLETED,
        "; ".join(notes) or "Scan completed.",
        tool_version=version,
        findings=findings,
        metrics={"ruleset": config, "tool_errors": tool_errors},
    )
