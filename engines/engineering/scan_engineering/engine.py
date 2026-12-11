"""Engineering engine: deterministic, local, non-executing repository metrics."""

import re
import time
from collections import Counter
from pathlib import Path

from scan_schemas import EngineResult, EngineStatus, RawFinding, Severity

from .walker import WalkLimits, WalkStats, walk_repository

TOOL = "scan-engineering"
ENGINE = "engineering"
MARKER_RE = re.compile(r"\b(TODO|FIXME)\b")
MAX_TODO_FINDINGS = 500
MAX_LINE_LEN = 2000  # lines longer than this are not scanned (minified/generated)

LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".php": "PHP", ".c": "C", ".h": "C", ".cpp": "C++", ".cs": "C#",
    ".swift": "Swift", ".sh": "Shell", ".html": "HTML", ".css": "CSS", ".md": "Markdown",
    ".json": "JSON", ".yml": "YAML", ".yaml": "YAML", ".toml": "TOML", ".sql": "SQL",
}  # fmt: skip


def run_engineering(
    root: Path,
    *,
    max_file_size: int = 1_048_576,
    max_files: int = 20_000,
    max_seconds: float = 300.0,
    large_file_bytes: int = 512_000,
) -> EngineResult:
    started = time.monotonic()
    limits = WalkLimits(max_file_size, max_files, max_seconds)
    stats = WalkStats()
    ext_counts: Counter[str] = Counter()
    lang_counts: Counter[str] = Counter()
    marker_counts: Counter[str] = Counter()
    findings: list[RawFinding] = []
    file_count = 0
    todo_findings = 0

    try:
        for f in walk_repository(root, limits, stats, include_oversized=True):
            if f.size > large_file_bytes:
                findings.append(
                    RawFinding(
                        engine=ENGINE,
                        tool=TOOL,
                        rule_id="large-file",
                        title="Large file",
                        description=f"File is {f.size} bytes (threshold {large_file_bytes}).",
                        severity=Severity.INFO,
                        file_path=f.relative,
                        evidence=f"size={f.size} bytes",
                        remediation=(
                            "Consider splitting the file or moving generated/bulky data out of "
                            "version control."
                        ),
                        metadata={"size_bytes": f.size, "threshold_bytes": large_file_bytes},
                    )
                )
            if f.size > max_file_size:
                continue  # oversized: reported above, never read

            file_count += 1
            ext = f.path.suffix.lower() or "(none)"
            ext_counts[ext] += 1
            if ext in LANGUAGES:
                lang_counts[LANGUAGES[ext]] += 1

            try:
                with f.path.open("r", encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        if len(line) > MAX_LINE_LEN:
                            continue
                        for m in MARKER_RE.finditer(line):
                            marker = m.group(1)
                            marker_counts[marker] += 1
                            if todo_findings < MAX_TODO_FINDINGS:
                                todo_findings += 1
                                findings.append(
                                    RawFinding(
                                        engine=ENGINE,
                                        tool=TOOL,
                                        rule_id=f"{marker.lower()}-marker",
                                        title=f"{marker} marker",
                                        description=f"A {marker} comment marks unfinished work.",
                                        severity=Severity.INFO,
                                        file_path=f.relative,
                                        line_start=lineno,
                                        line_end=lineno,
                                        evidence=marker,
                                        remediation="Resolve it or track it in an issue.",
                                    )
                                )
            except OSError:
                stats.skipped["unreadable"] += 1
    except OSError as exc:
        return EngineResult(
            engine=ENGINE,
            status=EngineStatus.FAILED,
            message=f"Traversal failed: {type(exc).__name__}",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    total_markers = sum(marker_counts.values())
    message = "Repository inventory completed."
    if stats.truncated:
        message = f"Inventory is partial: {stats.truncated_reason}."
    if total_markers > todo_findings:
        message += f" Only the first {todo_findings} of {total_markers} markers are listed."

    return EngineResult(
        engine=ENGINE,
        status=EngineStatus.COMPLETED,
        tool_version="0.1.0",
        duration_ms=int((time.monotonic() - started) * 1000),
        message=message,
        findings=findings,
        metrics={
            "file_count": file_count,
            "extension_counts": dict(ext_counts.most_common()),
            "language_counts": dict(lang_counts.most_common()),
            "todo_count": marker_counts["TODO"],
            "fixme_count": marker_counts["FIXME"],
            "large_file_count": sum(1 for x in findings if x.rule_id == "large-file"),
            "skipped": dict(stats.skipped),
            "lockfiles": stats.lockfiles,
            "excluded_directories": dict(stats.excluded_dirs_seen),
            "truncated": stats.truncated,
        },
    )
