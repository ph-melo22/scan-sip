"""Shared contracts between Scan-SIP engines and the API."""

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    CANCELLED = "cancelled"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RawFinding(BaseModel):
    """A finding as produced by an engine adapter, before persistence."""

    engine: str
    tool: str
    rule_id: str
    title: str
    description: str = ""
    severity: Severity = Severity.UNKNOWN
    file_path: str  # relative to the project root, POSIX separators
    line_start: int | None = None
    line_end: int | None = None
    evidence: str = ""
    remediation: str = ""
    metadata: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class EngineResult(BaseModel):
    engine: str
    status: EngineStatus
    tool_version: str | None = None
    duration_ms: int | None = None
    message: str = ""
    findings: list[RawFinding] = Field(default_factory=list)
    metrics: dict = Field(default_factory=dict)


__all__ = [
    "EngineResult",
    "EngineStatus",
    "RawFinding",
    "ScanStatus",
    "Severity",
]
