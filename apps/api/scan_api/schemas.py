"""Pydantic request/response models for the public API (no absolute host paths)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    path: str = Field(min_length=1, max_length=1024, description="Relative to the workspace.")

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    relative_path: str
    created_at: datetime
    updated_at: datetime


class EngineRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    engine: str
    status: str
    tool_version: str | None
    duration_ms: int | None
    finding_count: int
    message: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    project_name: str | None = None
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    summary: dict
    error_message: str | None


class ScanDetail(ScanOut):
    engine_runs: list[EngineRunOut]


TriageStatus = Literal["false_positive", "accepted_risk"]


class TriageIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: TriageStatus
    note: str = Field(default="", max_length=500)


class TriageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    status: TriageStatus
    note: str
    updated_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    scan_id: str
    engine: str
    tool: str
    rule_id: str
    title: str
    description: str
    severity: str
    file_path: str
    line_start: int | None
    line_end: int | None
    evidence: str
    remediation: str
    fingerprint: str
    meta: dict = Field(serialization_alias="metadata")
    created_at: datetime
    triage: TriageOut | None = None  # reviewer decision, shared by all scans of the project


class ScanDiff(BaseModel):
    scan_id: str
    base_scan_id: str
    comparable: bool = Field(
        description="False when either scan was incomplete: 'fixed' may only mean 'not analysed'."
    )
    counts: dict[str, int]
    new: list[FindingOut]
    fixed: list[FindingOut]
    truncated: bool


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class Health(BaseModel):
    status: str
    version: str
