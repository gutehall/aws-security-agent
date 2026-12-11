"""The data a scan produces: findings, per-analyzer results, and the report."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")


class Finding(BaseModel):
    """One security issue on one resource."""

    analyzer: str
    check_id: str
    title: str
    severity: Severity
    resource_id: str
    # None for a global resource (IAM, S3 account settings, ...).
    region: str | None = None
    detail: str = ""
    remediation: str = ""


class AnalyzerResult(BaseModel):
    """One analyzer run: global analyzers run once, regional ones once per region."""

    analyzer: str
    region: str | None = None
    ok: bool
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    analysis_time_ms: float = 0


class AnalyzerRun(BaseModel):
    analyzer: str
    region: str | None = None
    ok: bool
    findings: int
    error: str | None = None


class ReportData(BaseModel):
    """Everything the HTML and JSON reports show."""

    version: str
    generated_at: str
    account_id: str
    profile: str | None = None
    regions: list[str]
    findings: list[Finding]
    by_severity: dict[str, int]
    analyzers: list[AnalyzerRun]
    warnings: list[str] = Field(default_factory=list)
    llm: str
