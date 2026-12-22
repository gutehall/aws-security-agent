"""The data a scan produces: findings, per-analyzer results, and the report.

Every analyzer emits `Finding`. JSON uses camelCase field names (`resourceId`, `checkId`);
Python code uses snake_case. `ReportData` dumped with `by_alias=True` is the `--json` schema.
"""

from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field
from pydantic.alias_generators import to_camel

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
# Where a finding comes from: an AWS security service, or one of this tool's own rules.
Source = Literal["rule", "securityhub", "inspector2", "guardduty", "access-analyzer", "config"]
Verdict = Literal["confirm", "false_positive", "unsure"]

# Bumped when a field in the --json output is renamed, removed, or changes meaning.
SCHEMA_VERSION = 2


class _Model(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class Label(_Model):
    """A local model's verdict on one finding. It never changes the finding or its severity."""

    verdict: Verdict
    why: str = ""
    model: str = ""


class Finding(_Model):
    """One security issue on one resource."""

    analyzer: str
    check_id: str
    title: str
    severity: Severity
    resource_id: str
    # None for a global resource (IAM, S3 account settings, ...).
    region: str | None = None
    # The AWS service the resource belongs to (ec2, s3, iam, ...). The registry fills in the
    # analyzer id when an analyzer leaves it empty.
    service: str = ""
    source: Source = "rule"
    detail: str = ""
    remediation: str = ""
    # The value of the resource's suppress tag when it has one; suppressed findings are listed
    # apart and left out of the counts.
    suppressed: str | None = None
    label: Label | None = None
    # The AWS security service's own id for the finding (GuardDuty, Access Analyzer, Security
    # Hub, Inspector). One resource can carry several of them, so it is part of `id`.
    source_id: str = ""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        """Stable across scans: the same check on the same resource and region keeps its id.
        A finding from an AWS security service also keys on that service's finding id.
        """
        parts = [self.analyzer, self.check_id, self.resource_id, self.region or ""]
        if self.source_id:
            parts.append(self.source_id)
        key = "\x1f".join(parts)
        return "f_" + hashlib.sha256(key.encode()).hexdigest()[:12]


class AnalyzerResult(_Model):
    """One analyzer run: global analyzers run once, regional ones once per region."""

    analyzer: str
    region: str | None = None
    ok: bool
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    analysis_time_ms: float = 0


class AnalyzerRun(_Model):
    analyzer: str
    region: str | None = None
    ok: bool
    findings: int
    error: str | None = None


class ServiceCount(_Model):
    service: str
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0


class Fix(_Model):
    """One check and how many resources fixing it would clear."""

    check_id: str
    title: str
    severity: Severity
    resources: int
    remediation: str = ""


class LlmSummary(_Model):
    """What the optional model review did. `line` is the one-line summary."""

    status: Literal["skipped", "not_configured", "ok", "partial", "failed"]
    line: str
    model: str | None = None
    labelled: int = 0


class ReportData(_Model):
    """Everything the HTML and JSON reports show."""

    schema_version: int = SCHEMA_VERSION
    version: str
    generated_at: str
    account_id: str
    profile: str | None = None
    regions: list[str]
    findings: list[Finding]
    suppressed: list[Finding] = Field(default_factory=list)
    by_severity: dict[str, int]
    by_service: list[ServiceCount] = Field(default_factory=list)
    top_fixes: list[Fix] = Field(default_factory=list)
    analyzers: list[AnalyzerRun]
    warnings: list[str] = Field(default_factory=list)
    llm: LlmSummary
