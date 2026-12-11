"""Helpers shared by the analyzers. No AWS calls here: handles stay in the module that binds
them, so the read-only scan in tests/aws_calls.py sees every call."""

from __future__ import annotations

from aws_sec_agent.models import Finding, Severity

# Findings one analyzer lists per region before it stops and says how many it left out.
MAX_FINDINGS = 500


def error_code(error: BaseException) -> str:
    """The AWS error code of a botocore ClientError, else ""."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        return str((response.get("Error") or {}).get("Code") or "")
    return ""


def truncated(analyzer: str, check_id: str, what: str) -> Finding:
    """An info finding saying the analyzer stopped at MAX_FINDINGS."""
    return Finding(
        analyzer=analyzer,
        check_id=check_id,
        title=f"More {what} than the report lists",
        severity="info",
        resource_id="(truncated)",
        detail=f"Listed the first {MAX_FINDINGS}; the rest were not read.",
        remediation=f"Review the full list of {what} in the AWS console.",
    )


def unverified(analyzer: str, check_id: str, resource_id: str, what: str, error: str) -> Finding:
    """An info finding for one resource whose check failed, so its other checks are unknown."""
    return Finding(
        analyzer=analyzer,
        check_id=check_id,
        title=f"Could not verify {what}",
        severity="info",
        resource_id=resource_id,
        detail=error,
        remediation="Check the permissions behind the profile, then verify this resource by hand.",
    )


def for_service(service: str, findings: list[Finding]) -> list[Finding]:
    """The findings with `service` set."""
    return [f.model_copy(update={"service": service}) for f in findings]


def severity_from_label(label: str | None) -> Severity:
    """CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL as used by Security Hub and Inspector."""
    value = (label or "").lower()
    if value in ("critical", "high", "medium", "low"):
        return value  # type: ignore[return-value]
    return "info"
