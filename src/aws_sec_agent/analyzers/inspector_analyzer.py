"""Inspector2: active critical and high vulnerability findings (EC2, ECR images, Lambda)."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import MAX_FINDINGS, severity_from_label, truncated
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

inspector2 = regional_client("inspector2")

NAME = "inspector2"
FILTER = {
    "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
    "severity": [
        {"comparison": "EQUALS", "value": "CRITICAL"},
        {"comparison": "EQUALS", "value": "HIGH"},
    ],
}


# Account states in which Inspector scans nothing.
_OFF = ("DISABLED", "DISABLING", "SUSPENDED", "SUSPENDING")


def analyze_inspector() -> list[Finding]:
    # Without the status check, an account that never enabled Inspector shows up as an
    # access denied warning. A real access denied on either call still raises.
    accounts = inspector2.batch_get_account_status().get("accounts", [])
    status = (accounts[0].get("state") or {}).get("status") if accounts else None
    if status in _OFF:
        return [
            Finding(
                analyzer=NAME,
                source="inspector2",
                check_id="INS-001",
                title="Inspector is not enabled",
                severity="medium",
                resource_id="inspector2",
                detail=f"Inspector account status is {status} in this region.",
                remediation="Activate Amazon Inspector for EC2, ECR and Lambda scanning.",
            )
        ]
    findings: list[Finding] = []
    pages = inspector2.get_paginator("list_findings").paginate(
        filterCriteria=FILTER, PaginationConfig={"PageSize": 100}
    )
    for page in pages:
        for raw in page.get("findings", []):
            if len(findings) >= MAX_FINDINGS:
                return [*findings, truncated(NAME, "INS-000", "Inspector findings")]
            findings.append(_finding(raw))
    return findings


def _finding(raw: dict) -> Finding:
    resources = raw.get("resources") or [{}]
    vuln = raw.get("packageVulnerabilityDetails") or {}
    remediation = (raw.get("remediation") or {}).get("recommendation") or {}
    kind = resources[0].get("type", "").split("_")  # AWS_EC2_INSTANCE -> ec2
    return Finding(
        analyzer=NAME,
        source="inspector2",
        service=kind[1].lower() if len(kind) > 1 else "",
        check_id=vuln.get("vulnerabilityId") or raw.get("type", "INSPECTOR"),
        title=raw.get("title", ""),
        severity=severity_from_label(raw.get("severity")),
        resource_id=resources[0].get("id", ""),
        source_id=raw.get("findingArn", ""),
        detail=raw.get("description", ""),
        remediation=" ".join(
            part for part in (remediation.get("text"), remediation.get("Url")) if part
        ),
    )
