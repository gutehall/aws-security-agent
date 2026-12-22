"""Security Hub: active, failed findings of the enabled standards (FSBP, CIS, PCI ...)."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import (
    MAX_FINDINGS,
    error_code,
    severity_from_label,
    truncated,
)
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

securityhub = regional_client("securityhub")

NAME = "securityhub"
# AwsEc2Instance -> ec2, AwsS3Bucket -> s3
_TYPE_SERVICE = re.compile(r"^Aws([A-Z][a-z0-9]+)")
FILTERS = {
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [
        {"Value": "NEW", "Comparison": "EQUALS"},
        {"Value": "NOTIFIED", "Comparison": "EQUALS"},
    ],
    "ComplianceStatus": [{"Value": "PASSED", "Comparison": "NOT_EQUALS"}],
    "SeverityLabel": [
        {"Value": "CRITICAL", "Comparison": "EQUALS"},
        {"Value": "HIGH", "Comparison": "EQUALS"},
        {"Value": "MEDIUM", "Comparison": "EQUALS"},
    ],
}


def analyze_securityhub() -> list[Finding]:
    findings: list[Finding] = []
    try:
        pages = securityhub.get_paginator("get_findings").paginate(
            Filters=FILTERS, PaginationConfig={"PageSize": 100}
        )
        for page in pages:
            for raw in page.get("Findings", []):
                if len(findings) >= MAX_FINDINGS:
                    return [*findings, truncated(NAME, "HUB-000", "Security Hub findings")]
                findings.append(_finding(raw))
    except ClientError as error:
        # Security Hub is not enabled in this region. Access denied still raises.
        if error_code(error) != "InvalidAccessException":
            raise
        return [
            Finding(
                analyzer=NAME,
                source="securityhub",
                check_id="HUB-001",
                title="Security Hub is not enabled",
                severity="medium",
                resource_id="securityhub",
                detail="Security Hub returned InvalidAccessException: the account is not "
                "subscribed in this region.",
                remediation="Enable Security Hub CSPM with the AWS Foundational Security Best "
                "Practices standard.",
            )
        ]
    return findings


def _finding(raw: dict) -> Finding:
    resources = raw.get("Resources") or [{}]
    remediation = (raw.get("Remediation") or {}).get("Recommendation") or {}
    compliance = raw.get("Compliance") or {}
    generator = raw.get("GeneratorId", "")
    control = compliance.get("SecurityControlId") or generator.rsplit("/", 1)[-1] or "HUB"
    match = _TYPE_SERVICE.match(resources[0].get("Type", ""))
    return Finding(
        analyzer=NAME,
        source="securityhub",
        service=match.group(1).lower() if match else "",
        check_id=control,
        title=raw.get("Title", ""),
        severity=severity_from_label((raw.get("Severity") or {}).get("Label")),
        resource_id=resources[0].get("Id", raw.get("Id", "")),
        source_id=raw.get("Id", ""),
        detail=raw.get("Description", ""),
        remediation=" ".join(
            part for part in (remediation.get("Text"), remediation.get("Url")) if part
        ),
    )
