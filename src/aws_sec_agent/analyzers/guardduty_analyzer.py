"""GuardDuty: a detector is on, and its high-severity findings (StackWise SEC-009, SEC-010)."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import MAX_FINDINGS, truncated
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding, Severity

guardduty = regional_client("guardduty")

NAME = "guardduty"
# GuardDuty severity 7.0-8.9 is High and 9.0-10.0 Critical.
HIGH = 7
FINDING_TYPES_URL = (
    "https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html"
)
CRITERIA = {
    "Criterion": {
        "severity": {"GreaterThanOrEqual": HIGH},
        "service.archived": {"Eq": ["false"]},
    }
}
# GuardDuty Resource.ResourceType -> AWS service.
_TYPE_SERVICE = {
    "Instance": "ec2",
    "AccessKey": "iam",
    "S3Bucket": "s3",
    "EKSCluster": "eks",
    "ECSCluster": "ecs",
    "Container": "ecs",
    "Lambda": "lambda",
    "RDSDBInstance": "rds",
    "RDSLimitlessDB": "rds",
    "EC2NetworkInterface": "ec2",
}
_ENABLE = "Enable GuardDuty in every region you use, with a detector set to ENABLED."


def analyze_guardduty() -> list[Finding]:
    detector_ids = [
        detector_id
        for page in guardduty.get_paginator("list_detectors").paginate()
        for detector_id in page.get("DetectorIds", [])
    ]
    if not detector_ids:
        return [
            Finding(
                analyzer=NAME,
                check_id="SEC-009",
                title="GuardDuty is not enabled",
                severity="high",
                resource_id="guardduty",
                detail="No GuardDuty detector exists in this region.",
                remediation=_ENABLE,
            )
        ]
    findings: list[Finding] = []
    for detector_id in detector_ids:
        status = guardduty.get_detector(DetectorId=detector_id).get("Status")
        if status != "ENABLED":
            findings.append(
                Finding(
                    analyzer=NAME,
                    check_id="SEC-009",
                    title="GuardDuty detector is disabled",
                    severity="high",
                    resource_id=detector_id,
                    detail=f"Detector status is {status}.",
                    remediation=_ENABLE,
                )
            )
            continue
        ids: list[str] = []
        for page in guardduty.get_paginator("list_findings").paginate(
            DetectorId=detector_id, FindingCriteria=CRITERIA
        ):
            ids.extend(page.get("FindingIds", []))
            if len(ids) > MAX_FINDINGS:
                break
        for start in range(0, min(len(ids), MAX_FINDINGS), 50):  # get_findings takes 50 ids
            batch = ids[start : min(start + 50, MAX_FINDINGS)]
            response = guardduty.get_findings(DetectorId=detector_id, FindingIds=batch)
            findings.extend(_finding(raw) for raw in response.get("Findings", []))
        if len(ids) > MAX_FINDINGS:
            findings.append(truncated(NAME, "SEC-010", "GuardDuty findings"))
    return findings


def _severity(value: float) -> Severity:
    return "critical" if value >= 9 else "high" if value >= HIGH else "medium"


def _finding(raw: dict) -> Finding:
    resource = raw.get("Resource") or {}
    instance = (resource.get("InstanceDetails") or {}).get("InstanceId")
    finding_type = raw.get("Type", "")
    return Finding(
        analyzer=NAME,
        source="guardduty",
        service=_TYPE_SERVICE.get(resource.get("ResourceType", ""), ""),
        check_id="SEC-010",
        title=raw.get("Title", finding_type),
        severity=_severity(float(raw.get("Severity") or 0)),
        resource_id=instance or resource.get("ResourceType") or raw.get("Id", ""),
        source_id=raw.get("Id", ""),
        detail=f"{finding_type}: {raw.get('Description', '')}",
        remediation=f"Investigate the {finding_type} finding; see {FINDING_TYPES_URL}",
    )
