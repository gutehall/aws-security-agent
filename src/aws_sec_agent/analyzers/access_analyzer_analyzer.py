"""IAM Access Analyzer: an analyzer exists, and its active external-access findings."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import MAX_FINDINGS, truncated
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

accessanalyzer = regional_client("accessanalyzer")

NAME = "access-analyzer"
EXTERNAL = ("ACCOUNT", "ORGANIZATION")


def analyze_access_analyzer() -> list[Finding]:
    analyzers = [
        a
        for page in accessanalyzer.get_paginator("list_analyzers").paginate()
        for a in page.get("analyzers", [])
        if a.get("type") in EXTERNAL and a.get("status") == "ACTIVE"
    ]
    if not analyzers:
        return [
            Finding(
                analyzer=NAME,
                check_id="IAA-001",
                title="No IAM Access Analyzer for external access",
                severity="medium",
                resource_id="access-analyzer",
                detail="No active account or organization analyzer exists in this region.",
                remediation="Create an IAM Access Analyzer with the account (or organization) "
                "as the zone of trust.",
            )
        ]
    findings: list[Finding] = []
    for analyzer in analyzers:
        pages = accessanalyzer.get_paginator("list_findings").paginate(
            analyzerArn=analyzer["arn"], filter={"status": {"eq": ["ACTIVE"]}}
        )
        for page in pages:
            for raw in page.get("findings", []):
                if len(findings) >= MAX_FINDINGS:
                    return [*findings, truncated(NAME, "IAA-002", "external access findings")]
                findings.append(_finding(raw))
    return findings


def _finding(raw: dict) -> Finding:
    public = raw.get("isPublic") is True
    principal = raw.get("principal") or {}
    who = (
        "anyone (public)"
        if public
        else ", ".join(f"{k}={v}" for k, v in sorted(principal.items())) or "an external principal"
    )
    actions = ", ".join(raw.get("action") or [])
    kind = raw.get("resourceType", "").split("::")  # AWS::S3::Bucket -> s3
    return Finding(
        analyzer=NAME,
        source="access-analyzer",
        service=kind[1].lower() if len(kind) > 1 else "",
        check_id="IAA-002",
        title=f"{raw.get('resourceType', 'Resource')} is shared outside the zone of trust",
        severity="high" if public else "medium",
        resource_id=raw.get("resource", raw.get("id", "")),
        source_id=raw.get("id", ""),
        detail=f"Access for {who}" + (f": {actions}" if actions else ""),
        remediation="Remove the access from the resource policy if it is not intended, or "
        "archive the finding in Access Analyzer.",
    )
