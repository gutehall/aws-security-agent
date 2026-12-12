"""AWS Config: the recorder is on, and which rules have noncompliant resources."""

from __future__ import annotations

from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

config = regional_client("config")

NAME = "config"
# Rules listed one by one; the rest are summed in one finding.
TOP_RULES = 20
_ENABLE = "Turn on the AWS Config recorder for all resource types in this region."


def analyze_config() -> list[Finding]:
    findings: list[Finding] = []
    recorders = config.describe_configuration_recorders().get("ConfigurationRecorders", [])
    statuses = config.describe_configuration_recorder_status().get(
        "ConfigurationRecordersStatus", []
    )
    if not recorders:
        findings.append(
            Finding(
                analyzer=NAME,
                check_id="CFG-001",
                title="AWS Config has no recorder",
                severity="medium",
                resource_id="config",
                detail="No configuration recorder exists in this region.",
                remediation=_ENABLE,
            )
        )
        # Without a recorder there is no rule compliance to read.
        return findings
    for status in statuses:
        if not status.get("recording"):
            findings.append(
                Finding(
                    analyzer=NAME,
                    check_id="CFG-002",
                    title="AWS Config recorder is stopped",
                    severity="medium",
                    resource_id=status.get("name", "config"),
                    detail=f"Last status: {status.get('lastStatus', 'unknown')}.",
                    remediation=_ENABLE,
                )
            )

    rules = [
        (rule.get("ConfigRuleName", ""), _count(rule))
        for page in config.get_paginator("describe_compliance_by_config_rule").paginate(
            ComplianceTypes=["NON_COMPLIANT"]
        )
        for rule in page.get("ComplianceByConfigRules", [])
    ]
    rules.sort(key=lambda r: (-r[1], r[0]))
    for name, count in rules[:TOP_RULES]:
        findings.append(
            Finding(
                analyzer=NAME,
                source="config",
                check_id="CFG-003",
                title="Config rule has noncompliant resources",
                severity="medium",
                resource_id=name,
                detail=f"{count}{'+' if count >= 100 else ''} noncompliant resources.",
                remediation="Open the rule in AWS Config to see the resources and fix them.",
            )
        )
    rest = rules[TOP_RULES:]
    if rest:
        findings.append(
            Finding(
                analyzer=NAME,
                source="config",
                check_id="CFG-003",
                title=f"{len(rest)} more Config rules have noncompliant resources",
                severity="low",
                resource_id="config",
                detail=", ".join(name for name, _ in rest),
                remediation="Review these rules in AWS Config.",
            )
        )
    return findings


def _count(rule: dict) -> int:
    capped = (rule.get("Compliance") or {}).get("ComplianceContributorCount") or {}
    return int(capped.get("CappedCount") or 0)
