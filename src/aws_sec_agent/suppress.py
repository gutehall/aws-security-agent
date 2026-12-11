"""Suppression by tag: a resource tagged `aws-sec-agent:suppress` keeps its findings in the
report, listed apart with the tag value as the reason, and out of the counts.

The Resource Groups Tagging API is read once per scanned region. It covers most regional
resources and S3 buckets (in their home region); IAM users and roles are not covered.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

SUPPRESS_TAG = "aws-sec-agent:suppress"

tagging = regional_client("resourcegroupstaggingapi")


def suppressed_arns() -> dict[str, str]:
    """ARN -> tag value for every resource in the active region that carries the tag."""
    out: dict[str, str] = {}
    pages = tagging.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": SUPPRESS_TAG}], ResourcesPerPage=100
    )
    for page in pages:
        for item in page.get("ResourceTagMappingList", []):
            value = next(
                (t.get("Value", "") for t in item.get("Tags", []) if t.get("Key") == SUPPRESS_TAG),
                "",
            )
            out[item["ResourceARN"]] = value or "suppressed by tag"
    return out


# ARN service -> Finding.service where the two names differ.
_ARN_SERVICE = {"elasticloadbalancing": "elbv2", "elasticfilesystem": "efs"}


def apply(findings: Sequence[Finding], arns: Mapping[str, str]) -> list[Finding]:
    """Mark findings whose resource is a tagged ARN, or the last part of one (an instance id,
    a bucket name, a security group id) for the same service in the same region."""
    exact: dict[str, str] = {}
    short: dict[tuple[str, str | None, str], str] = {}
    for arn, value in arns.items():
        exact[arn] = value
        parts = arn.split(":", 5)  # arn:partition:service:region:account:resource
        if len(parts) != 6:
            continue
        service = _ARN_SERVICE.get(parts[2], parts[2])
        tail: str = parts[5].rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        short.setdefault((service, parts[3] or None, tail), value)
    out = []
    for f in findings:
        reason = exact.get(f.resource_id) or short.get((f.service, f.region, f.resource_id))
        out.append(f.model_copy(update={"suppressed": reason}) if reason is not None else f)
    return out
