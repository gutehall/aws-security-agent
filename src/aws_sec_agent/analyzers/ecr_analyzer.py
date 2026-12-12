"""ECR repositories (CMP-022..024): image scanning on push, tag immutability, and repository
policies open to everyone. Regional."""

from __future__ import annotations

from fnmatch import fnmatchcase

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, public_actions
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

ecr = regional_client("ecr")

NAME = "ecr"
_SCANS = ("SCAN_ON_PUSH", "CONTINUOUS_SCAN")


def analyze_ecr() -> list[Finding]:
    config = ecr.get_registry_scanning_configuration().get("scanningConfiguration", {})
    # Enhanced scanning ignores the repository setting: only matching rules scan.
    enhanced = config.get("scanType") == "ENHANCED"
    filters = [
        f.get("filter", "")
        for rule in config.get("rules", [])
        if rule.get("scanFrequency") in _SCANS
        for f in rule.get("repositoryFilters", [])
    ]
    findings = []
    for page in ecr.get_paginator("describe_repositories").paginate():
        for repo in page.get("repositories", []):
            arn = repo.get("repositoryArn", repo.get("repositoryName", ""))
            by_rule = any(fnmatchcase(repo.get("repositoryName", ""), f) for f in filters)
            by_repo = not enhanced and repo.get("imageScanningConfiguration", {}).get("scanOnPush")
            if not by_rule and not by_repo:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-022",
                        title="ECR repository does not scan images on push",
                        severity="low",
                        resource_id=arn,
                        remediation="Turn on scan on push, or a registry scanning rule for all "
                        "repositories.",
                    )
                )
            if repo.get("imageTagMutability", "MUTABLE").startswith("MUTABLE"):
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-023",
                        title="ECR image tags are mutable",
                        severity="low",
                        resource_id=arn,
                        detail="A pushed tag can be moved to a different image.",
                        remediation="Set tag immutability so a tag always names the same image.",
                    )
                )
            try:
                policy = ecr.get_repository_policy(repositoryName=repo["repositoryName"]).get(
                    "policyText"
                )
            except ClientError as error:
                if error_code(error) == "RepositoryPolicyNotFoundException":
                    continue
                raise
            actions = public_actions(policy)
            if actions:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-024",
                        title="ECR repository policy allows anyone",
                        severity="high",
                        resource_id=arn,
                        detail=f"Actions open to everyone: {', '.join(actions)}",
                        remediation="Limit the policy to named accounts or your organization.",
                    )
                )
    return findings
