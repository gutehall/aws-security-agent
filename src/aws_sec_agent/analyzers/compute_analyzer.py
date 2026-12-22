"""Compute exposure (StackWise CMP-001, 004, 008, 016, 017, 019, plus CMP-020): public EC2
instances, IMDSv1, deprecated Lambda runtimes, secret-looking Lambda environment variable
names, and EKS endpoint and version support."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, for_service
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

ec2 = regional_client("ec2")
lambda_ = regional_client("lambda")
eks = regional_client("eks")

NAME = "compute"
# Lambda runtimes past their deprecation date as of 2026-12. Update with
# https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html#runtimes-deprecated
DEPRECATED_RUNTIMES = frozenset(
    {
        "python2.7",
        "python3.6",
        "python3.7",
        "python3.8",
        "python3.9",
        "python3.10",
        "nodejs",
        "nodejs4.3",
        "nodejs4.3-edge",
        "nodejs6.10",
        "nodejs8.10",
        "nodejs10.x",
        "nodejs12.x",
        "nodejs14.x",
        "nodejs16.x",
        "nodejs18.x",
        "nodejs20.x",
        "java8",
        "dotnetcore1.0",
        "dotnetcore2.0",
        "dotnetcore2.1",
        "dotnetcore3.1",
        "dotnet5.0",
        "dotnet6",
        "dotnet7",
        "dotnet8",
        "ruby2.5",
        "ruby2.7",
        "ruby3.2",
        "go1.x",
        "provided",
        "provided.al2",
    }
)
# Environment variable names that suggest a plaintext secret. Only names are read into the
# report; values never are.
SECRET_NAME = re.compile(
    r"PASSWORD|PASSWD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY", re.IGNORECASE
)
_IMDS = "Require IMDSv2: set HttpTokens to required."


def analyze_compute() -> list[Finding]:
    return [
        *for_service("ec2", [*_instances(), *_launch_templates()]),
        *for_service("lambda", _functions()),
        *for_service("eks", _clusters()),
    ]


def _instances() -> list[Finding]:
    findings = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopped"]}]
    )
    for page in pages:
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                instance_id = instance["InstanceId"]
                if instance.get("PublicIpAddress"):
                    findings.append(
                        Finding(
                            analyzer=NAME,
                            check_id="CMP-001",
                            title="EC2 instance has a public IP address",
                            severity="medium",
                            resource_id=instance_id,
                            detail=instance["PublicIpAddress"],
                            remediation="Remove the public IP; reach the instance through a load "
                            "balancer, a VPN or SSM Session Manager.",
                        )
                    )
                if _allows_imds_v1(instance.get("MetadataOptions") or {}):
                    findings.append(
                        Finding(
                            analyzer=NAME,
                            check_id="CMP-008",
                            title="EC2 instance allows IMDSv1",
                            severity="medium",
                            resource_id=instance_id,
                            remediation=_IMDS,
                        )
                    )
    return findings


def _allows_imds_v1(options: dict) -> bool:
    """IMDSv1 is reachable: the metadata endpoint is on and tokens are not required."""
    return options.get("HttpEndpoint") != "disabled" and options.get("HttpTokens") != "required"


def _launch_templates() -> list[Finding]:
    findings = []
    # A template that leaves an option unset gets the account-level default for the region.
    # If the default cannot be read, unset options count as IMDSv1 allowed: more findings, not
    # fewer, and the rest of the analyzer still runs.
    try:
        defaults = ec2.get_instance_metadata_defaults().get("AccountLevel") or {}
    except ClientError:
        defaults = {}
    for page in ec2.get_paginator("describe_launch_templates").paginate():
        for template in page.get("LaunchTemplates", []):
            template_id = template["LaunchTemplateId"]
            versions = [
                v
                for vpage in ec2.get_paginator("describe_launch_template_versions").paginate(
                    LaunchTemplateId=template_id, Versions=["$Default"]
                )
                for v in vpage.get("LaunchTemplateVersions", [])
            ]
            for version in versions:
                options = (version.get("LaunchTemplateData") or {}).get("MetadataOptions") or {}
                effective = {
                    key: options.get(key) or defaults.get(key)
                    for key in ("HttpEndpoint", "HttpTokens")
                }
                if _allows_imds_v1(effective):
                    findings.append(
                        Finding(
                            analyzer=NAME,
                            check_id="CMP-019",
                            title="Launch template default version allows IMDSv1",
                            severity="medium",
                            resource_id=template_id,
                            remediation=_IMDS,
                        )
                    )
    return findings


def _functions() -> list[Finding]:
    findings = []
    for page in lambda_.get_paginator("list_functions").paginate():
        for fn in page.get("Functions", []):
            arn = fn.get("FunctionArn", fn.get("FunctionName", ""))
            runtime = fn.get("Runtime")
            if runtime in DEPRECATED_RUNTIMES:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-004",
                        title="Lambda function uses a deprecated runtime",
                        severity="high",
                        resource_id=arn,
                        detail=f"Runtime {runtime}.",
                        remediation="Move to a supported runtime to keep getting security patches.",
                    )
                )
            names = sorted(
                key
                for key in ((fn.get("Environment") or {}).get("Variables") or {})
                if SECRET_NAME.search(key)
            )
            if names:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-020",
                        title="Lambda environment variable may hold a secret",
                        severity="medium",
                        resource_id=arn,
                        detail=f"Variable names: {', '.join(names)}",
                        remediation="Keep secrets in Secrets Manager or Parameter Store and read "
                        "them at run time.",
                    )
                )
    return findings


def _clusters() -> list[Finding]:
    findings = []
    standard = {
        v.get("clusterVersion")
        for page in eks.get_paginator("describe_cluster_versions").paginate(
            versionStatus="STANDARD_SUPPORT"
        )
        for v in page.get("clusterVersions", [])
    }
    for page in eks.get_paginator("list_clusters").paginate():
        for name in page.get("clusters", []):
            try:
                cluster = eks.describe_cluster(name=name).get("cluster", {})
            except ClientError as error:
                # Deleted between list_clusters and describe_cluster: nothing left to check.
                if error_code(error) == "ResourceNotFoundException":
                    continue
                raise
            arn = cluster.get("arn", name)
            vpc = cluster.get("resourcesVpcConfig") or {}
            if vpc.get("endpointPublicAccess") is True:
                cidrs = vpc.get("publicAccessCidrs") or ["0.0.0.0/0"]
                open_ = "0.0.0.0/0" in cidrs
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-016",
                        title="EKS API endpoint is public",
                        severity="medium" if open_ else "low",
                        resource_id=arn,
                        detail=f"Allowed from {', '.join(cidrs)}.",
                        remediation="Use the private endpoint, or limit publicAccessCidrs.",
                    )
                )
            version = cluster.get("version")
            if standard and version and version not in standard:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-017",
                        title="EKS cluster is past standard support",
                        severity="high",
                        resource_id=arn,
                        detail=f"Kubernetes {version}.",
                        remediation="Upgrade to a Kubernetes version in standard support.",
                    )
                )
    return findings
