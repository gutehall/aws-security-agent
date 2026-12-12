"""EBS encryption (DAT-021, DAT-022): encryption by default for new volumes, and volumes
that are not encrypted. Regional."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import MAX_FINDINGS, truncated
from aws_sec_agent.aws.scan_scope import regional_client, scan_region
from aws_sec_agent.models import Finding

ec2 = regional_client("ec2")

NAME = "ebs"


def analyze_ebs() -> list[Finding]:
    findings = []
    if not ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"):
        findings.append(
            Finding(
                analyzer=NAME,
                check_id="DAT-021",
                title="EBS encryption by default is off",
                severity="medium",
                resource_id=scan_region(),
                service="ec2",
                remediation="Turn on EBS encryption by default for the region.",
            )
        )
    volumes = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "encrypted", "Values": ["false"]}]
    )
    plain = [v for page in volumes for v in page.get("Volumes", [])]
    for volume in plain[:MAX_FINDINGS]:
        attached = [a.get("InstanceId", "") for a in volume.get("Attachments", [])]
        findings.append(
            Finding(
                analyzer=NAME,
                check_id="DAT-022",
                title="EBS volume is not encrypted",
                severity="medium",
                resource_id=volume["VolumeId"],
                service="ec2",
                detail=f"Attached to {', '.join(attached)}." if attached else "Not attached.",
                remediation="Snapshot the volume, copy the snapshot with encryption on, and replace "
                "the volume from it.",
            )
        )
    if len(plain) > MAX_FINDINGS:
        findings.append(truncated(NAME, "DAT-022", "unencrypted volumes"))
    return findings
