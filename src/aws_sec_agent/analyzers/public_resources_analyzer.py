"""Resources shared with everyone (DAT-023..026, CMP-021): public EBS snapshots, RDS
snapshots and AMIs, and SQS queue and Lambda function policies open to anyone. Regional."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, for_service, per_resource, public_actions
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

ec2 = regional_client("ec2")
rds = regional_client("rds")
sqs = regional_client("sqs")
lambda_ = regional_client("lambda")

NAME = "public-resources"
_PRIVATE = "Remove the public permission; share with named accounts only."


def analyze_public_resources() -> list[Finding]:
    return [
        *for_service("ec2", [*_ebs_snapshots(), *_images()]),
        *for_service("rds", _rds_snapshots()),
        *for_service("sqs", _queues()),
        *for_service("lambda", _functions()),
    ]


def _ebs_snapshots() -> list[Finding]:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], RestorableByUserIds=["all"]
    )
    return [
        Finding(
            analyzer=NAME,
            check_id="DAT-023",
            title="EBS snapshot is public",
            severity="critical",
            resource_id=snap["SnapshotId"],
            detail=f"Volume {snap.get('VolumeId', 'unknown')}.",
            remediation=_PRIVATE,
        )
        for page in pages
        for snap in page.get("Snapshots", [])
    ]


def _images() -> list[Finding]:
    images = ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "is-public", "Values": ["true"]}]
    ).get("Images", [])
    return [
        Finding(
            analyzer=NAME,
            check_id="DAT-025",
            title="AMI is public",
            severity="high",
            resource_id=image["ImageId"],
            detail=f"Name: {image.get('Name', '')}",
            remediation=_PRIVATE,
        )
        for image in images
    ]


def _rds_snapshots() -> list[Finding]:
    instance_snaps = [
        snap
        for page in rds.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual")
        for snap in page.get("DBSnapshots", [])
    ]
    found = per_resource(instance_snaps, _instance_snapshot)
    cluster_snaps = [
        snap
        for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
            SnapshotType="manual"
        )
        for snap in page.get("DBClusterSnapshots", [])
    ]
    found += per_resource(cluster_snaps, _cluster_snapshot)
    return [finding for finding in found if finding is not None]


def _instance_snapshot(snap: dict) -> Finding | None:
    name = snap["DBSnapshotIdentifier"]
    attrs = (
        rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=name)
        .get("DBSnapshotAttributesResult", {})
        .get("DBSnapshotAttributes", [])
    )
    return _public_rds(snap.get("DBSnapshotArn", name)) if _restorable_by_all(attrs) else None


def _cluster_snapshot(snap: dict) -> Finding | None:
    name = snap["DBClusterSnapshotIdentifier"]
    attrs = (
        rds.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=name)
        .get("DBClusterSnapshotAttributesResult", {})
        .get("DBClusterSnapshotAttributes", [])
    )
    return (
        _public_rds(snap.get("DBClusterSnapshotArn", name)) if _restorable_by_all(attrs) else None
    )


def _restorable_by_all(attrs: list[dict]) -> bool:
    return any(
        a.get("AttributeName") == "restore" and "all" in a.get("AttributeValues", []) for a in attrs
    )


def _public_rds(arn: str) -> Finding:
    return Finding(
        analyzer=NAME,
        check_id="DAT-024",
        title="RDS snapshot is public",
        severity="critical",
        resource_id=arn,
        remediation=_PRIVATE,
    )


def _queues() -> list[Finding]:
    findings = []
    for page in sqs.get_paginator("list_queues").paginate():
        for url in page.get("QueueUrls", []):
            attrs = sqs.get_queue_attributes(
                QueueUrl=url, AttributeNames=["Policy", "QueueArn"]
            ).get("Attributes", {})
            actions = public_actions(attrs.get("Policy"))
            if actions:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-026",
                        title="SQS queue policy allows anyone",
                        severity="high",
                        resource_id=attrs.get("QueueArn", url),
                        detail=f"Actions open to everyone: {', '.join(actions)}",
                        remediation="Limit the queue policy to named principals, or add an "
                        "aws:SourceArn or aws:SourceAccount condition.",
                    )
                )
    return findings


def _functions() -> list[Finding]:
    findings = []
    for page in lambda_.get_paginator("list_functions").paginate():
        for fn in page.get("Functions", []):
            arn = fn.get("FunctionArn", fn.get("FunctionName", ""))
            try:
                policy = lambda_.get_policy(FunctionName=arn).get("Policy")
            except ClientError as error:
                if error_code(error) == "ResourceNotFoundException":
                    continue
                raise
            actions = public_actions(policy)
            if actions:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="CMP-021",
                        title="Lambda function policy allows anyone",
                        severity="high",
                        resource_id=arn,
                        detail=f"Actions open to everyone: {', '.join(actions)}",
                        remediation="Limit invoke permission to named principals, or require IAM "
                        "auth on the function URL.",
                    )
                )
    return findings
