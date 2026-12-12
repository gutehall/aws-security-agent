"""Data stores at rest and exposure (StackWise DAT-006, 007, 010, 014, 017, 018): RDS,
EFS and ElastiCache."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import for_service
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

rds = regional_client("rds")
efs = regional_client("efs")
elasticache = regional_client("elasticache")

NAME = "data"
_ENCRYPT = "Encryption at rest is set at creation: restore from an encrypted snapshot into a new "


def analyze_data() -> list[Finding]:
    return [
        *for_service("rds", _rds()),
        *for_service("efs", _efs()),
        *for_service("elasticache", _elasticache()),
    ]


def _rds() -> list[Finding]:
    findings = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            arn = db.get("DBInstanceArn", db.get("DBInstanceIdentifier", ""))
            # Aurora instances take encryption from their cluster (DAT-010).
            if not db.get("DBClusterIdentifier") and db.get("StorageEncrypted") is not True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-006",
                        title="RDS instance is not encrypted",
                        severity="high",
                        resource_id=arn,
                        remediation=_ENCRYPT + "instance.",
                    )
                )
            if db.get("PubliclyAccessible") is True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-007",
                        title="RDS instance is publicly accessible",
                        severity="high",
                        resource_id=arn,
                        remediation="Turn off public accessibility; reach it from the VPC or a VPN.",
                    )
                )
    for page in rds.get_paginator("describe_db_clusters").paginate():
        for cluster in page.get("DBClusters", []):
            if cluster.get("StorageEncrypted") is not True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-010",
                        title="RDS cluster is not encrypted",
                        severity="high",
                        resource_id=cluster.get(
                            "DBClusterArn", cluster.get("DBClusterIdentifier", "")
                        ),
                        remediation=_ENCRYPT + "cluster.",
                    )
                )
    return findings


def _efs() -> list[Finding]:
    return [
        Finding(
            analyzer=NAME,
            check_id="DAT-014",
            title="EFS file system is not encrypted",
            severity="high",
            resource_id=fs.get("FileSystemArn", fs.get("FileSystemId", "")),
            remediation="Create an encrypted file system and move the data to it.",
        )
        for page in efs.get_paginator("describe_file_systems").paginate()
        for fs in page.get("FileSystems", [])
        if fs.get("Encrypted") is not True
    ]


def _elasticache() -> list[Finding]:
    findings = []
    for page in elasticache.get_paginator("describe_replication_groups").paginate():
        for group in page.get("ReplicationGroups", []):
            if group.get("AtRestEncryptionEnabled") is not True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-018",
                        title="ElastiCache replication group is not encrypted at rest",
                        severity="high",
                        resource_id=group.get("ARN", group.get("ReplicationGroupId", "")),
                        remediation=_ENCRYPT + "replication group.",
                    )
                )
    for page in elasticache.get_paginator("describe_cache_clusters").paginate():
        for cluster in page.get("CacheClusters", []):
            # Members of a replication group are covered by DAT-018.
            if cluster.get("ReplicationGroupId"):
                continue
            if cluster.get("AtRestEncryptionEnabled") is not True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="DAT-017",
                        title="ElastiCache cluster is not encrypted at rest",
                        severity="high",
                        resource_id=cluster.get("ARN", cluster.get("CacheClusterId", "")),
                        remediation=_ENCRYPT + "cluster.",
                    )
                )
    return findings
