"""S3 public access and default encryption (StackWise DAT-002, DAT-003, DAT-019). Global:
runs once per scan. The account-level Block Public Access covers every bucket."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, unverified
from aws_sec_agent.aws.scan_scope import global_client
from aws_sec_agent.models import Finding

s3 = global_client("s3")
s3control = global_client("s3control")
sts = global_client("sts")

NAME = "s3"
BLOCK_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def analyze_s3() -> list[Finding]:
    findings: list[Finding] = []
    account_id = sts.get_caller_identity()["Account"]
    try:
        account_block = s3control.get_public_access_block(AccountId=account_id).get(
            "PublicAccessBlockConfiguration", {}
        )
    except ClientError as error:
        if error_code(error) != "NoSuchPublicAccessBlockConfiguration":
            raise
        account_block = {}
    account_blocks_all = all(account_block.get(flag) is True for flag in BLOCK_FLAGS)
    if not account_blocks_all:
        findings.append(
            Finding(
                analyzer=NAME,
                check_id="DAT-020",
                title="Account-level S3 Block Public Access is not fully on",
                severity="medium",
                resource_id=f"account {account_id}",
                detail="Off: "
                + ", ".join(f for f in BLOCK_FLAGS if account_block.get(f) is not True),
                remediation="Turn on all four Block Public Access settings for the account, "
                "unless a bucket must be public.",
            )
        )

    for page in s3.get_paginator("list_buckets").paginate():
        for bucket in page.get("Buckets", []):
            name = bucket["Name"]
            if not account_blocks_all:
                findings.extend(_bucket_block(name))
            findings.extend(_bucket_encryption(name))
    return findings


def _bucket_block(name: str) -> list[Finding]:
    try:
        config = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
    except ClientError as error:
        code = error_code(error)
        if code != "NoSuchPublicAccessBlockConfiguration":
            # AccessDenied here is often a bucket policy, not the profile: report, continue.
            return [unverified(NAME, "DAT-019", name, "the bucket's public access block", code)]
        config = {}
    off = [flag for flag in BLOCK_FLAGS if config.get(flag) is not True]
    if not off:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="DAT-003",
            title="S3 bucket Block Public Access is not fully on",
            severity="high",
            resource_id=name,
            detail=f"Off: {', '.join(off)}",
            remediation="Turn on Block Public Access for the bucket (or the account).",
        )
    ]


def _bucket_encryption(name: str) -> list[Finding]:
    try:
        rules = (
            s3.get_bucket_encryption(Bucket=name)
            .get("ServerSideEncryptionConfiguration", {})
            .get("Rules", [])
        )
    except ClientError as error:
        code = error_code(error)
        if code != "ServerSideEncryptionConfigurationNotFoundError":
            return [unverified(NAME, "DAT-019", name, "the bucket's encryption", code)]
        rules = []
    if rules:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="DAT-002",
            title="S3 bucket has no default encryption",
            severity="high",
            resource_id=name,
            remediation="Set default encryption (SSE-S3 or SSE-KMS) on the bucket.",
        )
    ]
