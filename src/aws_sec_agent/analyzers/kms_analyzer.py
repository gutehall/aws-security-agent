"""KMS key rotation (StackWise SEC-005, SEC-013) for enabled, customer-managed symmetric keys."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, unverified
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

kms = regional_client("kms")

NAME = "kms"


def analyze_kms() -> list[Finding]:
    findings: list[Finding] = []
    for page in kms.get_paginator("list_keys").paginate():
        for key in page.get("Keys", []):
            key_id = key["KeyId"]
            arn = key.get("KeyArn", key_id)
            # A key policy can deny this profile even when IAM allows it: report the key as
            # unverified and go on. list_keys itself still raises on access denied.
            try:
                meta = kms.describe_key(KeyId=key_id).get("KeyMetadata", {})
            except ClientError as error:
                findings.append(unverified(NAME, "SEC-013", arn, "the key", error_code(error)))
                continue
            arn = meta.get("Arn", arn)
            # AWS-managed keys rotate on their own; asymmetric, HMAC, imported and custom
            # key store keys cannot use automatic rotation.
            if (
                meta.get("KeyManager") != "CUSTOMER"
                or meta.get("KeyState") != "Enabled"
                or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
                or meta.get("Origin", "AWS_KMS") != "AWS_KMS"
            ):
                continue
            try:
                enabled = kms.get_key_rotation_status(KeyId=key_id).get("KeyRotationEnabled")
            except ClientError as error:
                findings.append(unverified(NAME, "SEC-013", arn, "key rotation", error_code(error)))
                continue
            if enabled is not True:
                findings.append(
                    Finding(
                        analyzer=NAME,
                        check_id="SEC-005",
                        title="KMS key rotation is off",
                        severity="medium",
                        resource_id=arn,
                        remediation="Enable automatic rotation for the customer-managed key.",
                    )
                )
    return findings
