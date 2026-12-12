"""Secrets Manager rotation (StackWise SEC-007). Reads secret metadata only, never values."""

from __future__ import annotations

from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding

secretsmanager = regional_client("secretsmanager")

NAME = "secretsmanager"


def analyze_secrets() -> list[Finding]:
    findings: list[Finding] = []
    for page in secretsmanager.get_paginator("list_secrets").paginate():
        for secret in page.get("SecretList", []):
            # Secrets owned by another service (RDS, Redshift ...) are rotated by it.
            if secret.get("OwningService") or secret.get("RotationEnabled") is True:
                continue
            findings.append(
                Finding(
                    analyzer=NAME,
                    check_id="SEC-007",
                    title="Secret has rotation off",
                    severity="medium",
                    resource_id=secret.get("ARN", secret.get("Name", "")),
                    remediation="Turn on automatic rotation for credentials that support it.",
                )
            )
    return findings
