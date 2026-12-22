"""Account credentials (SEC-015..019, SEC-022): root MFA and access keys, the password policy,
unused and old IAM access keys, and customer-managed policies that grant full admin. Global:
runs once per scan.

Recent root sign-ins need the IAM credential report, which only a write
(GenerateCredentialReport) can create, so they are not checked.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, grants_full_admin
from aws_sec_agent.aws.scan_scope import global_client
from aws_sec_agent.models import Finding

iam = global_client("iam")

NAME = "account"
ROOT = "root account"
KEY_DAYS = 90
# CIS AWS Foundations: at least 14 characters, and the last 24 passwords not reused.
MIN_LENGTH = 14
MIN_REUSE = 24


def analyze_account() -> list[Finding]:
    return [*_root(), *_password_policy(), *_access_keys(), *_admin_policies()]


def _root() -> list[Finding]:
    summary = iam.get_account_summary().get("SummaryMap", {})
    out = []
    if summary.get("AccountMFAEnabled") != 1:
        out.append(
            Finding(
                analyzer=NAME,
                check_id="SEC-015",
                title="Root user has no MFA",
                severity="critical",
                resource_id=ROOT,
                service="iam",
                remediation="Enable MFA on the root user, preferably a hardware key.",
            )
        )
    if summary.get("AccountAccessKeysPresent", 0) > 0:
        out.append(
            Finding(
                analyzer=NAME,
                check_id="SEC-016",
                title="Root user has access keys",
                severity="critical",
                resource_id=ROOT,
                service="iam",
                remediation="Delete the root access keys; use IAM roles for automation.",
            )
        )
    return out


def _password_policy() -> list[Finding]:
    try:
        policy = iam.get_account_password_policy().get("PasswordPolicy", {})
    except ClientError as error:
        if error_code(error) != "NoSuchEntity":
            raise
        return [
            Finding(
                analyzer=NAME,
                check_id="SEC-017",
                title="Account has no IAM password policy",
                severity="medium",
                resource_id=ROOT,
                service="iam",
                detail="IAM users can set any password AWS accepts.",
                remediation=f"Set a password policy: at least {MIN_LENGTH} characters, and prevent "
                f"reuse of the last {MIN_REUSE}.",
            )
        ]
    weak = []
    if policy.get("MinimumPasswordLength", 0) < MIN_LENGTH:
        weak.append(f"minimum length {policy.get('MinimumPasswordLength', 0)}")
    if policy.get("PasswordReusePrevention", 0) < MIN_REUSE:
        weak.append(f"reuse prevention {policy.get('PasswordReusePrevention', 0)}")
    if not weak:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="SEC-017",
            title="IAM password policy is weak",
            severity="low",
            resource_id=ROOT,
            service="iam",
            detail="; ".join(weak),
            remediation=f"Require at least {MIN_LENGTH} characters and prevent reuse of the last "
            f"{MIN_REUSE} passwords.",
        )
    ]


def _access_keys() -> list[Finding]:
    """SEC-018 for active keys unused for KEY_DAYS, SEC-019 for active keys older than that."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=KEY_DAYS)
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            for key_page in iam.get_paginator("list_access_keys").paginate(UserName=name):
                for key in key_page.get("AccessKeyMetadata", []):
                    if key.get("Status") != "Active":
                        continue
                    key_id = key["AccessKeyId"]
                    created = key.get("CreateDate") or now
                    used = (
                        iam.get_access_key_last_used(AccessKeyId=key_id)
                        .get("AccessKeyLastUsed", {})
                        .get("LastUsedDate")
                    )
                    where = f"User {name}; created {created:%Y-%m-%d}"
                    if (used or created) < cutoff:
                        last = f"last used {used:%Y-%m-%d}" if used else "never used"
                        out.append(
                            Finding(
                                analyzer=NAME,
                                check_id="SEC-018",
                                title=f"Access key unused for {KEY_DAYS} days",
                                severity="medium",
                                resource_id=key_id,
                                service="iam",
                                detail=f"{where}; {last}.",
                                remediation="Deactivate the key, then delete it if nothing breaks.",
                            )
                        )
                    elif created < cutoff:
                        out.append(
                            Finding(
                                analyzer=NAME,
                                check_id="SEC-019",
                                title=f"Access key older than {KEY_DAYS} days",
                                severity="low",
                                resource_id=key_id,
                                service="iam",
                                detail=f"{where}.",
                                remediation="Rotate the key, or replace it with a role or IAM "
                                "Identity Center.",
                            )
                        )
    return out


def _admin_policies() -> list[Finding]:
    """SEC-022 for attached customer-managed policies that allow every action everywhere."""
    out = []
    pages = iam.get_paginator("get_account_authorization_details").paginate(
        Filter=["LocalManagedPolicy"]
    )
    for page in pages:
        for policy in page.get("Policies", []):
            if not policy.get("AttachmentCount"):
                continue
            default: dict = next(
                (v for v in policy.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), {}
            )
            if grants_full_admin(default.get("Document")):
                out.append(
                    Finding(
                        analyzer=NAME,
                        check_id="SEC-022",
                        title="Customer-managed policy grants full admin",
                        severity="high",
                        resource_id=policy.get("Arn", policy.get("PolicyName", "")),
                        service="iam",
                        detail=f"Allows every action on every resource; attached {policy['AttachmentCount']} times.",
                        remediation="Limit the policy to the actions and resources it is for; keep "
                        "admin access to a few break-glass roles.",
                    )
                )
    return out
