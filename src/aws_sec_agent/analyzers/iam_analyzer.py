"""IAM hygiene (StackWise SEC-001..004, SEC-011, SEC-012, plus SEC-020, SEC-021 and SEC-023):
inline policies, console users without MFA, roles without a permissions boundary, inline
policies on users, roles and groups that grant full admin, users with managed policies attached
directly, and AdministratorAccess attached to a user, role or group. Global: runs once per
scan."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import (
    MAX_FINDINGS,
    error_code,
    grants_full_admin,
    truncated,
    unverified,
)
from aws_sec_agent.aws.scan_scope import global_client
from aws_sec_agent.models import SEVERITIES, Finding

iam = global_client("iam")

NAME = "iam"
# Roles AWS creates and manages; their policies are not the account's to change.
SERVICE_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")
ADMINISTRATOR_ACCESS = "arn:aws:iam::aws:policy/AdministratorAccess"


def analyze_iam() -> list[Finding]:
    findings: list[Finding] = []
    pages = iam.get_paginator("get_account_authorization_details").paginate(
        Filter=["User", "Role", "Group"]
    )
    for page in pages:
        for role in page.get("RoleDetailList", []):
            if not role.get("Path", "/").startswith(SERVICE_ROLE_PATHS):
                findings.extend(_role(role))
        for group in page.get("GroupDetailList", []):
            arn = group.get("Arn", group.get("GroupName", ""))
            findings += _admin(arn, "group", group.get("GroupPolicyList") or [])
            findings += _administrator_access(arn, "group", group)
        for user in page.get("UserDetailList", []):
            findings.extend(_user_policies(user))
            name = user["UserName"]
            try:
                findings.extend(_user_mfa(name, user.get("Arn", name)))
            except ClientError as error:
                if error_code(error) in ("AccessDenied", "AccessDeniedException"):
                    raise
                findings.append(
                    unverified(NAME, "SEC-012", user.get("Arn", name), "the user's MFA", str(error))
                )
    return _capped(findings)


def _capped(findings: list[Finding]) -> list[Finding]:
    """At most MAX_FINDINGS, the most severe first, so a large account's SEC-004 rows cannot
    push out admin and MFA findings."""
    if len(findings) <= MAX_FINDINGS:
        return findings
    ranked = sorted(findings, key=lambda f: SEVERITIES.index(f.severity))
    return [*ranked[:MAX_FINDINGS], truncated(NAME, "SEC-000", "IAM findings")]


def _administrator_access(arn: str, kind: str, principal: dict) -> list[Finding]:
    """SEC-023 when the AWS-managed AdministratorAccess policy is attached."""
    attached = {p.get("PolicyArn") for p in principal.get("AttachedManagedPolicies") or []}
    if ADMINISTRATOR_ACCESS not in attached:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="SEC-023",
            title=f"AdministratorAccess is attached to an IAM {kind}",
            # A role is assumed for a session; a user or group member holds long-lived access.
            severity="medium" if kind == "role" else "high",
            resource_id=arn,
            detail=f"Attached: {ADMINISTRATOR_ACCESS}",
            remediation="Grant only the actions and resources the principal needs; keep admin "
            "access to a few break-glass roles.",
        )
    ]


def _admin(arn: str, kind: str, inline: list[dict]) -> list[Finding]:
    """SEC-020 for inline policies that allow every action on every resource."""
    names = [p.get("PolicyName", "") for p in inline if grants_full_admin(p.get("PolicyDocument"))]
    if not names:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="SEC-020",
            title=f"IAM {kind} has a full-admin inline policy",
            severity="high",
            resource_id=arn,
            detail=f"Allows every action on every resource: {', '.join(names)}",
            remediation="Grant only the actions and resources the principal needs.",
        )
    ]


def _role(role: dict) -> list[Finding]:
    arn = role.get("Arn", role.get("RoleName", ""))
    out = _admin(arn, "role", role.get("RolePolicyList") or [])
    out += _administrator_access(arn, "role", role)
    inline = [p.get("PolicyName", "") for p in role.get("RolePolicyList") or []]
    if inline:
        out.append(
            Finding(
                analyzer=NAME,
                check_id="SEC-001",
                title="IAM role has inline policies",
                severity="medium",
                resource_id=arn,
                detail=f"Inline: {', '.join(inline)}",
                remediation="Prefer managed policies over inline policies for audit and reuse.",
            )
        )
    if not role.get("PermissionsBoundary"):
        out.append(
            Finding(
                analyzer=NAME,
                check_id="SEC-004",
                title="IAM role has no permissions boundary",
                severity="low",
                resource_id=arn,
                remediation="Use a permissions boundary to cap what the role can be granted.",
            )
        )
    return out


def _user_policies(user: dict) -> list[Finding]:
    arn = user.get("Arn", user.get("UserName", ""))
    out = _admin(arn, "user", user.get("UserPolicyList") or [])
    out += _administrator_access(arn, "user", user)
    attached = [p.get("PolicyName", "") for p in user.get("AttachedManagedPolicies") or []]
    if attached:
        out.append(
            Finding(
                analyzer=NAME,
                check_id="SEC-021",
                title="IAM user has managed policies attached directly",
                severity="low",
                resource_id=arn,
                detail=f"Attached: {', '.join(attached)}",
                remediation="Attach policies to groups or roles, not to individual users.",
            )
        )
    inline = [p.get("PolicyName", "") for p in user.get("UserPolicyList") or []]
    if not inline:
        return out
    return [
        *out,
        Finding(
            analyzer=NAME,
            check_id="SEC-003",
            title="IAM user has inline policies",
            severity="medium",
            resource_id=user.get("Arn", user.get("UserName", "")),
            detail=f"Inline: {', '.join(inline)}",
            remediation="Prefer managed policies, attached through groups.",
        ),
    ]


def _user_mfa(name: str, arn: str) -> list[Finding]:
    """SEC-002 for users who can sign in to the console; API-only users need no MFA device."""
    try:
        iam.get_login_profile(UserName=name)
    except ClientError as error:
        if error_code(error) == "NoSuchEntity":
            return []
        raise
    devices = [
        d
        for page in iam.get_paginator("list_mfa_devices").paginate(UserName=name)
        for d in page.get("MFADevices", [])
    ]
    if devices:
        return []
    return [
        Finding(
            analyzer=NAME,
            check_id="SEC-002",
            title="IAM console user has no MFA",
            severity="high",
            resource_id=arn,
            detail="The user has a console password and no MFA device.",
            remediation="Enable MFA for the user, or remove the console password.",
        )
    ]
