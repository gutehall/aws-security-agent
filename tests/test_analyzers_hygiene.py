"""IAM, KMS and Secrets Manager hygiene analyzers (StackWise SEC-*)."""

from datetime import datetime, timezone

import pytest
from analyzer_stubs import ACCOUNT, REGION, checks, run, stubs

from aws_sec_agent.analyzers.iam_analyzer import analyze_iam
from aws_sec_agent.analyzers.kms_analyzer import analyze_kms
from aws_sec_agent.analyzers.secrets_analyzer import analyze_secrets

pytestmark = pytest.mark.usefixtures("aws_env")
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def role(name, path="/", inline=(), boundary=False):
    out = {
        "Path": path,
        "RoleName": name,
        "RoleId": "AROAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role{path}{name}",
        "CreateDate": NOW,
        "RolePolicyList": [{"PolicyName": p, "PolicyDocument": "{}"} for p in inline],
    }
    if boundary:
        out["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": f"arn:aws:iam::{ACCOUNT}:policy/boundary",
        }
    return out


def user(name, inline=()):
    return {
        "Path": "/",
        "UserName": name,
        "UserId": "AIDAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "CreateDate": NOW,
        "UserPolicyList": [{"PolicyName": p, "PolicyDocument": "{}"} for p in inline],
    }


class TestIam:
    def test_hits_and_misses(self):
        details = {
            "RoleDetailList": [
                role("clean", boundary=True),
                role("loose", inline=("inline1",)),
                role("AWSServiceRoleForX", path="/aws-service-role/x/", inline=("svc",)),
            ],
            "UserDetailList": [user("console-no-mfa"), user("console-mfa"), user("api", ("p",))],
            "IsTruncated": False,
        }
        login = {"LoginProfile": {"UserName": "u", "CreateDate": NOW}}
        with stubs(global_=("iam",)) as (ctx, s):
            iam = s["iam"]
            iam.add_response("get_account_authorization_details", details)
            iam.add_response("get_login_profile", login, {"UserName": "console-no-mfa"})
            iam.add_response("list_mfa_devices", {"MFADevices": []})
            iam.add_response("get_login_profile", login, {"UserName": "console-mfa"})
            iam.add_response(
                "list_mfa_devices",
                {
                    "MFADevices": [
                        {
                            "UserName": "console-mfa",
                            "SerialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/console-mfa",
                            "EnableDate": NOW,
                        }
                    ]
                },
            )
            iam.add_client_error(
                "get_login_profile", "NoSuchEntity", "none", expected_params={"UserName": "api"}
            )
            found = run(ctx, analyze_iam)
        arn = f"arn:aws:iam::{ACCOUNT}:"
        assert checks(found) == [
            ("SEC-001", "medium", f"{arn}role/loose"),
            ("SEC-004", "low", f"{arn}role/loose"),
            ("SEC-002", "high", f"{arn}user/console-no-mfa"),
            ("SEC-003", "medium", f"{arn}user/api"),
        ]

    def test_a_failed_user_check_is_unverified_not_clean(self):
        with stubs(global_=("iam",)) as (ctx, s):
            s["iam"].add_response(
                "get_account_authorization_details",
                {"RoleDetailList": [], "UserDetailList": [user("u")]},
            )
            s["iam"].add_client_error("get_login_profile", "ServiceFailure", "boom")
            assert checks(run(ctx, analyze_iam)) == [
                ("SEC-012", "info", f"arn:aws:iam::{ACCOUNT}:user/u")
            ]


def key_meta(key_id, **kw):
    meta = {
        "KeyId": key_id,
        "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}",
        "KeyManager": "CUSTOMER",
        "KeyState": "Enabled",
        "KeySpec": "SYMMETRIC_DEFAULT",
        "Origin": "AWS_KMS",
    }
    meta.update(kw)
    return {"KeyMetadata": meta}


def test_kms_rotation_hits_misses_and_skips():
    with stubs(("kms",)) as (ctx, s):
        kms = s["kms"]
        kms.add_response(
            "list_keys", {"Keys": [{"KeyId": k} for k in ("off", "on", "aws", "rsa", "deny")]}
        )
        kms.add_response("describe_key", key_meta("off"), {"KeyId": "off"})
        kms.add_response("get_key_rotation_status", {"KeyRotationEnabled": False}, {"KeyId": "off"})
        kms.add_response("describe_key", key_meta("on"), {"KeyId": "on"})
        kms.add_response("get_key_rotation_status", {"KeyRotationEnabled": True}, {"KeyId": "on"})
        kms.add_response("describe_key", key_meta("aws", KeyManager="AWS"), {"KeyId": "aws"})
        kms.add_response("describe_key", key_meta("rsa", KeySpec="RSA_2048"), {"KeyId": "rsa"})
        kms.add_response("describe_key", key_meta("deny"), {"KeyId": "deny"})
        kms.add_client_error("get_key_rotation_status", "AccessDeniedException", "key policy")
        found = run(ctx, analyze_kms)
    arn = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/"
    assert checks(found) == [("SEC-005", "medium", f"{arn}off"), ("SEC-013", "info", f"{arn}deny")]


SECRET = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:"


def test_secrets_rotation_off_flags_only_unmanaged_unrotated_secrets():
    secrets = [
        {"ARN": SECRET + "off", "Name": "off"},
        {"ARN": SECRET + "on", "Name": "on", "RotationEnabled": True},
        {"ARN": SECRET + "rds", "Name": "rds", "OwningService": "rds"},
    ]
    with stubs(("secretsmanager",)) as (ctx, s):
        s["secretsmanager"].add_response("list_secrets", {"SecretList": secrets})
        assert checks(run(ctx, analyze_secrets)) == [("SEC-007", "medium", SECRET + "off")]
