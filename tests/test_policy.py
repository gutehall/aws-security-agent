"""iam/read-only-policy.json allows exactly the actions the scan calls, plus listed extras."""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path

import botocore.session
import pytest
from aws_calls import scan_package
from botocore import xform_name

POLICY_PATH = Path(__file__).resolve().parent.parent / "iam" / "read-only-policy.json"
POLICY = json.loads(POLICY_PATH.read_text())
ALLOWED = {
    action
    for statement in POLICY["Statement"]
    if statement["Effect"] == "Allow"
    for action in statement["Action"]
}

# botocore service name -> IAM service prefix, where they differ. Others use the
# service model's signing name.
PREFIX: dict[str, str] = {"s3control": "s3control", "resourcegroupstaggingapi": "tag"}
# API operations whose IAM action has another name.
RENAME = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
    "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
    "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
}
# Allowed although no call maps to them, each for a stated reason.
EXTRA: dict[str, str] = {}


@cache
def _model(service: str):
    return botocore.session.get_session().get_service_model(service)


def iam_action(service: str, method: str) -> str:
    model = _model(service)
    prefix = PREFIX.get(service, model.signing_name)
    if prefix == "apigateway":
        return "apigateway:GET"  # API Gateway authorizes reads by HTTP verb
    operations = {xform_name(name): name for name in model.operation_names}
    if method not in operations:
        raise AssertionError(f"{service} has no operation {method}")
    action = f"{prefix}:{operations[method]}"
    return RENAME.get(action, action)


@pytest.fixture(scope="module")
def called() -> set[str]:
    calls, _ = scan_package()
    return {iam_action(call.service, call.method) for call in calls}


def test_allows_every_action_the_scan_calls(called):
    assert sorted(called - ALLOWED) == []


def test_allows_nothing_the_scan_does_not_call_apart_from_the_extras(called):
    assert sorted(ALLOWED - called - EXTRA.keys()) == []


def test_allows_the_reads_the_analyzers_need():
    for action in (
        "sts:GetCallerIdentity",
        "securityhub:GetFindings",
        "inspector2:ListFindings",
        "guardduty:GetFindings",
        "access-analyzer:ListFindings",
        "config:DescribeComplianceByConfigRule",
        "iam:GetAccountAuthorizationDetails",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "secretsmanager:ListSecrets",
    ):
        assert action in ALLOWED, action


def test_never_allows_secret_values_or_object_reads():
    for action in ("secretsmanager:GetSecretValue", "s3:GetObject", "lambda:GetFunction"):
        assert action not in ALLOWED


def test_allows_reads_only_and_nothing_from_athena():
    read = re.compile(r"^[a-z0-9-]+:(Describe|Get|List|BatchGet)\w+$")
    assert [a for a in ALLOWED if not read.match(a) and a != "apigateway:GET"] == []
    assert [a for a in ALLOWED if a.startswith("athena:") or "*" in a] == []
    assert all(statement["Effect"] == "Allow" for statement in POLICY["Statement"])


def test_maps_calls_to_iam_actions():
    assert iam_action("sts", "get_caller_identity") == "sts:GetCallerIdentity"
    assert iam_action("s3", "list_buckets") == "s3:ListAllMyBuckets"
    assert iam_action("iam", "get_account_summary") == "iam:GetAccountSummary"
    assert iam_action("s3", "get_public_access_block") == "s3:GetBucketPublicAccessBlock"
    assert iam_action("s3control", "get_public_access_block") == "s3:GetAccountPublicAccessBlock"
    assert iam_action("accessanalyzer", "list_findings") == "access-analyzer:ListFindings"
    assert (
        iam_action("elbv2", "describe_ssl_policies") == "elasticloadbalancing:DescribeSSLPolicies"
    )
