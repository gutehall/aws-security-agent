"""Account credentials, CloudTrail, EBS, ECR and public-resource analyzers."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from analyzer_stubs import ACCOUNT, REGION, checks, run, stubs

from aws_sec_agent.analyzers._shared import grants_full_admin, public_actions
from aws_sec_agent.analyzers.account_analyzer import analyze_account
from aws_sec_agent.analyzers.cloudtrail_analyzer import analyze_cloudtrail
from aws_sec_agent.analyzers.ebs_analyzer import analyze_ebs
from aws_sec_agent.analyzers.ecr_analyzer import analyze_ecr
from aws_sec_agent.analyzers.iam_analyzer import analyze_iam
from aws_sec_agent.analyzers.public_resources_analyzer import analyze_public_resources

pytestmark = pytest.mark.usefixtures("aws_env")
NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=200)
ADMIN = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
OPEN = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:*"}]})
SCOPED = json.dumps(
    {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "sqs:SendMessage",
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": "arn:aws:sns:eu-west-1:123456789012:t"}
                },
            }
        ]
    }
)


class TestPolicyHelpers:
    def test_public_actions(self):
        assert public_actions(OPEN) == ["sqs:*"]
        assert public_actions(SCOPED) == []
        url = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "lambda:InvokeFunctionUrl",
                    "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}},
                }
            ]
        }
        assert public_actions(url) == ["lambda:InvokeFunctionUrl"]
        assert public_actions("") == [] and public_actions("not json") == []
        everyone_but = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "NotPrincipal": {"AWS": "arn:aws:iam::1:root"},
                    "Action": "sqs:SendMessage",
                }
            ]
        }
        assert public_actions(everyone_but) == ["sqs:SendMessage"]
        any_ip = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sqs:SendMessage",
                    "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
                }
            ]
        }
        assert public_actions(any_ip) == ["sqs:SendMessage"]

    @pytest.mark.parametrize(
        ("operator", "public"),
        [
            ("StringEquals", False),
            ("StringLike", False),
            ("ArnLike", False),
            ("ForAnyValue:StringEquals", False),
            ("StringNotEquals", True),
            ("StringNotLike", True),
            ("ArnNotEquals", True),
            ("StringEqualsIfExists", True),
            ("ForAllValues:StringEquals", True),
        ],
    )
    def test_only_positive_operators_scope_a_wildcard_principal(self, operator, public):
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sqs:SendMessage",
                    "Condition": {operator: {"aws:SourceVpce": "vpce-1"}},
                }
            ]
        }
        assert (public_actions(policy) == ["sqs:SendMessage"]) is public

    def test_ip_operators(self):
        def policy(operator):
            return {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Condition": {operator: {"aws:SourceIp": "10.0.0.0/8"}},
                    }
                ]
            }

        assert public_actions(policy("IpAddress")) == []
        assert public_actions(policy("NotIpAddress")) == ["s3:GetObject"]

    @pytest.mark.parametrize(
        ("statement", "admin"),
        [
            ({"NotAction": "iam:*", "Resource": "*"}, True),
            ({"NotAction": ["iam:*", "organizations:*"], "Resource": ["*"]}, True),
            ({"NotAction": "iam:*", "Resource": "arn:aws:s3:::b/*"}, False),
            (
                {
                    "NotAction": "iam:*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                },
                False,
            ),
            ({"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}, False),
        ],
    )
    def test_full_admin_with_not_action(self, statement, admin):
        assert grants_full_admin({"Statement": [{"Effect": "Allow", **statement}]}) is admin

    def test_full_admin(self):
        assert grants_full_admin(ADMIN)
        assert grants_full_admin(
            "%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22"
            "%3A%5B%22%2A%3A%2A%22%5D%2C%22Resource%22%3A%22%2A%22%7D%7D"
        )
        assert not grants_full_admin(
            {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        )
        assert not grants_full_admin(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                    }
                ]
            }
        )


def test_iam_flags_inline_admin_and_directly_attached_policies():
    user = {
        "Path": "/",
        "UserName": "u",
        "UserId": "AIDAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/u",
        "CreateDate": NOW,
        "UserPolicyList": [{"PolicyName": "god", "PolicyDocument": ADMIN}],
        "AttachedManagedPolicies": [
            {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
        ],
    }
    with stubs(global_=("iam",)) as (ctx, s):
        s["iam"].add_response(
            "get_account_authorization_details", {"RoleDetailList": [], "UserDetailList": [user]}
        )
        s["iam"].add_client_error("get_login_profile", "NoSuchEntity", "none")
        found = run(ctx, analyze_iam)
    assert [(f.check_id, f.severity) for f in found] == [
        ("SEC-020", "high"),
        ("SEC-021", "low"),
        ("SEC-003", "medium"),
    ]


ADMIN_ACCESS = {
    "PolicyName": "AdministratorAccess",
    "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
}


def test_iam_flags_group_admin_and_administrator_access():
    group = {
        "Path": "/",
        "GroupName": "ops",
        "GroupId": "AGPAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:group/ops",
        "CreateDate": NOW,
        "GroupPolicyList": [{"PolicyName": "god", "PolicyDocument": ADMIN}],
        "AttachedManagedPolicies": [ADMIN_ACCESS],
    }
    role = {
        "Path": "/",
        "RoleName": "admin",
        "RoleId": "AROAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/admin",
        "CreateDate": NOW,
        "AttachedManagedPolicies": [ADMIN_ACCESS],
        "PermissionsBoundary": {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    }
    user = {
        "Path": "/",
        "UserName": "u",
        "UserId": "AIDAEXAMPLE000000000",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/u",
        "CreateDate": NOW,
        "AttachedManagedPolicies": [ADMIN_ACCESS],
    }
    with stubs(global_=("iam",)) as (ctx, s):
        s["iam"].add_response(
            "get_account_authorization_details",
            {"RoleDetailList": [role], "UserDetailList": [user], "GroupDetailList": [group]},
            {"Filter": ["User", "Role", "Group"]},
        )
        s["iam"].add_client_error("get_login_profile", "NoSuchEntity", "none")
        found = run(ctx, analyze_iam)
    assert checks(found) == [
        ("SEC-023", "medium", f"arn:aws:iam::{ACCOUNT}:role/admin"),
        ("SEC-020", "high", f"arn:aws:iam::{ACCOUNT}:group/ops"),
        ("SEC-023", "high", f"arn:aws:iam::{ACCOUNT}:group/ops"),
        ("SEC-023", "high", f"arn:aws:iam::{ACCOUNT}:user/u"),
        ("SEC-021", "low", f"arn:aws:iam::{ACCOUNT}:user/u"),
    ]


def test_iam_caps_findings_and_keeps_the_most_severe(monkeypatch):
    monkeypatch.setattr("aws_sec_agent.analyzers.iam_analyzer.MAX_FINDINGS", 2)

    def role(name, policies=()):
        return {
            "Path": "/",
            "RoleName": name,
            "RoleId": "AROAEXAMPLE000000000",
            "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
            "CreateDate": NOW,
            "AttachedManagedPolicies": list(policies),
        }

    roles = [role("a"), role("b"), role("c", [ADMIN_ACCESS])]
    with stubs(global_=("iam",)) as (ctx, s):
        s["iam"].add_response("get_account_authorization_details", {"RoleDetailList": roles})
        found = run(ctx, analyze_iam)
    assert [(f.check_id, f.severity) for f in found] == [
        ("SEC-023", "medium"),
        ("SEC-004", "low"),
        ("SEC-000", "info"),
    ]


def test_account_root_password_keys_and_admin_policy():
    def key(key_id, created):
        return {"UserName": "ci", "AccessKeyId": key_id, "Status": "Active", "CreateDate": created}

    with stubs(global_=("iam",)) as (ctx, s):
        iam = s["iam"]
        iam.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}},
        )
        iam.add_client_error("get_account_password_policy", "NoSuchEntity", "none")
        iam.add_response(
            "list_users",
            {
                "Users": [
                    {
                        "Path": "/",
                        "UserName": "ci",
                        "UserId": "AIDAEXAMPLE000000000",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:user/ci",
                        "CreateDate": OLD,
                    }
                ]
            },
        )
        iam.add_response(
            "list_access_keys",
            {
                "AccessKeyMetadata": [
                    key("AKIAUNUSED00000000001", OLD),
                    key("AKIAOLDBUTUSED0000001", OLD),
                    key("AKIANEW0000000000001", NOW),
                    {**key("AKIAINACTIVE00000001", OLD), "Status": "Inactive"},
                ]
            },
            {"UserName": "ci"},
        )
        iam.add_response(
            "get_access_key_last_used",
            {
                "UserName": "ci",
                "AccessKeyLastUsed": {"LastUsedDate": OLD, "ServiceName": "s3", "Region": REGION},
            },
        )
        iam.add_response(
            "get_access_key_last_used",
            {
                "UserName": "ci",
                "AccessKeyLastUsed": {"LastUsedDate": NOW, "ServiceName": "s3", "Region": REGION},
            },
        )
        iam.add_response(
            "get_access_key_last_used",
            {"UserName": "ci", "AccessKeyLastUsed": {"ServiceName": "N/A", "Region": "N/A"}},
        )
        policy = {
            "PolicyName": "admin",
            "Arn": f"arn:aws:iam::{ACCOUNT}:policy/admin",
            "AttachmentCount": 2,
            "PolicyVersionList": [{"Document": ADMIN, "VersionId": "v1", "IsDefaultVersion": True}],
        }
        unused = {
            **policy,
            "PolicyName": "spare",
            "Arn": f"arn:aws:iam::{ACCOUNT}:policy/spare",
            "AttachmentCount": 0,
            # botocore decodes documents in place, so each policy needs its own list.
            "PolicyVersionList": [{"Document": ADMIN, "VersionId": "v1", "IsDefaultVersion": True}],
        }
        iam.add_response(
            "get_account_authorization_details",
            {"Policies": [policy, unused]},
            {"Filter": ["LocalManagedPolicy"]},
        )
        found = run(ctx, analyze_account)
    assert checks(found) == [
        ("SEC-015", "critical", "root account"),
        ("SEC-016", "critical", "root account"),
        ("SEC-017", "medium", "root account"),
        ("SEC-018", "medium", "AKIAUNUSED00000000001"),
        ("SEC-019", "low", "AKIAOLDBUTUSED0000001"),
        ("SEC-022", "high", f"arn:aws:iam::{ACCOUNT}:policy/admin"),
    ]
    assert all(f.service == "iam" for f in found)


def test_account_weak_password_policy_and_clean_root():
    with stubs(global_=("iam",)) as (ctx, s):
        iam = s["iam"]
        iam.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )
        iam.add_response(
            "get_account_password_policy", {"PasswordPolicy": {"MinimumPasswordLength": 8}}
        )
        iam.add_response("list_users", {"Users": []})
        iam.add_response("get_account_authorization_details", {"Policies": []})
        found = run(ctx, analyze_account)
    assert checks(found) == [("SEC-017", "low", "root account")]
    assert found[0].detail == "minimum length 8; reuse prevention 0"


def trail(name, home=REGION, multi=False, **kw):
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:{home}:{ACCOUNT}:trail/{name}",
        "HomeRegion": home,
        "IsMultiRegionTrail": multi,
        **kw,
    }


class TestCloudTrail:
    def test_trail_config_and_coverage(self):
        with stubs(("cloudtrail",)) as (ctx, s):
            ct = s["cloudtrail"]
            ct.add_response(
                "describe_trails",
                {
                    "trailList": [
                        trail("local"),
                        trail("other", home="us-east-1"),
                        trail("good", LogFileValidationEnabled=True, KmsKeyId="arn:aws:kms:k"),
                    ]
                },
                {"includeShadowTrails": True},
            )
            ct.add_response("get_trail_status", {"IsLogging": False})
            ct.add_response("get_trail_status", {"IsLogging": True})
            found = run(ctx, analyze_cloudtrail)
        arn = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/local"
        assert checks(found) == [("LOG-002", "medium", arn), ("LOG-003", "low", arn)]

    def test_no_trail_logging(self):
        with stubs(("cloudtrail",)) as (ctx, s):
            s["cloudtrail"].add_response("describe_trails", {"trailList": []})
            assert checks(run(ctx, analyze_cloudtrail)) == [("LOG-001", "high", REGION)]

    def test_unreadable_organization_trail_is_unverified(self):
        org = trail(
            "org",
            home="us-east-1",
            multi=True,
            IsOrganizationTrail=True,
            LogFileValidationEnabled=True,
            KmsKeyId="k",
        )
        with stubs(("cloudtrail",)) as (ctx, s):
            s["cloudtrail"].add_response("describe_trails", {"trailList": [org]})
            s["cloudtrail"].add_client_error("get_trail_status", "AccessDeniedException", "no")
            found = run(ctx, analyze_cloudtrail)
        assert [(f.check_id, f.severity) for f in found] == [("LOG-001", "info")]


def test_ebs_default_encryption_and_plain_volumes():
    with stubs(("ec2",)) as (ctx, s):
        s["ec2"].add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": False})
        s["ec2"].add_response(
            "describe_volumes",
            {
                "Volumes": [
                    {
                        "VolumeId": "vol-1",
                        "Encrypted": False,
                        "Attachments": [{"InstanceId": "i-1", "VolumeId": "vol-1"}],
                    }
                ]
            },
            {"Filters": [{"Name": "encrypted", "Values": ["false"]}]},
        )
        found = run(ctx, analyze_ebs)
    assert checks(found) == [("DAT-021", "medium", REGION), ("DAT-022", "medium", "vol-1")]
    assert found[1].detail == "Attached to i-1."


class TestEcr:
    def repo(self, name, **kw):
        return {
            "repositoryName": name,
            "repositoryArn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}",
            **kw,
        }

    def test_scanning_mutability_and_public_policy(self):
        with stubs(("ecr",)) as (ctx, s):
            ecr = s["ecr"]
            ecr.add_response(
                "get_registry_scanning_configuration",
                {
                    "registryId": ACCOUNT,
                    "scanningConfiguration": {"scanType": "BASIC", "rules": []},
                },
            )
            ecr.add_response(
                "describe_repositories",
                {
                    "repositories": [
                        self.repo(
                            "loose",
                            imageTagMutability="MUTABLE",
                            imageScanningConfiguration={"scanOnPush": False},
                        ),
                        self.repo(
                            "tight",
                            imageTagMutability="IMMUTABLE",
                            imageScanningConfiguration={"scanOnPush": True},
                        ),
                    ]
                },
            )
            ecr.add_response(
                "get_repository_policy",
                {
                    "policyText": json.dumps(
                        {
                            "Statement": [
                                {"Effect": "Allow", "Principal": "*", "Action": "ecr:BatchGetImage"}
                            ]
                        }
                    )
                },
                {"repositoryName": "loose"},
            )
            ecr.add_client_error(
                "get_repository_policy",
                "RepositoryPolicyNotFoundException",
                "none",
                expected_params={"repositoryName": "tight"},
            )
            found = run(ctx, analyze_ecr)
        arn = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/loose"
        assert checks(found) == [
            ("CMP-022", "low", arn),
            ("CMP-023", "low", arn),
            ("CMP-024", "high", arn),
        ]

    def test_enhanced_scanning_covers_only_matching_repositories(self):
        rule = {
            "scanFrequency": "CONTINUOUS_SCAN",
            "repositoryFilters": [{"filter": "prod-*", "filterType": "WILDCARD"}],
        }
        with stubs(("ecr",)) as (ctx, s):
            s["ecr"].add_response(
                "get_registry_scanning_configuration",
                {"scanningConfiguration": {"scanType": "ENHANCED", "rules": [rule]}},
            )
            s["ecr"].add_response(
                "describe_repositories",
                {
                    "repositories": [
                        self.repo("prod-api", imageTagMutability="IMMUTABLE"),
                        self.repo(
                            "dev-api",
                            imageTagMutability="IMMUTABLE",
                            imageScanningConfiguration={"scanOnPush": True},
                        ),
                    ]
                },
            )
            s["ecr"].add_client_error(
                "get_repository_policy", "RepositoryPolicyNotFoundException", "none"
            )
            s["ecr"].add_client_error(
                "get_repository_policy", "RepositoryPolicyNotFoundException", "none"
            )
            found = run(ctx, analyze_ecr)
        assert checks(found) == [
            ("CMP-022", "low", f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/dev-api")
        ]

    def test_registry_rule_covers_every_repository(self):
        rule = {
            "scanFrequency": "SCAN_ON_PUSH",
            "repositoryFilters": [{"filter": "*", "filterType": "WILDCARD"}],
        }
        with stubs(("ecr",)) as (ctx, s):
            s["ecr"].add_response(
                "get_registry_scanning_configuration",
                {"scanningConfiguration": {"scanType": "BASIC", "rules": [rule]}},
            )
            s["ecr"].add_response(
                "describe_repositories",
                {"repositories": [self.repo("rr", imageTagMutability="IMMUTABLE")]},
            )
            s["ecr"].add_client_error(
                "get_repository_policy", "RepositoryPolicyNotFoundException", "none"
            )
            assert run(ctx, analyze_ecr) == []


def test_public_resources():
    fn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:open"
    queue = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/q"
    with stubs(("ec2", "rds", "sqs", "lambda")) as (ctx, s):
        s["ec2"].add_response(
            "describe_snapshots",
            {"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1"}]},
            {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]},
        )
        s["ec2"].add_response(
            "describe_images",
            {"Images": [{"ImageId": "ami-1", "Name": "base"}]},
            {"Owners": ["self"], "Filters": [{"Name": "is-public", "Values": ["true"]}]},
        )
        s["rds"].add_response(
            "describe_db_snapshots",
            {
                "DBSnapshots": [
                    {
                        "DBSnapshotIdentifier": "pub",
                        "DBSnapshotArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:snapshot:pub",
                    },
                    {"DBSnapshotIdentifier": "priv"},
                ]
            },
            {"SnapshotType": "manual"},
        )
        s["rds"].add_response(
            "describe_db_snapshot_attributes",
            {
                "DBSnapshotAttributesResult": {
                    "DBSnapshotAttributes": [
                        {"AttributeName": "restore", "AttributeValues": ["all"]}
                    ]
                }
            },
            {"DBSnapshotIdentifier": "pub"},
        )
        s["rds"].add_response(
            "describe_db_snapshot_attributes",
            {
                "DBSnapshotAttributesResult": {
                    "DBSnapshotAttributes": [
                        {"AttributeName": "restore", "AttributeValues": ["210987654321"]}
                    ]
                }
            },
            {"DBSnapshotIdentifier": "priv"},
        )
        s["rds"].add_response(
            "describe_db_cluster_snapshots", {"DBClusterSnapshots": []}, {"SnapshotType": "manual"}
        )
        s["sqs"].add_response("list_queues", {"QueueUrls": [queue, queue + "2"]})
        s["sqs"].add_response(
            "get_queue_attributes",
            {"Attributes": {"Policy": OPEN, "QueueArn": f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"}},
            {"QueueUrl": queue, "AttributeNames": ["Policy", "QueueArn"]},
        )
        s["sqs"].add_response("get_queue_attributes", {"Attributes": {"Policy": SCOPED}})
        s["lambda"].add_response(
            "list_functions",
            {
                "Functions": [
                    {"FunctionName": "open", "FunctionArn": fn},
                    {"FunctionName": "none", "FunctionArn": fn + "x"},
                ]
            },
        )
        s["lambda"].add_response(
            "get_policy",
            {
                "Policy": json.dumps(
                    {
                        "Statement": [
                            {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}
                        ]
                    }
                )
            },
            {"FunctionName": fn},
        )
        s["lambda"].add_client_error("get_policy", "ResourceNotFoundException", "none")
        found = run(ctx, analyze_public_resources)
    assert checks(found) == [
        ("DAT-023", "critical", "snap-1"),
        ("DAT-025", "high", "ami-1"),
        ("DAT-024", "critical", f"arn:aws:rds:{REGION}:{ACCOUNT}:snapshot:pub"),
        ("DAT-026", "high", f"arn:aws:sqs:{REGION}:{ACCOUNT}:q"),
        ("CMP-021", "high", fn),
    ]
    assert [f.service for f in found] == ["ec2", "ec2", "rds", "sqs", "lambda"]


def test_per_resource_keeps_order_and_the_scan_context(monkeypatch):
    from aws_sec_agent.analyzers import _shared
    from aws_sec_agent.aws.context import ScanContext
    from aws_sec_agent.aws.scan_scope import scan_region, scan_scope

    monkeypatch.setattr(_shared, "RESOURCE_WORKERS", 4)
    with scan_scope(ScanContext(region=REGION)):
        out = _shared.per_resource(list(range(20)), lambda n: (n, scan_region()))
    assert out == [(n, REGION) for n in range(20)]
