"""S3, data-store and compute exposure analyzers (StackWise DAT-*, CMP-*)."""

from datetime import datetime, timezone

import pytest
from analyzer_stubs import ACCOUNT, checks, run, stubs

from aws_sec_agent.analyzers.compute_analyzer import analyze_compute
from aws_sec_agent.analyzers.data_analyzer import analyze_data
from aws_sec_agent.analyzers.s3_analyzer import analyze_s3

pytestmark = pytest.mark.usefixtures("aws_env")
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
ALL_ON = {
    f: True
    for f in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
}
IDENTITY = {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/me", "UserId": "U"}


def s3_stubs():
    return stubs(global_=("s3", "s3control", "sts"))


class TestS3:
    def test_account_block_covers_buckets(self):
        with s3_stubs() as (ctx, s):
            s["sts"].add_response("get_caller_identity", IDENTITY)
            s["s3control"].add_response(
                "get_public_access_block", {"PublicAccessBlockConfiguration": ALL_ON}
            )
            s["s3"].add_response("list_buckets", {"Buckets": [{"Name": "b1"}]})
            assert run(ctx, analyze_s3) == []

    def test_bucket_hits_and_unverified(self):
        with s3_stubs() as (ctx, s):
            s["sts"].add_response("get_caller_identity", IDENTITY)
            s["s3control"].add_client_error(
                "get_public_access_block", "NoSuchPublicAccessBlockConfiguration", "none"
            )
            s["s3"].add_response(
                "list_buckets",
                {"Buckets": [{"Name": "open"}, {"Name": "safe"}, {"Name": "locked"}]},
            )
            s["s3"].add_client_error(
                "get_public_access_block", "NoSuchPublicAccessBlockConfiguration", "none"
            )
            s["s3"].add_response(
                "get_public_access_block", {"PublicAccessBlockConfiguration": ALL_ON}
            )
            s["s3"].add_client_error("get_public_access_block", "AccessDenied", "policy")
            found = run(ctx, analyze_s3)
        assert checks(found) == [
            ("DAT-020", "medium", f"account {ACCOUNT}"),
            ("DAT-003", "high", "open"),
            ("DAT-019", "info", "locked"),
        ]


def test_data_store_hits_and_misses():
    with stubs(("rds", "efs", "elasticache")) as (ctx, s):
        s["rds"].add_response(
            "describe_db_instances",
            {
                "DBInstances": [
                    {
                        "DBInstanceIdentifier": "plain",
                        "DBInstanceArn": "arn:db:plain",
                        "StorageEncrypted": False,
                        "PubliclyAccessible": True,
                    },
                    {
                        "DBInstanceIdentifier": "ok",
                        "DBInstanceArn": "arn:db:ok",
                        "StorageEncrypted": True,
                        "PubliclyAccessible": False,
                    },
                    {
                        "DBInstanceIdentifier": "aurora-1",
                        "DBInstanceArn": "arn:db:aurora-1",
                        "DBClusterIdentifier": "aurora",
                        "StorageEncrypted": False,
                    },
                ]
            },
        )
        s["rds"].add_response(
            "describe_db_clusters",
            {
                "DBClusters": [
                    {
                        "DBClusterIdentifier": "aurora",
                        "DBClusterArn": "arn:cl:aurora",
                        "StorageEncrypted": False,
                    }
                ]
            },
        )
        s["efs"].add_response(
            "describe_file_systems",
            {
                "FileSystems": [
                    {
                        "FileSystemId": fid,
                        "FileSystemArn": f"arn:fs:{fid}",
                        "Encrypted": enc,
                        "OwnerId": ACCOUNT,
                        "CreationToken": "t",
                        "CreationTime": NOW,
                        "LifeCycleState": "available",
                        "NumberOfMountTargets": 0,
                        "SizeInBytes": {"Value": 0},
                        "PerformanceMode": "generalPurpose",
                        "Tags": [],
                    }
                    for fid, enc in (("fs-plain", False), ("fs-ok", True))
                ]
            },
        )
        s["elasticache"].add_response(
            "describe_replication_groups",
            {
                "ReplicationGroups": [
                    {"ReplicationGroupId": "rg", "ARN": "arn:rg", "AtRestEncryptionEnabled": False},
                    {
                        "ReplicationGroupId": "rg-mixed",
                        "ARN": "arn:rg-mixed",
                        "AtRestEncryptionEnabled": True,
                        "TransitEncryptionEnabled": True,
                        "TransitEncryptionMode": "preferred",
                    },
                    {
                        "ReplicationGroupId": "rg-ok",
                        "ARN": "arn:rg-ok",
                        "AtRestEncryptionEnabled": True,
                        "TransitEncryptionEnabled": True,
                        "TransitEncryptionMode": "required",
                    },
                ]
            },
        )
        s["elasticache"].add_response(
            "describe_cache_clusters",
            {
                "CacheClusters": [
                    {"CacheClusterId": "rg-001", "ARN": "arn:rg-001", "ReplicationGroupId": "rg"},
                    {"CacheClusterId": "mc", "ARN": "arn:mc", "AtRestEncryptionEnabled": False},
                    {
                        "CacheClusterId": "mc-ok",
                        "ARN": "arn:mc-ok",
                        "AtRestEncryptionEnabled": True,
                        "TransitEncryptionEnabled": True,
                    },
                ]
            },
        )
        found = run(ctx, analyze_data)
    assert checks(found) == [
        ("DAT-006", "high", "arn:db:plain"),
        ("DAT-007", "high", "arn:db:plain"),
        ("DAT-010", "high", "arn:cl:aurora"),
        ("DAT-014", "high", "arn:fs:fs-plain"),
        ("DAT-018", "high", "arn:rg"),
        ("DAT-027", "medium", "arn:rg"),
        ("DAT-027", "medium", "arn:rg-mixed"),
        ("DAT-017", "high", "arn:mc"),
        ("DAT-027", "medium", "arn:mc"),
    ]
    assert "preferred" in found[6].detail


def test_compute_hits_and_misses():
    def instance(iid, public=None, tokens="required"):
        out = {"InstanceId": iid, "MetadataOptions": {"HttpTokens": tokens}}
        if public:
            out["PublicIpAddress"] = public
        return out

    def function(name, runtime, env=None):
        out = {"FunctionName": name, "FunctionArn": f"arn:fn:{name}", "Runtime": runtime}
        if env:
            out["Environment"] = {"Variables": env}
        return out

    with stubs(("ec2", "lambda", "eks")) as (ctx, s):
        s["ec2"].add_response(
            "describe_instances",
            {
                "Reservations": [
                    {
                        "Instances": [
                            instance("i-public", public="203.0.113.5"),
                            instance("i-v1", tokens="optional"),
                            instance("i-ok"),
                            {
                                "InstanceId": "i-no-imds",
                                "MetadataOptions": {
                                    "HttpTokens": "optional",
                                    "HttpEndpoint": "disabled",
                                },
                            },
                        ]
                    }
                ]
            },
        )
        s["ec2"].add_response("get_instance_metadata_defaults", {"AccountLevel": {}})
        s["ec2"].add_response(
            "describe_launch_templates",
            {"LaunchTemplates": [{"LaunchTemplateId": "lt-v1"}, {"LaunchTemplateId": "lt-ok"}]},
        )
        s["ec2"].add_response(
            "describe_launch_template_versions",
            {"LaunchTemplateVersions": [{"LaunchTemplateId": "lt-v1", "LaunchTemplateData": {}}]},
            {"LaunchTemplateId": "lt-v1", "Versions": ["$Default"]},
        )
        s["ec2"].add_response(
            "describe_launch_template_versions",
            {
                "LaunchTemplateVersions": [
                    {
                        "LaunchTemplateId": "lt-ok",
                        "LaunchTemplateData": {"MetadataOptions": {"HttpTokens": "required"}},
                    }
                ]
            },
            {"LaunchTemplateId": "lt-ok", "Versions": ["$Default"]},
        )
        s["lambda"].add_response(
            "list_functions",
            {
                "Functions": [
                    function("old", "python3.8"),
                    function("node20", "nodejs20.x"),
                    function("leaky", "python3.13", {"DB_PASSWORD": "hunter2", "STAGE": "prod"}),
                    function("ok", "nodejs22.x", {"STAGE": "prod"}),
                ]
            },
        )
        s["eks"].add_response(
            "describe_cluster_versions",
            {"clusterVersions": [{"clusterVersion": "1.33"}, {"clusterVersion": "1.34"}]},
            {"versionStatus": "STANDARD_SUPPORT"},
        )
        s["eks"].add_response("list_clusters", {"clusters": ["old", "gone", "private"]})
        s["eks"].add_response(
            "describe_cluster",
            {
                "cluster": {
                    "name": "old",
                    "arn": "arn:eks:old",
                    "version": "1.29",
                    "resourcesVpcConfig": {
                        "endpointPublicAccess": True,
                        "publicAccessCidrs": ["0.0.0.0/0"],
                    },
                }
            },
            {"name": "old"},
        )
        # Deleted after list_clusters: skipped, the rest of the analyzer still runs.
        s["eks"].add_client_error(
            "describe_cluster",
            "ResourceNotFoundException",
            "gone",
            expected_params={"name": "gone"},
        )
        s["eks"].add_response(
            "describe_cluster",
            {
                "cluster": {
                    "name": "private",
                    "arn": "arn:eks:private",
                    "version": "1.34",
                    "resourcesVpcConfig": {"endpointPublicAccess": False},
                }
            },
            {"name": "private"},
        )
        found = run(ctx, analyze_compute)
    assert checks(found) == [
        ("CMP-001", "medium", "i-public"),
        ("CMP-008", "medium", "i-v1"),
        ("CMP-019", "medium", "lt-v1"),
        ("CMP-004", "high", "arn:fn:old"),
        ("CMP-004", "high", "arn:fn:node20"),
        ("CMP-020", "medium", "arn:fn:leaky"),
        ("CMP-016", "medium", "arn:eks:old"),
        ("CMP-017", "high", "arn:eks:old"),
    ]
    leaky = found[5]
    assert leaky.detail == "Variable names: DB_PASSWORD"
    assert "hunter2" not in leaky.model_dump_json()


def _templates_with_defaults(defaults):
    """CMP-019 findings for three templates under the given account-level IMDS defaults
    (a dict, or None for an access-denied error)."""
    with stubs(("ec2", "lambda", "eks")) as (ctx, s):
        s["ec2"].add_response("describe_instances", {"Reservations": []})
        if defaults is None:
            s["ec2"].add_client_error("get_instance_metadata_defaults", "UnauthorizedOperation")
        else:
            s["ec2"].add_response("get_instance_metadata_defaults", {"AccountLevel": defaults})
        s["ec2"].add_response(
            "describe_launch_templates",
            {
                "LaunchTemplates": [
                    {"LaunchTemplateId": t} for t in ("lt-unset", "lt-optional", "lt-required")
                ]
            },
        )
        for template_id, options in (
            ("lt-unset", None),
            ("lt-optional", {"HttpTokens": "optional"}),
            ("lt-required", {"HttpTokens": "required"}),
        ):
            data = {"MetadataOptions": options} if options else {}
            s["ec2"].add_response(
                "describe_launch_template_versions",
                {
                    "LaunchTemplateVersions": [
                        {"LaunchTemplateId": template_id, "LaunchTemplateData": data}
                    ]
                },
                {"LaunchTemplateId": template_id, "Versions": ["$Default"]},
            )
        s["lambda"].add_response("list_functions", {"Functions": []})
        s["eks"].add_response(
            "describe_cluster_versions",
            {"clusterVersions": []},
            {"versionStatus": "STANDARD_SUPPORT"},
        )
        s["eks"].add_response("list_clusters", {"clusters": []})
        return [f.resource_id for f in run(ctx, analyze_compute)]


def test_launch_template_uses_account_imds_default():
    # Unset options take the account default; an explicit template option wins.
    assert _templates_with_defaults({"HttpTokens": "required"}) == ["lt-optional"]
    assert _templates_with_defaults({"HttpEndpoint": "disabled"}) == []
    assert _templates_with_defaults({}) == ["lt-unset", "lt-optional"]


def test_launch_template_default_unreadable_counts_unset_as_imds_v1():
    assert _templates_with_defaults(None) == ["lt-unset", "lt-optional"]
