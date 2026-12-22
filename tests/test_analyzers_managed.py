"""Security Hub, Inspector2, GuardDuty, Access Analyzer and Config analyzers."""

from datetime import datetime, timezone

import pytest
from analyzer_stubs import ACCOUNT, REGION, checks, run, stubs
from botocore.exceptions import ClientError

from aws_sec_agent.analyzers import _shared
from aws_sec_agent.analyzers.access_analyzer_analyzer import analyze_access_analyzer
from aws_sec_agent.analyzers.config_analyzer import analyze_config
from aws_sec_agent.analyzers.guardduty_analyzer import analyze_guardduty
from aws_sec_agent.analyzers.inspector_analyzer import analyze_inspector
from aws_sec_agent.analyzers.securityhub_analyzer import analyze_securityhub

pytestmark = pytest.mark.usefixtures("aws_env")
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def hub_finding(n: int, label: str = "HIGH") -> dict:
    return {
        "SchemaVersion": "2018-10-08",
        "Id": f"f-{n}",
        "ProductArn": f"arn:aws:securityhub:{REGION}::product/aws/securityhub",
        "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.8",
        "AwsAccountId": ACCOUNT,
        "CreatedAt": "2026-12-01T00:00:00Z",
        "UpdatedAt": "2026-12-01T00:00:00Z",
        "Title": "S3 buckets should block public access",
        "Description": "desc",
        "Severity": {"Label": label},
        "Compliance": {"Status": "FAILED", "SecurityControlId": "S3.8"},
        "Remediation": {"Recommendation": {"Text": "Fix it", "Url": "https://docs/s3.8"}},
        "Resources": [{"Type": "AwsS3Bucket", "Id": f"arn:aws:s3:::bucket-{n}"}],
    }


class TestSecurityHub:
    def test_maps_findings(self):
        with stubs(("securityhub",)) as (ctx, s):
            s["securityhub"].add_response(
                "get_findings", {"Findings": [hub_finding(1), hub_finding(2, "CRITICAL")]}
            )
            found = run(ctx, analyze_securityhub)
        assert checks(found) == [
            ("S3.8", "high", "arn:aws:s3:::bucket-1"),
            ("S3.8", "critical", "arn:aws:s3:::bucket-2"),
        ]
        assert found[0].remediation == "Fix it https://docs/s3.8"

    def test_one_control_under_two_standards_keeps_two_ids(self):
        other = {**hub_finding(1), "Id": "f-1-cis"}
        with stubs(("securityhub",)) as (ctx, s):
            s["securityhub"].add_response("get_findings", {"Findings": [hub_finding(1), other]})
            found = run(ctx, analyze_securityhub)
        assert found[0].resource_id == found[1].resource_id
        assert found[0].id != found[1].id

    def test_not_enabled_is_a_finding(self):
        with stubs(("securityhub",)) as (ctx, s):
            s["securityhub"].add_client_error("get_findings", "InvalidAccessException", "no")
            assert checks(run(ctx, analyze_securityhub)) == [("HUB-001", "medium", "securityhub")]

    def test_access_denied_raises_so_the_registry_warns(self):
        with stubs(("securityhub",)) as (ctx, s):
            s["securityhub"].add_client_error("get_findings", "AccessDeniedException", "no")
            with pytest.raises(ClientError):
                run(ctx, analyze_securityhub)

    def test_stops_at_the_cap(self, monkeypatch):
        monkeypatch.setattr("aws_sec_agent.analyzers.securityhub_analyzer.MAX_FINDINGS", 2)
        with stubs(("securityhub",)) as (ctx, s):
            s["securityhub"].add_response(
                "get_findings", {"Findings": [hub_finding(i) for i in range(3)]}
            )
            found = run(ctx, analyze_securityhub)
        assert [f.check_id for f in found] == ["S3.8", "S3.8", "HUB-000"]


def test_inspector_maps_active_critical_and_high():
    raw = {
        "awsAccountId": ACCOUNT,
        "description": "openssl",
        "findingArn": "arn:f",
        "firstObservedAt": NOW,
        "lastObservedAt": NOW,
        "remediation": {"recommendation": {"text": "Update openssl"}},
        "resources": [{"id": "i-1", "type": "AWS_EC2_INSTANCE"}],
        "severity": "CRITICAL",
        "status": "ACTIVE",
        "type": "PACKAGE_VULNERABILITY",
        "title": "CVE-2026-1 - openssl",
        "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2026-1", "source": "NVD"},
    }
    with stubs(("inspector2",)) as (ctx, s):
        s["inspector2"].add_response("batch_get_account_status", inspector_status("ENABLED"))
        s["inspector2"].add_response("list_findings", {"findings": [raw]})
        found = run(ctx, analyze_inspector)
    assert checks(found) == [("CVE-2026-1", "critical", "i-1")]
    assert found[0].remediation == "Update openssl"


def inspector_status(status: str) -> dict:
    state = {"status": status, "errorCode": "ALREADY_ENABLED", "errorMessage": "ok"}
    return {
        "accounts": [
            {
                "accountId": ACCOUNT,
                "state": state,
                "resourceState": {"ec2": state, "ecr": state},
            }
        ]
    }


def test_inspector_not_enabled_is_a_finding():
    with stubs(("inspector2",)) as (ctx, s):
        s["inspector2"].add_response("batch_get_account_status", inspector_status("DISABLED"))
        assert checks(run(ctx, analyze_inspector)) == [("INS-001", "medium", "inspector2")]


def test_inspector_access_denied_raises_so_the_registry_warns():
    with stubs(("inspector2",)) as (ctx, s):
        s["inspector2"].add_client_error("batch_get_account_status", "AccessDeniedException", "no")
        with pytest.raises(ClientError):
            run(ctx, analyze_inspector)


class TestGuardDuty:
    def test_no_detector_is_high(self):
        with stubs(("guardduty",)) as (ctx, s):
            s["guardduty"].add_response("list_detectors", {"DetectorIds": []})
            assert checks(run(ctx, analyze_guardduty)) == [("SEC-009", "high", "guardduty")]

    def test_disabled_detector_is_high(self):
        with stubs(("guardduty",)) as (ctx, s):
            s["guardduty"].add_response("list_detectors", {"DetectorIds": ["d1"]})
            s["guardduty"].add_response(
                "get_detector", {"ServiceRole": "r", "Status": "DISABLED"}, {"DetectorId": "d1"}
            )
            assert checks(run(ctx, analyze_guardduty)) == [("SEC-009", "high", "d1")]

    def test_lists_high_findings_with_a_remediation_pointer(self):
        finding = {
            "AccountId": ACCOUNT,
            "Arn": "arn:gd",
            "CreatedAt": "2026-12-01T00:00:00Z",
            "Id": "g1",
            "Region": REGION,
            "SchemaVersion": "2.0",
            "Severity": 8.0,
            "Type": "UnauthorizedAccess:EC2/SSHBruteForce",
            "UpdatedAt": "2026-12-01T00:00:00Z",
            "Title": "SSH brute force",
            "Description": "d",
            "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-9"}},
        }
        with stubs(("guardduty",)) as (ctx, s):
            s["guardduty"].add_response("list_detectors", {"DetectorIds": ["d1"]})
            s["guardduty"].add_response("get_detector", {"ServiceRole": "r", "Status": "ENABLED"})
            s["guardduty"].add_response("list_findings", {"FindingIds": ["g1", "g2"]})
            s["guardduty"].add_response(
                "get_findings",
                {"Findings": [finding, {**finding, "Id": "g2"}]},
                {"DetectorId": "d1", "FindingIds": ["g1", "g2"]},
            )
            found = run(ctx, analyze_guardduty)
        assert checks(found) == [("SEC-010", "high", "i-9"), ("SEC-010", "high", "i-9")]
        assert "guardduty_finding-types" in found[0].remediation
        # Two findings on one instance keep apart: each id includes the GuardDuty finding id.
        assert found[0].id != found[1].id


class TestAccessAnalyzer:
    def analyzer(self, type_="ACCOUNT"):
        return {
            "arn": "arn:aa",
            "name": "a",
            "type": type_,
            "createdAt": NOW,
            "status": "ACTIVE",
        }

    def test_no_external_analyzer_is_a_finding(self):
        with stubs(("accessanalyzer",)) as (ctx, s):
            s["accessanalyzer"].add_response(
                "list_analyzers", {"analyzers": [self.analyzer("ACCOUNT_UNUSED_ACCESS")]}
            )
            assert checks(run(ctx, analyze_access_analyzer)) == [
                ("IAA-001", "medium", "access-analyzer")
            ]

    def test_surfaces_principal_and_resource(self):
        raw = {
            "id": "x",
            "resource": "arn:aws:s3:::shared",
            "resourceType": "AWS::S3::Bucket",
            "principal": {"AWS": "999999999999"},
            "action": ["s3:GetObject"],
            "condition": {},
            "createdAt": NOW,
            "analyzedAt": NOW,
            "updatedAt": NOW,
            "status": "ACTIVE",
            "resourceOwnerAccount": ACCOUNT,
            "isPublic": False,
        }
        with stubs(("accessanalyzer",)) as (ctx, s):
            s["accessanalyzer"].add_response("list_analyzers", {"analyzers": [self.analyzer()]})
            s["accessanalyzer"].add_response(
                "list_findings",
                {"findings": [raw]},
                {"analyzerArn": "arn:aa", "filter": {"status": {"eq": ["ACTIVE"]}}},
            )
            found = run(ctx, analyze_access_analyzer)
        assert checks(found) == [("IAA-002", "medium", "arn:aws:s3:::shared")]
        assert found[0].detail == "Access for AWS=999999999999: s3:GetObject"


class TestConfig:
    def test_missing_recorder(self):
        with stubs(("config",)) as (ctx, s):
            s["config"].add_response(
                "describe_configuration_recorders", {"ConfigurationRecorders": []}
            )
            s["config"].add_response(
                "describe_configuration_recorder_status", {"ConfigurationRecordersStatus": []}
            )
            assert checks(run(ctx, analyze_config)) == [("CFG-001", "medium", "config")]

    def test_summarizes_top_rules(self, monkeypatch):
        monkeypatch.setattr("aws_sec_agent.analyzers.config_analyzer.TOP_RULES", 1)
        rule = lambda name, n: {  # noqa: E731
            "ConfigRuleName": name,
            "Compliance": {
                "ComplianceType": "NON_COMPLIANT",
                "ComplianceContributorCount": {"CappedCount": n, "CapExceeded": False},
            },
        }
        with stubs(("config",)) as (ctx, s):
            s["config"].add_response(
                "describe_configuration_recorders",
                {"ConfigurationRecorders": [{"name": "default"}]},
            )
            s["config"].add_response(
                "describe_configuration_recorder_status",
                {"ConfigurationRecordersStatus": [{"name": "default", "recording": True}]},
            )
            s["config"].add_response(
                "describe_compliance_by_config_rule",
                {"ComplianceByConfigRules": [rule("small", 2), rule("big", 40), rule("mid", 5)]},
            )
            found = run(ctx, analyze_config)
        assert checks(found) == [("CFG-003", "medium", "big"), ("CFG-003", "low", "config")]
        assert found[1].detail == "mid, small"


def test_severity_labels():
    assert _shared.severity_from_label("CRITICAL") == "critical"
    assert _shared.severity_from_label("INFORMATIONAL") == "info"
    assert _shared.severity_from_label(None) == "info"
