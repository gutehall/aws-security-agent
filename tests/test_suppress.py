import pytest
from analyzer_stubs import ACCOUNT, REGION, run, stubs

from aws_sec_agent import analyze
from aws_sec_agent.analyzer_registry import AnalyzerEntry
from aws_sec_agent.aws.context import ScanContext
from aws_sec_agent.models import Finding
from aws_sec_agent.suppress import SUPPRESS_TAG, apply, suppressed_arns

pytestmark = pytest.mark.usefixtures("aws_env")


def f(resource, service="", region=None):
    return Finding(
        analyzer="x",
        check_id="C",
        title="t",
        severity="high",
        resource_id=resource,
        service=service,
        region=region,
    )


def test_reads_the_tag_values():
    mapping = [
        {
            "ResourceARN": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-1",
            "Tags": [{"Key": SUPPRESS_TAG, "Value": "bastion, reviewed"}],
        },
        {"ResourceARN": "arn:aws:s3:::logs", "Tags": [{"Key": SUPPRESS_TAG, "Value": ""}]},
    ]
    with stubs(("resourcegroupstaggingapi",)) as (ctx, s):
        s["resourcegroupstaggingapi"].add_response(
            "get_resources",
            {"ResourceTagMappingList": mapping},
            {"TagFilters": [{"Key": SUPPRESS_TAG}], "ResourcesPerPage": 100},
        )
        arns = run(ctx, suppressed_arns)
    assert arns == {
        f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-1": "bastion, reviewed",
        "arn:aws:s3:::logs": "suppressed by tag",
    }


def test_matches_arns_and_their_last_part_in_the_same_service_and_region():
    arns = {
        "arn:aws:ec2:r1:a:instance/i-1": "why",
        "arn:aws:s3:::logs": "s3",
        "arn:aws:elasticloadbalancing:r1:a:loadbalancer/app/web/1": "lb",
    }
    found = [
        f("i-1", service="ec2", region="r1"),
        f("logs", service="s3"),
        f("arn:aws:ec2:r1:a:instance/i-1", service="securityhub", region="r2"),
        f("i-1", service="ec2", region="r2"),  # same id, other region
        f("logs", service="iam"),  # an IAM user named like the bucket
        f("1", service="elbv2", region="r1"),
    ]
    assert [x.suppressed for x in apply(found, arns)] == ["why", "s3", "why", None, None, "lb"]


def test_analyze_marks_findings_and_a_tag_failure_is_a_warning(monkeypatch):
    import sys
    import types

    module = types.ModuleType("aws_sec_agent.analyzers.fake_analyzer")
    module.analyze = lambda: [f("i-1"), f("i-2")]  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    catalog = {"fake": AnalyzerEntry("regional", "fake_analyzer", "analyze")}

    monkeypatch.setattr(
        analyze, "suppressed_arns", lambda: {f"arn:aws:fake:{REGION}:{ACCOUNT}:instance/i-1": "ok"}
    )
    results = analyze.analyze_account(ScanContext(region=REGION), regions=[REGION], catalog=catalog)
    assert [x.suppressed for x in results[0].findings] == ["ok", None]

    def denied():
        raise RuntimeError("AccessDenied")

    monkeypatch.setattr(analyze, "suppressed_arns", denied)
    results = analyze.analyze_account(ScanContext(region=REGION), regions=[REGION], catalog=catalog)
    assert [(r.analyzer, r.ok) for r in results] == [("fake", True), ("suppress-tags", False)]
    assert [x.suppressed for x in results[0].findings] == [None, None]
