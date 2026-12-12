import threading

import pytest
from botocore.exceptions import ClientError

from aws_sec_agent.analyze import analyze_account
from aws_sec_agent.analyzer_registry import BUILT_IN_ANALYZERS, AnalyzerEntry, error_message
from aws_sec_agent.aws.context import ScanContext
from aws_sec_agent.aws.scan_scope import scan_region
from aws_sec_agent.models import Finding

pytestmark = pytest.mark.usefixtures("aws_env")


def finding(resource: str, region: str | None = None) -> Finding:
    return Finding(
        analyzer="fake",
        check_id="F1",
        title="t",
        severity="high",
        resource_id=resource,
        region=region,
    )


def analyze_regional() -> list[Finding]:
    return [finding(f"r-{scan_region()}")]


def analyze_global() -> list[Finding]:
    return [finding("g-1")]


def analyze_denied() -> list[Finding]:
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListUsers")


@pytest.fixture
def fake_module(monkeypatch):
    monkeypatch.setattr("aws_sec_agent.analyze.suppressed_arns", lambda: {})
    import sys
    import types

    module = types.ModuleType("aws_sec_agent.analyzers.fake_analyzer")
    module.analyze_regional = analyze_regional  # type: ignore[attr-defined]
    module.analyze_global = analyze_global  # type: ignore[attr-defined]
    module.analyze_denied = analyze_denied  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)


def test_every_built_in_analyzer_loads():
    assert BUILT_IN_ANALYZERS
    for entry in BUILT_IN_ANALYZERS.values():
        assert callable(entry.load())
        assert entry.checks


def test_empty_catalog_runs_nothing():
    ctx = ScanContext(region="eu-west-1")
    assert analyze_account(ctx, regions=["eu-west-1", "eu-north-1"], catalog={}) == []
    assert ctx.region == "eu-north-1"


def test_runs_global_once_and_regional_per_region(fake_module):
    catalog = {
        "regional": AnalyzerEntry("regional", "fake_analyzer", "analyze_regional"),
        "global": AnalyzerEntry("global", "fake_analyzer", "analyze_global"),
    }
    started: list[tuple[str, str | None]] = []
    ended = threading.Event()

    def on_analyzer(name, region):
        started.append((name, region))
        return ended.set

    results = analyze_account(
        ScanContext(region="eu-west-1"),
        regions=["eu-west-1", "eu-north-1"],
        catalog=catalog,
        on_analyzer=on_analyzer,
    )
    assert [(r.analyzer, r.region, r.ok) for r in results] == [
        ("global", None, True),
        ("regional", "eu-west-1", True),
        ("regional", "eu-north-1", True),
    ]
    assert [f.region for r in results for f in r.findings] == [None, "eu-west-1", "eu-north-1"]
    assert [f.resource_id for r in results for f in r.findings] == [
        "g-1",
        "r-eu-west-1",
        "r-eu-north-1",
    ]
    assert started == [("global", None), ("regional", "eu-west-1"), ("regional", "eu-north-1")]
    assert ended.is_set()


def test_failures_become_failed_results(fake_module):
    catalog = {
        "denied": AnalyzerEntry("global", "fake_analyzer", "analyze_denied"),
        "missing": AnalyzerEntry("global", "no_such_analyzer", "analyze"),
    }
    results = analyze_account(ScanContext(region="eu-west-1"), regions=[], catalog=catalog)
    assert [(r.analyzer, r.ok) for r in results] == [("denied", False), ("missing", False)]
    assert results[0].error == "AccessDenied: no"
    assert results[1].error.startswith("Analyzer failed to load:")


def test_error_message_without_aws_response():
    assert error_message(ValueError("bad")) == "bad"
    assert error_message(ValueError()) == "ValueError"
