"""The MCP tools, called as functions: no editor, no stdio, no AWS."""

import asyncio

import pytest
from stubs import ACCOUNT, stub_sts

from aws_sec_agent.mcp import tools
from aws_sec_agent.mcp.server import INSTRUCTIONS

pytestmark = pytest.mark.usefixtures("aws_env", "no_analyzers")


def test_scan_account_returns_an_empty_summary_that_is_not_an_all_clear(monkeypatch):
    stub_sts(monkeypatch)
    steps: list[str] = []
    state = tools.ScanState()
    result = tools.scan_account(state, regions=["eu-west-1"], progress=steps.append)
    assert result["accountId"] == ACCOUNT
    assert result["regions"] == ["eu-west-1"]
    assert result["analyzersRun"] == 0
    assert result["findings"] == [] and result["findingsTotal"] == 0
    assert "not an all-clear" in result["notes"]
    assert result["llm"] == "LLM: skipped (--no-llm)"
    assert steps[1].startswith("Profile: default credential chain")
    assert state.last is not None and state.last.account_id == ACCOUNT


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"profile": " "}, "profile needs a name"),
        ({"regions": ["nowhere"]}, "not a region name"),
        ({"regions": [" "]}, "needs at least one region"),
        ({"concurrency": 0}, "concurrency must be 1 to 32"),
        ({"limit": 0}, "limit must be 1 to 200"),
    ],
)
def test_scan_account_rejects_bad_arguments(kwargs, message):
    with pytest.raises(tools.ToolError, match=message):
        tools.scan_account(tools.ScanState(), **kwargs)


def test_profile_allowlist(monkeypatch):
    monkeypatch.setenv("AWS_SEC_AGENT_PROFILES", "dev, prod")
    with pytest.raises(
        tools.ToolError, match=r"'other' is not in AWS_SEC_AGENT_PROFILES; allowed: dev, prod"
    ):
        tools.scan_account(tools.ScanState(), profile="other")
    assert tools._validate(" prod ", None, 1, 1) == ("prod", ())
    # The default credential chain is the server's own setting, not the caller's choice.
    assert tools._validate(None, None, 1, 1) == (None, ())
    monkeypatch.setenv("AWS_SEC_AGENT_PROFILES", "")
    with pytest.raises(tools.ToolError, match="allowed: none"):
        tools._validate("dev", None, 1, 1)


def test_scan_account_reports_sts_errors_as_tool_errors(monkeypatch):
    stub_sts(monkeypatch, error="ExpiredToken")
    with pytest.raises(tools.ToolError, match="sts:GetCallerIdentity failed: ExpiredToken"):
        tools.scan_account(tools.ScanState(), regions=["eu-west-1"])


def test_cancel_stops_the_scan(monkeypatch):
    stub_sts(monkeypatch)
    with pytest.raises(tools.ScanCancelled):
        tools.scan_account(tools.ScanState(), regions=["eu-west-1"], cancelled=lambda: True)


def test_cancel_mid_scan_stops_before_the_next_analyzer(monkeypatch):
    import sys
    import types

    from aws_sec_agent import analyze
    from aws_sec_agent.analyzer_registry import AnalyzerEntry

    ran: list[str] = []
    module = types.ModuleType("aws_sec_agent.analyzers.fake_analyzer")
    module.analyze = lambda: ran.append("x") or []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(analyze, "suppressed_arns", lambda: {})
    monkeypatch.setattr(
        analyze,
        "BUILT_IN_ANALYZERS",
        {
            "fake": AnalyzerEntry("regional", "fake_analyzer", "analyze"),
        },
    )
    stub_sts(monkeypatch)
    steps: list[str] = []
    with pytest.raises(tools.ScanCancelled):
        tools.scan_account(
            tools.ScanState(),
            regions=["eu-west-1", "eu-north-1"],
            concurrency=1,
            progress=steps.append,
            cancelled=lambda: len(steps) >= 3,
        )
    # Waiting, the profile line, then the first analyzer; the second analyzer never starts.
    assert steps == [
        "Waiting for any other scan to finish",
        "Profile: default credential chain · regions: eu-west-1, eu-north-1",
        "Analyzer: fake (eu-west-1)",
    ]
    assert ran == ["x"]


def test_get_finding_reads_the_last_scan(monkeypatch):
    from aws_sec_agent.models import AnalyzerResult, Finding, LlmSummary
    from aws_sec_agent.report import build_report

    state = tools.ScanState()
    with pytest.raises(tools.ToolError, match="call scan_account first"):
        tools.get_finding(state, "f_x")
    found = Finding(
        analyzer="iam",
        check_id="SEC-002",
        title="t",
        severity="high",
        resource_id="arn:u",
        detail="d",
    )
    state.last = build_report(
        account_id=ACCOUNT,
        profile=None,
        regions=["eu-west-1"],
        results=[AnalyzerResult(analyzer="iam", ok=True, findings=[found])],
        warnings=[],
        llm=LlmSummary(status="skipped", line="LLM: skipped (--no-llm)"),
    )
    full = tools.get_finding(state, found.id)
    assert full["resourceId"] == "arn:u" and full["detail"] == "d" and full["id"] == found.id
    with pytest.raises(tools.ToolError, match="No finding f_nope"):
        tools.get_finding(state, "f_nope")


def test_get_analyzer():
    assert tools.get_analyzer("iam")["scope"] == "global"
    with pytest.raises(tools.ToolError, match="Known: iam"):
        tools.get_analyzer("nope")


def test_list_analyzers_lists_the_catalog():
    listed = tools.list_analyzers()["analyzers"]
    assert {a["id"] for a in listed} >= {"iam", "securityhub", "guardduty", "network"}
    assert {a["scope"] for a in listed} == {"global", "regional"}
    assert all(a["checks"] for a in listed)


def test_instructions_warn_that_zero_is_not_clean():
    assert "Zero findings is not all clear" in INSTRUCTIONS


def test_server_lists_its_read_only_tools():
    pytest.importorskip("mcp")
    from aws_sec_agent.mcp.server import build_server

    server = build_server()
    listed = asyncio.run(server.list_tools())
    names = {t.name for t in listed}
    assert names == {"scan_account", "get_finding", "get_analyzer", "list_analyzers"}
    assert all(t.annotations and t.annotations.read_only_hint for t in listed)
