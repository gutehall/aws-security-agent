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
    result = tools.scan_account(regions=["eu-west-1"], progress=steps.append)
    assert result["account_id"] == ACCOUNT
    assert result["regions"] == ["eu-west-1"]
    assert result["analyzers_run"] == 0
    assert result["findings"] == [] and result["findings_total"] == 0
    assert "not an all-clear" in result["notes"]
    assert result["llm"] == "LLM: skipped"
    assert steps and steps[0].startswith("Profile: default credential chain")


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
        tools.scan_account(**kwargs)


def test_scan_account_reports_sts_errors_as_tool_errors(monkeypatch):
    stub_sts(monkeypatch, error="ExpiredToken")
    with pytest.raises(tools.ToolError, match="sts:GetCallerIdentity failed: ExpiredToken"):
        tools.scan_account(regions=["eu-west-1"])


def test_cancel_stops_the_scan(monkeypatch):
    stub_sts(monkeypatch)
    with pytest.raises(tools.ScanCancelled):
        tools.scan_account(regions=["eu-west-1"], cancelled=lambda: True)


def test_cancel_mid_scan_stops_before_the_next_analyzer(monkeypatch):
    import sys
    import types

    from aws_sec_agent import analyze
    from aws_sec_agent.analyzer_registry import AnalyzerEntry

    ran: list[str] = []
    module = types.ModuleType("aws_sec_agent.analyzers.fake_analyzer")
    module.analyze = lambda: ran.append("x") or []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(analyze, "BUILT_IN_ANALYZERS", {
        "fake": AnalyzerEntry("regional", "fake_analyzer", "analyze"),
    })
    stub_sts(monkeypatch)
    steps: list[str] = []
    with pytest.raises(tools.ScanCancelled):
        tools.scan_account(
            regions=["eu-west-1", "eu-north-1"], concurrency=1, progress=steps.append,
            cancelled=lambda: len(steps) >= 2,
        )
    # The profile line, then the first analyzer start; the second analyzer never starts.
    assert steps == ["Profile: default credential chain · regions: eu-west-1, eu-north-1",
                     "Analyzer: fake (eu-west-1)"]
    assert ran == ["x"]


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
    assert names == {"scan_account", "list_analyzers"}
    assert all(t.annotations and t.annotations.read_only_hint for t in listed)
