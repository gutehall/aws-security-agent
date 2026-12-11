import json
from datetime import datetime, timezone

from aws_sec_agent import __version__
from aws_sec_agent.models import AnalyzerResult, Finding
from aws_sec_agent.report import build_report, render_html, render_json
from aws_sec_agent.scan import warnings_from

NOW = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)


def report(results=(), warnings=()):
    return build_report(
        account_id="123456789012", profile="prod", regions=["eu-west-1"], results=list(results),
        warnings=list(warnings), llm="LLM: skipped", now=NOW,
    )


def finding(severity, resource):
    return Finding(
        analyzer="iam", check_id="IAM1", title="<b>t</b>", severity=severity,
        resource_id=resource,
    )


def test_empty_report_names_the_account_and_says_nothing_was_checked():
    data = report()
    assert data.findings == [] and data.analyzers == []
    assert data.by_severity == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    html = render_html(data)
    assert "123456789012" in html
    assert "No analyzers ran, so nothing was checked" in html
    assert "<script" not in html and "http" not in html.split("<body>")[1]


def test_json_round_trips_the_report():
    data = json.loads(render_json(report()))
    assert data["account_id"] == "123456789012"
    assert data["version"] == __version__
    assert data["generated_at"] == "2026-12-11T09:00:00+00:00"
    assert data["findings"] == []
    assert data["llm"] == "LLM: skipped"


def test_findings_sorted_by_severity_and_escaped():
    result = AnalyzerResult(
        analyzer="iam", ok=True, findings=[finding("low", "b"), finding("critical", "a")]
    )
    data = report([result])
    assert [f.severity for f in data.findings] == ["critical", "low"]
    assert data.by_severity["critical"] == 1
    html = render_html(data)
    assert "&lt;b&gt;t&lt;/b&gt;" in html and "<b>t</b>" not in html


def test_failed_analyzers_become_warnings():
    failed = AnalyzerResult(analyzer="iam", region="eu-west-1", ok=False, error="AccessDenied: no")
    assert warnings_from([failed]) == ["Access denied for iam in eu-west-1: AccessDenied: no"]
    other = AnalyzerResult(analyzer="s3", ok=False, error="boom")
    assert warnings_from([other]) == ["s3: boom"]
    html = render_html(report([failed], warnings_from([failed])))
    assert "Warnings" in html and "No findings from the analyzers that ran" in html
