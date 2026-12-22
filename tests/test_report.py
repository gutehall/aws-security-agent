import json
from datetime import datetime, timezone

from aws_sec_agent import __version__
from aws_sec_agent.models import AnalyzerResult, Finding, Label, LlmSummary, ReportData
from aws_sec_agent.report import build_report, render_html, render_json
from aws_sec_agent.scan import warnings_from

NOW = datetime(2026, 12, 11, 9, 0, tzinfo=timezone.utc)
SKIPPED = LlmSummary(status="skipped", line="LLM: skipped (--no-llm)")


def report(results=(), warnings=(), findings=None):
    return build_report(
        account_id="123456789012",
        profile="prod",
        regions=["eu-west-1"],
        results=list(results),
        warnings=list(warnings),
        llm=SKIPPED,
        findings=findings,
        now=NOW,
    )


def finding(severity, resource, check="IAM1", service="iam", **kw):
    return Finding(
        analyzer="iam",
        check_id=check,
        title=f"<b>{check}</b>",
        severity=severity,
        resource_id=resource,
        service=service,
        remediation="Do the thing",
        **kw,
    )


def test_empty_report_names_the_account_and_says_nothing_was_checked():
    data = report()
    assert data.findings == [] and data.analyzers == []
    assert data.by_severity == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    html = render_html(data)
    assert "123456789012" in html
    assert "No analyzers ran, so nothing was checked" in html
    assert "<script" not in html and "http" not in html.split("<body>")[1]
    assert "default-src 'none'" in html


def test_json_is_camel_case_and_round_trips():
    result = AnalyzerResult(
        analyzer="iam",
        ok=True,
        findings=[
            finding("high", "arn:a", label=Label(verdict="confirm", why="real", model="m")),
            finding("low", "arn:b", suppressed="accepted risk"),
        ],
    )
    data = report([result])
    text = render_json(data)
    raw = json.loads(text)
    assert raw["accountId"] == "123456789012"
    assert raw["schemaVersion"] == 2 and raw["version"] == __version__
    assert raw["generatedAt"] == "2026-12-11T09:00:00+00:00"
    assert raw["findings"][0]["resourceId"] == "arn:a"
    assert raw["findings"][0]["label"] == {"verdict": "confirm", "why": "real", "model": "m"}
    assert raw["findings"][0]["id"].startswith("f_")
    assert raw["suppressed"][0]["suppressed"] == "accepted risk"
    assert raw["llm"]["line"] == "LLM: skipped (--no-llm)"
    assert ReportData.model_validate_json(text) == data
    assert render_json(ReportData.model_validate_json(text)) == text


def test_ids_are_stable_and_distinct():
    a, b = finding("high", "arn:a"), finding("high", "arn:a")
    assert a.id == b.id
    assert a.id != finding("high", "arn:a", region="eu-west-1").id


def test_summaries_top_fixes_and_by_service():
    findings = [
        finding("low", "r1", check="L"),
        finding("high", "r2", check="H", service="ec2"),
        finding("high", "r3", check="H", service="ec2"),
        finding("critical", "r4", check="C", service="s3"),
        finding("medium", "r5", check="M", suppressed="ok"),
    ]
    data = report([AnalyzerResult(analyzer="x", ok=True, findings=findings)])
    assert [f.severity for f in data.findings] == ["critical", "high", "high", "low"]
    assert [(x.check_id, x.resources) for x in data.top_fixes] == [("C", 1), ("H", 2), ("L", 1)]
    assert [(s.service, s.total) for s in data.by_service] == [("s3", 1), ("ec2", 2), ("iam", 1)]
    assert data.by_severity["medium"] == 0
    assert [f.resource_id for f in data.suppressed] == ["r5"]
    html = render_html(data)
    assert "<h3>&lt;b&gt;H&lt;/b&gt;</h3>" in html and "<h3><b>H</b></h3>" not in html
    assert "Fix first" in html and "Findings by service" in html and "Suppressed (1)" in html


def test_labels_render_but_never_change_counts():
    labelled = finding("high", "arn:a", label=Label(verdict="false_positive", why="<x>", model="m"))
    data = report([AnalyzerResult(analyzer="iam", ok=True, findings=[labelled])])
    assert data.by_severity["high"] == 1
    html = render_html(data)
    assert "false positive" in html and "&lt;x&gt;" in html


def test_failed_analyzers_become_warnings():
    failed = AnalyzerResult(analyzer="iam", region="eu-west-1", ok=False, error="AccessDenied: no")
    assert warnings_from([failed]) == ["Access denied for iam in eu-west-1: AccessDenied: no"]
    other = AnalyzerResult(analyzer="s3", ok=False, error="boom")
    assert warnings_from([other]) == ["s3: boom"]
    html = render_html(report([failed], warnings_from([failed])))
    assert "1 warning</b>" in html and "No findings from the analyzers that ran" in html
    assert "failed" in html
