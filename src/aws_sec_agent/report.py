"""The report: built once from the scan, rendered as one self-contained HTML page or JSON.

The HTML is a single file with inline CSS, no scripts and no external loads.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from html import escape

from aws_sec_agent import __version__
from aws_sec_agent.models import SEVERITIES, AnalyzerResult, AnalyzerRun, ReportData


def build_report(
    *,
    account_id: str,
    profile: str | None,
    regions: Sequence[str],
    results: Sequence[AnalyzerResult],
    warnings: Sequence[str],
    llm: str,
    now: datetime | None = None,
) -> ReportData:
    """Findings sorted by severity, then analyzer and resource; counts per severity."""
    findings = sorted(
        (f for r in results for f in r.findings),
        key=lambda f: (SEVERITIES.index(f.severity), f.analyzer, f.resource_id, f.region or ""),
    )
    return ReportData(
        version=__version__,
        generated_at=(now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        account_id=account_id,
        profile=profile,
        regions=list(regions),
        findings=findings,
        by_severity={s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES},
        analyzers=[
            AnalyzerRun(
                analyzer=r.analyzer, region=r.region, ok=r.ok, findings=len(r.findings),
                error=r.error,
            )
            for r in results
        ],
        warnings=list(warnings),
        llm=llm,
    )


def render_json(data: ReportData) -> str:
    return data.model_dump_json(indent=2) + "\n"


_CSS = """
body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#1b1f24}
h1{font-size:1.5rem;margin:0 0 .25rem}h2{font-size:1.15rem;margin:2rem 0 .5rem}
.meta{color:#57606a;margin:0}dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}
dt{color:#57606a}dd{margin:0}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #d0d7de;vertical-align:top}
.sev{font-weight:600;text-transform:uppercase;font-size:.8rem}
.critical{color:#a40e26}.high{color:#bc4c00}.medium{color:#9a6700}.low{color:#0969da}.info{color:#57606a}
.empty{padding:1rem;border:1px dashed #d0d7de;color:#57606a}
"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def render_html(data: ReportData) -> str:
    counts = " · ".join(f"{_e(s)} {n}" for s, n in data.by_severity.items())
    if data.findings:
        rows = "".join(
            f'<tr><td class="sev {_e(f.severity)}">{_e(f.severity)}</td><td>{_e(f.title)}'
            f"<br><small>{_e(f.detail)}</small></td><td>{_e(f.resource_id)}</td>"
            f"<td>{_e(f.region or 'global')}</td><td>{_e(f.analyzer)} / {_e(f.check_id)}</td>"
            f"<td>{_e(f.remediation)}</td></tr>"
            for f in data.findings
        )
        findings = (
            "<table><thead><tr><th>Severity</th><th>Finding</th><th>Resource</th>"
            "<th>Region</th><th>Check</th><th>Remediation</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    elif not data.analyzers:
        findings = (
            '<p class="empty">No findings. No analyzers ran, so nothing was checked: '
            "this is not an all-clear.</p>"
        )
    else:
        findings = '<p class="empty">No findings from the analyzers that ran.</p>'
    warnings = (
        "<h2>Warnings</h2><ul>" + "".join(f"<li>{_e(w)}</li>" for w in data.warnings) + "</ul>"
        if data.warnings
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AWS security report: {_e(data.account_id)}</title>
<style>{_CSS}</style>
</head>
<body>
<h1>AWS security report</h1>
<p class="meta">aws-sec-agent {_e(data.version)} · generated {_e(data.generated_at)}</p>
<dl>
<dt>Account</dt><dd>{_e(data.account_id)}</dd>
<dt>Profile</dt><dd>{_e(data.profile or "default credential chain")}</dd>
<dt>Regions</dt><dd>{_e(", ".join(data.regions))}</dd>
<dt>Analyzers run</dt><dd>{len(data.analyzers)}</dd>
<dt>Findings</dt><dd>{len(data.findings)} ({counts})</dd>
<dt>LLM</dt><dd>{_e(data.llm)}</dd>
</dl>
<h2>Findings</h2>
{findings}
{warnings}
</body>
</html>
"""
