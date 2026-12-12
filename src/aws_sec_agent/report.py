"""The report: built once from the scan, rendered as one self-contained HTML page or JSON.

The HTML is a single file with inline CSS, no scripts and no external loads, so it opens
offline and can be mailed or attached as is. Every value from the account is escaped.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from html import escape

from aws_sec_agent import __version__
from aws_sec_agent.models import (
    SEVERITIES,
    AnalyzerResult,
    AnalyzerRun,
    Finding,
    Fix,
    LlmSummary,
    ReportData,
    ServiceCount,
)

TITLE = "AWS security report"
TOP_FIXES = 10


def _rank(f: Finding) -> tuple[int, str, str, str, str]:
    return (SEVERITIES.index(f.severity), f.service, f.check_id, f.resource_id, f.region or "")


def build_report(
    *,
    account_id: str,
    profile: str | None,
    regions: Sequence[str],
    results: Sequence[AnalyzerResult],
    warnings: Sequence[str],
    llm: LlmSummary,
    findings: Sequence[Finding] | None = None,
    now: datetime | None = None,
) -> ReportData:
    """Active findings sorted by severity, suppressed ones apart, and the summaries.

    `findings` defaults to every finding in `results`; pass the labelled list after a model
    review.
    """
    every = list(findings) if findings is not None else [f for r in results for f in r.findings]
    active = sorted((f for f in every if f.suppressed is None), key=_rank)
    suppressed = sorted((f for f in every if f.suppressed is not None), key=_rank)
    return ReportData(
        version=__version__,
        generated_at=(now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        account_id=account_id,
        profile=profile,
        regions=list(regions),
        findings=active,
        suppressed=suppressed,
        by_severity={s: sum(1 for f in active if f.severity == s) for s in SEVERITIES},
        by_service=_by_service(active),
        top_fixes=_top_fixes(active),
        analyzers=[
            AnalyzerRun(
                analyzer=r.analyzer,
                region=r.region,
                ok=r.ok,
                findings=len(r.findings),
                error=r.error,
            )
            for r in results
        ],
        warnings=list(warnings),
        llm=llm,
    )


def _by_service(findings: Sequence[Finding]) -> list[ServiceCount]:
    rows: dict[str, ServiceCount] = {}
    for f in findings:
        row = rows.setdefault(f.service, ServiceCount(service=f.service))
        setattr(row, f.severity, getattr(row, f.severity) + 1)
        row.total += 1
    return sorted(
        rows.values(),
        key=lambda r: (-r.critical, -r.high, -r.medium, -r.low, -r.info, r.service),
    )


def _top_fixes(findings: Sequence[Finding]) -> list[Fix]:
    """The checks to fix first: highest severity, then most resources."""
    counts: Counter[tuple[str, str]] = Counter((f.check_id, f.title) for f in findings)
    first: dict[tuple[str, str], Finding] = {}
    for f in findings:
        first.setdefault((f.check_id, f.title), f)
    keys = sorted(
        counts, key=lambda k: (SEVERITIES.index(first[k].severity), -counts[k], k[0], k[1])
    )
    return [
        Fix(
            check_id=k[0],
            title=k[1],
            severity=first[k].severity,
            resources=counts[k],
            remediation=first[k].remediation,
        )
        for k in keys[:TOP_FIXES]
    ]


def render_json(data: ReportData) -> str:
    """The --json document: camelCase fields, stable order."""
    return data.model_dump_json(indent=2, by_alias=True) + "\n"


_CSS = """  :root { color-scheme: dark;
    --bg: #0d1117; --fg: #e6edf3; --muted: #9198a1; --line: #30363d; --panel: #161b22;
    --critical: #ff5c8a; --high: #f47067; --medium: #e0a040; --low: #6cb6ff; --info: #9198a1;
    --warn: #b083f0; --link: #58a6ff; --ok: #3fb950; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg);
         font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
  main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  h2 { font-size: 16px; margin: 28px 0 8px; }
  a { color: var(--link); text-decoration: none; } a:hover, a:focus-visible { text-decoration: underline; }
  .meta { color: var(--muted); margin: 0 0 20px; display: flex; flex-wrap: wrap; gap: 4px 20px; }
  .meta b { color: var(--fg); font-weight: 600; }
  .muted { color: var(--muted); } .small { font-size: 13px; }
  nav.views { display: flex; flex-wrap: wrap; gap: 4px 16px; border-bottom: 1px solid var(--line); padding-bottom: 8px; margin-bottom: 20px; }
  .counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 12px; }
  .count { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; background: var(--panel); }
  .count .n { font-size: 26px; font-weight: 600; }
  .count .label { color: var(--muted); font-size: 13px; text-transform: capitalize; }
  .count.critical .n { color: var(--critical); } .count.high .n { color: var(--high); }
  .count.medium .n { color: var(--medium); } .count.low .n { color: var(--low); }
  .count.warnings .n { color: var(--warn); }
  .notice { border: 1px solid var(--line); border-left: 4px solid var(--warn); border-radius: 8px;
            padding: 12px 16px; margin: 12px 0 20px; background: var(--panel); }
  .notice ul { margin: 6px 0 0; padding-left: 20px; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .chart { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; margin: 0; }
  .chart h3 { font-size: 13px; margin: 0 0 8px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .fixes { margin: 0; padding-left: 20px; display: grid; gap: 8px; }
  .bar-row { display: grid; grid-template-columns: minmax(80px, 160px) 1fr auto; align-items: center; gap: 4px 12px; margin: 6px 0; font-size: 14px; }
  .track { height: 14px; border-radius: 4px; background: var(--bg); overflow: hidden; display: flex; }
  .seg { display: block; height: 100%; }
  .seg.critical { background: var(--critical); } .seg.high { background: var(--high); }
  .seg.medium { background: var(--medium); } .seg.low { background: var(--low); } .seg.info { background: var(--info); }
  .bar-n { color: var(--muted); font-variant-numeric: tabular-nums; }
  .finding { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
  .finding header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px; }
  .finding h3 { font-size: 15px; margin: 0; }
  .finding p { margin: 6px 0 0; white-space: pre-wrap; overflow-wrap: anywhere; }
  .facts { color: var(--muted); font-size: 13px; margin: 8px 0 0; display: flex; flex-wrap: wrap; gap: 4px 16px; }
  .facts b { color: var(--fg); font-weight: 600; }
  .badge { font-size: 12px; font-weight: 600; padding: 1px 8px; border-radius: 999px; border: 1px solid currentColor; text-transform: capitalize; }
  .badge.critical { color: var(--critical); } .badge.high { color: var(--high); } .badge.medium { color: var(--medium); }
  .badge.low { color: var(--low); } .badge.info { color: var(--info); }
  .verdict { font-size: 13px; color: var(--muted); }
  .verdict.confirm b { color: var(--ok); } .verdict.false_positive b { color: var(--high); } .verdict.unsure b { color: var(--medium); }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; overflow-wrap: anywhere; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; }
  th, td { border-bottom: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  .empty { color: var(--muted); padding: 12px 16px; border: 1px dashed var(--line); border-radius: 8px; }
  @media print { :root { color-scheme: light; --bg: #fff; --fg: #111; --panel: #fff; --line: #ccc; } }"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _badge(severity: str) -> str:
    return f'<span class="badge {_e(severity)}">{_e(severity)}</span>'


def _card(f: Finding) -> str:
    label = ""
    if f.label is not None:
        label = (
            f'<p class="verdict {_e(f.label.verdict)}">Model ({_e(f.label.model)}): '
            f"<b>{_e(f.label.verdict.replace('_', ' '))}</b>"
            + (f" — {_e(f.label.why)}" if f.label.why else "")
            + "</p>"
        )
    detail = f"<p>{_e(f.detail)}</p>" if f.detail else ""
    fix = f"<p><b>Fix:</b> {_e(f.remediation)}</p>" if f.remediation else ""
    reason = (
        f"<span>Suppressed: <b>{_e(f.suppressed)}</b></span>" if f.suppressed is not None else ""
    )
    return (
        f'<article class="finding" id="{_e(f.id)}"><header>{_badge(f.severity)}'
        f"<h3>{_e(f.title)}</h3></header>"
        f'<div class="facts"><span>Resource: <code>{_e(f.resource_id)}</code></span>'
        f"<span>Region: <b>{_e(f.region or 'global')}</b></span>"
        f"<span>Service: <b>{_e(f.service)}</b></span>"
        f"<span>Check: <b>{_e(f.check_id)}</b> ({_e(f.source)})</span>{reason}</div>"
        f"{detail}{fix}{label}</article>"
    )


def _service_bars(data: ReportData) -> str:
    if not data.by_service:
        return '<p class="muted small">No findings.</p>'
    widest = max(r.total for r in data.by_service)
    rows = []
    for r in data.by_service:
        segs = "".join(
            f'<span class="seg {s}" style="width:{100 * getattr(r, s) / widest:.1f}%"></span>'
            for s in SEVERITIES
            if getattr(r, s)
        )
        parts = ", ".join(f"{getattr(r, s)} {s}" for s in SEVERITIES if getattr(r, s))
        rows.append(
            f'<div class="bar-row"><span>{_e(r.service)}</span>'
            f'<span class="track" role="img" aria-label="{_e(parts)}">{segs}</span>'
            f'<span class="bar-n">{r.total}</span></div>'
        )
    return "".join(rows)


def _fixes(data: ReportData) -> str:
    if not data.top_fixes:
        return '<p class="muted small">Nothing to fix.</p>'
    items = "".join(
        f"<li>{_badge(x.severity)} <b>{_e(x.title)}</b> "
        f'<span class="muted small">({_e(x.check_id)}, {x.resources} '
        f"resource{'s' if x.resources != 1 else ''})</span>"
        + (f'<br><span class="small">{_e(x.remediation)}</span>' if x.remediation else "")
        + "</li>"
        for x in data.top_fixes
    )
    return f'<ol class="fixes">{items}</ol>'


def _coverage(data: ReportData) -> str:
    if not data.analyzers:
        return '<p class="empty">No analyzers ran, so nothing was checked.</p>'
    rows = "".join(
        f"<tr><td>{_e(a.analyzer)}</td><td>{_e(a.region or 'global')}</td>"
        f'<td>{"ok" if a.ok else "failed"}</td><td class="num">{a.findings}</td>'
        f'<td class="small">{_e(a.error or "")}</td></tr>'
        for a in data.analyzers
    )
    return (
        "<table><thead><tr><th>Analyzer</th><th>Region</th><th>Result</th>"
        '<th class="num">Findings</th><th>Error</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )


def render_html(data: ReportData) -> str:
    counts = "".join(
        f'<div class="count {s}"><div class="n">{data.by_severity.get(s, 0)}</div>'
        f'<div class="label">{s}</div></div>'
        for s in SEVERITIES
    )
    failed = sum(1 for a in data.analyzers if not a.ok)
    warnings = ""
    if data.warnings:
        items = "".join(f"<li>{_e(w)}</li>" for w in data.warnings)
        warnings = (
            f'<section class="notice" aria-label="Warnings"><b>{len(data.warnings)} '
            f"warning{'s' if len(data.warnings) != 1 else ''}</b>: what failed was not "
            f"checked.<ul>{items}</ul></section>"
        )
    if data.findings:
        findings = "".join(_card(f) for f in data.findings)
    elif not data.analyzers:
        findings = (
            '<p class="empty">No findings. No analyzers ran, so nothing was checked: '
            "this is not an all-clear.</p>"
        )
    else:
        findings = (
            '<p class="empty">No findings from the analyzers that ran. Regions not scanned and '
            "analyzers that failed checked nothing.</p>"
        )
    suppressed = ""
    if data.suppressed:
        suppressed = (
            f'<h2 id="suppressed">Suppressed ({len(data.suppressed)})</h2>'
            '<p class="muted small">Resources tagged <code>aws-sec-agent:suppress</code>. Not '
            "counted above.</p>" + "".join(_card(f) for f in data.suppressed)
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{TITLE}: {_e(data.account_id)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
  <h1>{TITLE}</h1>
  <p class="meta">
    <span>Account: <b>{_e(data.account_id)}</b></span>
    <span>Profile: <b>{_e(data.profile or "default credential chain")}</b></span>
    <span>Regions: <b>{_e(", ".join(data.regions))}</b></span>
    <span>Generated: <b>{_e(data.generated_at)}</b></span>
    <span>aws-sec-agent {_e(data.version)}</span>
    <span>{_e(data.llm.line)}</span>
  </p>
  <nav class="views" aria-label="Sections">
    <a href="#summary">Summary</a><a href="#findings">Findings ({len(data.findings)})</a>
    <a href="#coverage">Coverage ({len(data.analyzers)} runs{f", {failed} failed" if failed else ""})</a>
    {f'<a href="#suppressed">Suppressed ({len(data.suppressed)})</a>' if data.suppressed else ""}
  </nav>

  <section id="summary">
    <h2 class="small muted">Summary</h2>
    <div class="counts">{counts}<div class="count warnings"><div class="n">{len(data.warnings)}</div><div class="label">warnings</div></div></div>
    {warnings}
    <div class="charts">
      <section class="chart"><h3>Fix first</h3>{_fixes(data)}</section>
      <figure class="chart"><h3>Findings by service</h3>{_service_bars(data)}</figure>
    </div>
  </section>

  <section id="findings">
    <h2>Findings</h2>
    {findings}
  </section>

  <section id="coverage">
    <h2>Coverage</h2>
    {_coverage(data)}
  </section>
  {suppressed}
</main>
</body>
</html>
"""
