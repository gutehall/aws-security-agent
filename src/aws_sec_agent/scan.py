"""One scan in process, without console output or files: the pipeline the CLI and the MCP
server share. Nothing here prints; progress goes to the `on_step` callback.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from aws_sec_agent.config import DEFAULT_CONCURRENCY
from aws_sec_agent.models import AnalyzerResult, ReportData

OnStep = Callable[[str], "Callable[[], None] | None"]

# A region name such as eu-west-1 or us-gov-east-1.
REGION_NAME = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]+")

_DENIED = re.compile(r"AccessDenied|not authorized|UnauthorizedOperation", re.IGNORECASE)


@dataclass(frozen=True)
class ScanRequest:
    profile: str | None = None
    # Resolved regions; never empty when the pipeline runs.
    regions: tuple[str, ...] = ()
    concurrency: int = DEFAULT_CONCURRENCY
    use_llm: bool = True


def warnings_from(results: Iterable[AnalyzerResult]) -> list[str]:
    """Failed analyzers become warnings; the other analyzers have already continued."""
    warnings = []
    for r in results:
        if r.ok:
            continue
        where = f"{r.analyzer}{f' in {r.region}' if r.region else ''}"
        prefix = "Access denied for " if r.error and _DENIED.search(r.error) else ""
        warnings.append(f"{prefix}{where}: {r.error}")
    return warnings


@contextmanager
def scan_context(profile: str | None, region: str) -> Iterator[Any]:
    """The ScanContext for one scan; its clients are released on exit, also on error."""
    from aws_sec_agent.aws.context import ScanContext

    ctx = ScanContext(profile=profile, region=region)
    try:
        yield ctx
    finally:
        ctx.destroy()


def caller_account(ctx: Any) -> str:
    """The account id from sts:GetCallerIdentity. Raises on an AWS or credential error."""
    return str(ctx.global_client("sts").get_caller_identity()["Account"])


def run_pipeline(
    ctx: Any, request: ScanRequest, account_id: str, *, on_step: OnStep | None = None
) -> ReportData:
    """The analyzers, the optional model labels, and the report data for one account."""
    from aws_sec_agent.analyze import analyze_account
    from aws_sec_agent.llm import review
    from aws_sec_agent.report import build_report

    regions = list(request.regions)

    def on_analyzer(name: str, region: str | None) -> Callable[[], None] | None:
        return on_step(f"Analyzer: {name} ({region or 'global'})") if on_step else None

    results = analyze_account(
        ctx, regions=regions, concurrency=request.concurrency, on_analyzer=on_analyzer
    )
    labelled, llm = review(
        [f for r in results for f in r.findings], use_llm=request.use_llm, on_call=on_step
    )
    return build_report(
        account_id=account_id,
        profile=request.profile,
        regions=regions,
        results=results,
        warnings=warnings_from(results),
        llm=llm,
        findings=labelled,
    )
