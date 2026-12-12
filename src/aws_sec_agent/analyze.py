"""Scan orchestration: global analyzers once, then regional analyzers region by region."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING

from aws_sec_agent.analyzer_registry import (
    BUILT_IN_ANALYZERS,
    AnalyzerEntry,
    AnalyzerScope,
    error_message,
    run_analyzer,
    run_pool,
)
from aws_sec_agent.aws.scan_scope import with_scan_context
from aws_sec_agent.config import DEFAULT_CONCURRENCY
from aws_sec_agent.models import AnalyzerResult
from aws_sec_agent.suppress import apply, suppressed_arns

if TYPE_CHECKING:
    from aws_sec_agent.aws.context import ScanContext

# Called as each analyzer starts (region None for global ones); the returned function,
# if any, is called when it ends.
OnAnalyzer = Callable[[str, "str | None"], "Callable[[], None] | None"]


def analyze_account(
    ctx: ScanContext,
    *,
    regions: Sequence[str],
    concurrency: int = DEFAULT_CONCURRENCY,
    catalog: Mapping[str, AnalyzerEntry] | None = None,
    on_analyzer: OnAnalyzer | None = None,
) -> list[AnalyzerResult]:
    """Run every analyzer in the catalog (the built-in one unless given).

    Global analyzers run once; regional analyzers then run once per region, one region at a
    time, with at most `concurrency` analyzers in flight.
    """
    entries = BUILT_IN_ANALYZERS if catalog is None else catalog
    limit = max(1, concurrency)

    def run_pass(scope: AnalyzerScope, region: str | None) -> list[AnalyzerResult]:
        ids = [i for i, e in entries.items() if e.scope == scope]

        def task(analyzer_id: str) -> AnalyzerResult:
            done = on_analyzer(analyzer_id, region) if on_analyzer else None
            try:
                return run_analyzer(ctx, analyzer_id, entries[analyzer_id], region)
            finally:
                if done is not None:
                    done()

        return run_pool(ids, limit, task)

    results = run_pass("global", None)
    arns: dict[str, str] = {}
    for region in regions:
        # Switch only between passes: use() closes the previous region's clients, and every
        # task of the previous pass has finished by now.
        ctx.use(region)
        results.extend(run_pass("regional", region))
        if results and any(r.findings for r in results):
            try:
                arns.update(with_scan_context(ctx, suppressed_arns))
            except Exception as error:
                results.append(
                    AnalyzerResult(
                        analyzer="suppress-tags",
                        region=region,
                        ok=False,
                        error=error_message(error),
                    )
                )
    if not arns:
        return results
    return [r.model_copy(update={"findings": apply(r.findings, arns)}) for r in results]
