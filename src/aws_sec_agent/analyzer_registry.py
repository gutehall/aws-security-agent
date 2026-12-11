"""Analyzer registry: which analyzers exist, loading them, and running them.

The analyzer module contract is in the `aws_sec_agent.analyzers` docstring. The catalog is
empty until the first analyzer lands; a scan then runs no analyzers and reports no findings.
"""

from __future__ import annotations

import contextvars
import importlib
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, TypeVar

from aws_sec_agent.aws.scan_scope import with_scan_context
from aws_sec_agent.models import AnalyzerResult

if TYPE_CHECKING:
    from aws_sec_agent.analyzers import AnalyzerFunction
    from aws_sec_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

AnalyzerScope = Literal["regional", "global"]

ANALYZERS_PACKAGE = "aws_sec_agent.analyzers"

T = TypeVar("T")
R = TypeVar("R")


@dataclass(frozen=True)
class AnalyzerEntry:
    """How to load one analyzer: the module under aws_sec_agent.analyzers and the function."""

    # Regional analyzers run once per scanned region; global analyzers run once.
    scope: AnalyzerScope
    module: str
    function: str
    # One line on what the analyzer checks, for the MCP server's list_analyzers.
    checks: str = ""

    def load(self) -> AnalyzerFunction:
        fn: AnalyzerFunction = getattr(
            importlib.import_module(f"{ANALYZERS_PACKAGE}.{self.module}"), self.function
        )
        return fn


# Analyzer id -> entry. Empty until the first analyzer lands.
BUILT_IN_ANALYZERS: Mapping[str, AnalyzerEntry] = {}


def error_message(error: BaseException) -> str:
    """`Code: message` for an AWS error, else the exception text."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        info = response.get("Error") or {}
        code, message = info.get("Code"), info.get("Message")
        if code or message:
            return ": ".join(str(part) for part in (code, message) if part)
    return str(error) or type(error).__name__


def run_analyzer(
    ctx: ScanContext, analyzer_id: str, entry: AnalyzerEntry, region: str | None
) -> AnalyzerResult:
    """Load and run one analyzer in the context's active region. Never raises: a load or AWS
    error becomes a failed result. Findings without a region get the scanned one."""
    start = time.monotonic()

    def elapsed() -> float:
        return (time.monotonic() - start) * 1000

    try:
        analyze = entry.load()
    except Exception as error:
        logger.warning("Failed to load analyzer %s", analyzer_id, exc_info=error)
        return AnalyzerResult(
            analyzer=analyzer_id, region=region, ok=False,
            error=f"Analyzer failed to load: {error_message(error)}",
        )
    try:
        findings = with_scan_context(ctx, analyze)
    except Exception as error:
        logger.error("Analyzer %s failed", analyzer_id, exc_info=error)
        return AnalyzerResult(
            analyzer=analyzer_id, region=region, ok=False, error=error_message(error),
            analysis_time_ms=elapsed(),
        )
    stamped = [
        f if f.region is not None or region is None else f.model_copy(update={"region": region})
        for f in findings
    ]
    return AnalyzerResult(
        analyzer=analyzer_id, region=region, ok=True, findings=stamped,
        analysis_time_ms=elapsed(),
    )


def run_pool(items: Sequence[T], limit: int, task: Callable[[T], R]) -> list[R]:
    """Run `task` over `items` in order with at most `limit` in flight; results keep item order.

    Each task runs on a worker thread in a copy of the caller's contextvars context, so the
    scan context set by the caller is visible to it. Returns after every task has finished.
    """
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(limit, len(items)))) as pool:
        futures = [pool.submit(contextvars.copy_context().run, task, item) for item in items]
        return [future.result() for future in futures]
