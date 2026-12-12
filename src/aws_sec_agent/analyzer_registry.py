"""Analyzer registry: which analyzers exist, loading them, and running them.

The analyzer module contract is in the `aws_sec_agent.analyzers` docstring. A scan runs every
analyzer in BUILT_IN_ANALYZERS: global ones once, regional ones once per region.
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
from aws_sec_agent.models import AnalyzerResult, Finding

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


# Analyzer id -> entry, in report order.
BUILT_IN_ANALYZERS: Mapping[str, AnalyzerEntry] = {
    "iam": AnalyzerEntry(
        "global",
        "iam_analyzer",
        "analyze_iam",
        "Inline policies, full-admin inline policies, managed policies attached to users, "
        "console users without MFA, roles without a permissions boundary.",
    ),
    "s3": AnalyzerEntry(
        "global",
        "s3_analyzer",
        "analyze_s3",
        "Account and bucket Block Public Access, bucket default encryption.",
    ),
    "account": AnalyzerEntry(
        "global",
        "account_analyzer",
        "analyze_account",
        "Root MFA and access keys, password policy, unused and old access keys, "
        "customer-managed full-admin policies.",
    ),
    "securityhub": AnalyzerEntry(
        "regional",
        "securityhub_analyzer",
        "analyze_securityhub",
        "Active failed Security Hub findings (critical, high, medium); Hub enabled.",
    ),
    "inspector2": AnalyzerEntry(
        "regional",
        "inspector_analyzer",
        "analyze_inspector",
        "Active critical and high Inspector vulnerability findings.",
    ),
    "guardduty": AnalyzerEntry(
        "regional",
        "guardduty_analyzer",
        "analyze_guardduty",
        "A GuardDuty detector is enabled; its high and critical findings.",
    ),
    "access-analyzer": AnalyzerEntry(
        "regional",
        "access_analyzer_analyzer",
        "analyze_access_analyzer",
        "An IAM Access Analyzer exists; its active external-access findings.",
    ),
    "cloudtrail": AnalyzerEntry(
        "regional",
        "cloudtrail_analyzer",
        "analyze_cloudtrail",
        "A trail logs the region; log file validation and KMS encryption of trails homed here.",
    ),
    "config": AnalyzerEntry(
        "regional",
        "config_analyzer",
        "analyze_config",
        "The Config recorder is on; rules with noncompliant resources.",
    ),
    "kms": AnalyzerEntry(
        "regional",
        "kms_analyzer",
        "analyze_kms",
        "Rotation of enabled customer-managed symmetric keys.",
    ),
    "secretsmanager": AnalyzerEntry(
        "regional",
        "secrets_analyzer",
        "analyze_secrets",
        "Secrets without automatic rotation (metadata only, never values).",
    ),
    "network": AnalyzerEntry(
        "regional",
        "network_analyzer",
        "analyze_network",
        "VPC flow logs, security groups open to the internet, load balancer logging and TLS, "
        "API Gateway domain TLS.",
    ),
    "data": AnalyzerEntry(
        "regional",
        "data_analyzer",
        "analyze_data",
        "RDS encryption and public access, EFS and ElastiCache encryption at rest.",
    ),
    "ebs": AnalyzerEntry(
        "regional",
        "ebs_analyzer",
        "analyze_ebs",
        "EBS encryption by default; unencrypted volumes.",
    ),
    "public-resources": AnalyzerEntry(
        "regional",
        "public_resources_analyzer",
        "analyze_public_resources",
        "Public EBS snapshots, RDS snapshots and AMIs; SQS and Lambda policies open to anyone.",
    ),
    "compute": AnalyzerEntry(
        "regional",
        "compute_analyzer",
        "analyze_compute",
        "Public EC2 instances, IMDSv1, deprecated Lambda runtimes, secret-looking Lambda "
        "variables, EKS public endpoint and version support.",
    ),
    "ecr": AnalyzerEntry(
        "regional",
        "ecr_analyzer",
        "analyze_ecr",
        "Image scanning on push, tag immutability, repository policies open to anyone.",
    ),
}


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
            analyzer=analyzer_id,
            region=region,
            ok=False,
            error=f"Analyzer failed to load: {error_message(error)}",
        )
    try:
        findings = with_scan_context(ctx, analyze)
    except Exception as error:
        logger.error("Analyzer %s failed", analyzer_id, exc_info=error)
        return AnalyzerResult(
            analyzer=analyzer_id,
            region=region,
            ok=False,
            error=error_message(error),
            analysis_time_ms=elapsed(),
        )
    stamped = [_stamp(f, analyzer_id, region) for f in findings]
    return AnalyzerResult(
        analyzer=analyzer_id,
        region=region,
        ok=True,
        findings=stamped,
        analysis_time_ms=elapsed(),
    )


def _stamp(finding: Finding, analyzer_id: str, region: str | None) -> Finding:
    """Fill in what the analyzer left out: the scanned region, and the analyzer id as the
    service."""
    update: dict[str, str] = {}
    if finding.region is None and region is not None:
        update["region"] = region
    if not finding.service:
        update["service"] = analyzer_id
    return finding.model_copy(update=update) if update else finding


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
