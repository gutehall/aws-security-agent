"""Run one analyzer against botocore Stubbers: no network, responses checked against the
service models."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

from botocore.stub import Stubber

from aws_sec_agent.aws.context import ScanContext
from aws_sec_agent.aws.scan_scope import with_scan_context
from aws_sec_agent.models import Finding

REGION = "eu-west-1"
ACCOUNT = "123456789012"


@contextmanager
def stubs(
    regional: tuple[str, ...] = (), global_: tuple[str, ...] = ()
) -> Iterator[tuple[ScanContext, dict[str, Stubber]]]:
    """A ScanContext whose named clients are stubbed. Every queued response must be used."""
    ctx = ScanContext(region=REGION)
    stubbers = {s: Stubber(ctx.regional_client(s)) for s in regional}
    stubbers.update({s: Stubber(ctx.global_client(s)) for s in global_})
    for stubber in stubbers.values():
        stubber.activate()
    try:
        yield ctx, stubbers
        for stubber in stubbers.values():
            stubber.assert_no_pending_responses()
    finally:
        for stubber in stubbers.values():
            stubber.deactivate()
        ctx.destroy()


def run(ctx: ScanContext, analyze: Callable[[], list[Finding]]) -> list[Finding]:
    return with_scan_context(ctx, analyze)


def checks(findings: list[Finding]) -> list[tuple[str, str, str]]:
    return [(f.check_id, f.severity, f.resource_id) for f in findings]
