"""Security analyzers: one module per analyzer, loaded lazily by the analyzer registry.

Every analyzer lives directly in this package as `<topic>_analyzer.py`, e.g.
`analyzers/iam_analyzer.py`. The registry's catalog (`analyzer_registry.BUILT_IN_ANALYZERS`)
names the module and function each analyzer id imports at run time; a module that is
missing or fails to import gives a failed result for that analyzer, not a crash.

An analyzer is a function with no arguments that returns `list[Finding]`::

    def analyze_iam() -> list[Finding]: ...

Everything is synchronous. Analyzers run on worker threads, each inside a copy of the
caller's `contextvars` context with the scan's `ScanContext` set, so client handles from
`aws_sec_agent.aws.scan_scope` (`regional_client("ec2")`, `global_client("iam")`) and
`scan_region()` resolve to the active scan and region. Do not build boto3 clients or read
AWS_REGION directly. Global analyzers run once; regional analyzers run once per scanned
region. Raise on AWS errors (an access-denied call included): the registry turns the
exception into a failed result with the AWS error message, and the CLI lists it as a
warning while the other analyzers continue.

Calls must be reads (`describe_*`, `get_*`, `list_*`, `batch_get_*`), and every IAM action
they need must be in `iam/read-only-policy.json`; `tests/test_readonly.py` and
`tests/test_policy.py` enforce both.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aws_sec_agent.models import Finding

AnalyzerFunction = Callable[[], "list[Finding]"]
