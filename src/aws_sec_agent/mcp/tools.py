"""What the MCP tools do, without the MCP SDK.

Each tool returns a JSON-ready dict. A problem the model should read raises ToolError, and the
server turns it into an error result: stdout is the JSON-RPC stream, so no traceback goes there.

A scan here is read-only like the CLI's and writes no report file.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from typing import Any

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    CredentialRetrievalError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from aws_sec_agent import scan
from aws_sec_agent.analyzer_registry import BUILT_IN_ANALYZERS
from aws_sec_agent.config import DEFAULT_CONCURRENCY, MAX_CONCURRENCY
from aws_sec_agent.models import Finding, ReportData

Progress = Callable[[str], None]

DEFAULT_LIMIT = 40
MAX_LIMIT = 200

_CREDENTIAL_ERRORS = (
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
    SSOTokenLoadError,
    CredentialRetrievalError,
)
_REFRESH = (
    "Refresh the credentials (for SSO: aws sso login) and try again. The server cannot prompt "
    "for an MFA code."
)


class ScanState:
    """The last finished scan of this server process; get_finding reads it."""

    def __init__(self) -> None:
        self.last: ReportData | None = None
        # One scan at a time.
        self.lock = threading.Lock()


class ToolError(Exception):
    """A problem the model should read as the tool's result."""


class ScanCancelled(BaseException):
    """The client cancelled the call.

    A BaseException, so an analyzer's `except Exception` cannot catch it and carry on."""


# Comma-separated profiles the MCP caller may name. Unset: any profile in the shared config.
PROFILES_ENV = "AWS_SEC_AGENT_PROFILES"


def _allowed_profiles() -> set[str] | None:
    raw = os.environ.get(PROFILES_ENV)
    if raw is None:
        return None
    return {p.strip() for p in raw.split(",") if p.strip()}


def _validate(
    profile: str | None, regions: list[str] | None, concurrency: int, limit: int
) -> tuple[str | None, tuple[str, ...]]:
    """The trimmed profile and the regions (deduplicated, in order), or ToolError."""
    if profile is not None:
        profile = profile.strip()
        if not profile:
            raise ToolError("profile needs a name, or leave it out for the default chain")
        # The caller is a model: text in its context could name any profile the user has.
        allowed = _allowed_profiles()
        if allowed is not None and profile not in allowed:
            raise ToolError(
                f"profile {profile!r} is not in {PROFILES_ENV}; "
                f"allowed: {', '.join(sorted(allowed)) or 'none'}"
            )
    cleaned: tuple[str, ...] = ()
    if regions is not None:
        cleaned = tuple(dict.fromkeys(r.strip() for r in regions if r.strip()))
        if not cleaned:
            raise ToolError("regions needs at least one region, or leave it out")
        for region in cleaned:
            if not scan.REGION_NAME.fullmatch(region):
                raise ToolError(f"regions: not a region name: {region}")
    if not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ToolError(f"concurrency must be 1 to {MAX_CONCURRENCY}, got {concurrency}")
    if not 1 <= limit <= MAX_LIMIT:
        raise ToolError(f"limit must be 1 to {MAX_LIMIT}, got {limit}")
    return profile, cleaned


def _aws_error(error: BaseException, what: str) -> ToolError:
    """A credential or AWS error as a short message without a traceback."""
    if isinstance(error, _CREDENTIAL_ERRORS):
        return ToolError(f"AWS credentials are not usable: {error}. {_REFRESH}")
    if isinstance(error, ClientError):
        code = (error.response.get("Error") or {}).get("Code") or "ClientError"
        return ToolError(f"{what} failed: {code}: {error}")
    return ToolError(f"{what} failed: {type(error).__name__}: {error}")


def scan_account(
    state: ScanState,
    *,
    profile: str | None = None,
    regions: list[str] | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    use_llm: bool = False,
    limit: int = DEFAULT_LIMIT,
    progress: Progress | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run one read-only scan, keep it for get_finding, and return its summary and a short
    finding list. Writes no file."""
    from aws_sec_agent.aws.context import default_regions

    profile, chosen = _validate(profile, regions, concurrency, limit)

    def report(message: str) -> None:
        if cancelled is not None and cancelled():
            raise ScanCancelled
        if progress is not None:
            progress(message)

    try:
        resolved = chosen or tuple(default_regions(profile))
    except BotoCoreError as error:  # a malformed shared config file
        raise _aws_error(error, "AWS config") from None
    request = scan.ScanRequest(
        profile=profile, regions=resolved, concurrency=concurrency, use_llm=use_llm
    )
    report("Waiting for any other scan to finish")
    with state.lock:
        report(f"Profile: {profile or 'default credential chain'} · regions: {', '.join(resolved)}")
        try:
            with scan.scan_context(profile, resolved[0]) as ctx:
                try:
                    account_id = scan.caller_account(ctx)
                except (*_CREDENTIAL_ERRORS, ClientError, BotoCoreError) as error:
                    raise _aws_error(error, "sts:GetCallerIdentity") from None
                data = scan.run_pipeline(ctx, request, account_id, on_step=report)
        except (ProfileNotFound, BotoCoreError) as error:  # raised when the session is built
            raise _aws_error(error, "profile") from None
        except RuntimeError as error:
            if "requires MFA" in str(error):
                raise ToolError(f"{error} {_REFRESH}") from None
            raise
        state.last = data
    return {
        "accountId": data.account_id,
        "regions": data.regions,
        "analyzersRun": len(data.analyzers),
        "analyzersFailed": sum(1 for a in data.analyzers if not a.ok),
        "bySeverity": data.by_severity,
        "topFixes": [x.model_dump(by_alias=True) for x in data.top_fixes],
        "findings": [_short(f) for f in data.findings[:limit]],
        "findingsTotal": len(data.findings),
        "suppressed": len(data.suppressed),
        "warnings": data.warnings,
        "llm": data.llm.line,
        "notes": (
            "No analyzers ran: nothing was checked, so zero findings is not an all-clear."
            if not data.analyzers
            else "Zero findings covers only the analyzers and regions that ran; read warnings "
            "for analyzers that failed. Suppressed findings are not counted."
        ),
    }


def _short(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "severity": f.severity,
        "title": f.title,
        "resourceId": f.resource_id,
        "region": f.region,
        "service": f.service,
        "checkId": f.check_id,
        "verdict": f.label.verdict if f.label else None,
    }


def get_finding(state: ScanState, finding_id: str) -> dict[str, Any]:
    """One finding of the last scan in full, suppressed ones included."""
    if state.last is None:
        raise ToolError("No scan yet in this session: call scan_account first.")
    for f in [*state.last.findings, *state.last.suppressed]:
        if f.id == finding_id:
            return f.model_dump(by_alias=True)
    raise ToolError(f"No finding {finding_id} in the last scan (account {state.last.account_id}).")


def get_analyzer(analyzer_id: str) -> dict[str, Any]:
    """One built-in analyzer: scope, what it checks, and its module."""
    entry = BUILT_IN_ANALYZERS.get(analyzer_id.strip())
    if entry is None:
        known = ", ".join(BUILT_IN_ANALYZERS)
        raise ToolError(f"No analyzer {analyzer_id!r}. Known: {known}")
    return {
        "id": analyzer_id.strip(),
        "scope": entry.scope,
        "checks": entry.checks,
        "module": f"aws_sec_agent.analyzers.{entry.module}.{entry.function}",
    }


def list_analyzers() -> dict[str, Any]:
    """Every built-in analyzer: id, scope, and what it checks."""
    return {
        "analyzers": [
            {"id": analyzer_id, "scope": entry.scope, "checks": entry.checks}
            for analyzer_id, entry in BUILT_IN_ANALYZERS.items()
        ]
    }
