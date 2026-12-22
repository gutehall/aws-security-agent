"""Helpers shared by the analyzers. No AWS calls here: handles stay in the module that binds
them, so the read-only scan in tests/aws_calls.py sees every call."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import TypeVar
from urllib.parse import unquote

from aws_sec_agent.analyzer_registry import run_pool
from aws_sec_agent.models import Finding, Severity

T = TypeVar("T")
R = TypeVar("R")

# Findings one analyzer lists per region before it stops and says how many it left out.
MAX_FINDINGS = 500
# Per-resource calls (one per bucket, one per snapshot) one analyzer keeps in flight.
RESOURCE_WORKERS = 8


def per_resource(items: Sequence[T], task: Callable[[T], R]) -> list[R]:
    """`task` over `items`, RESOURCE_WORKERS at a time, results in item order. The task runs
    in the scan's context, so client handles work in it."""
    return run_pool(items, RESOURCE_WORKERS, task)


def error_code(error: BaseException) -> str:
    """The AWS error code of a botocore ClientError, else ""."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        return str((response.get("Error") or {}).get("Code") or "")
    return ""


def truncated(analyzer: str, check_id: str, what: str) -> Finding:
    """An info finding saying the analyzer stopped at MAX_FINDINGS."""
    return Finding(
        analyzer=analyzer,
        check_id=check_id,
        title=f"More {what} than the report lists",
        severity="info",
        resource_id="(truncated)",
        detail=f"Listed the first {MAX_FINDINGS}; the rest were not read.",
        remediation=f"Review the full list of {what} in the AWS console.",
    )


def unverified(analyzer: str, check_id: str, resource_id: str, what: str, error: str) -> Finding:
    """An info finding for one resource whose check failed, so its other checks are unknown."""
    return Finding(
        analyzer=analyzer,
        check_id=check_id,
        title=f"Could not verify {what}",
        severity="info",
        resource_id=resource_id,
        detail=error,
        remediation="Check the permissions behind the profile, then verify this resource by hand.",
    )


def for_service(service: str, findings: list[Finding]) -> list[Finding]:
    """The findings with `service` set."""
    return [f.model_copy(update={"service": service}) for f in findings]


def severity_from_label(label: str | None) -> Severity:
    """CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL as used by Security Hub and Inspector."""
    value = (label or "").lower()
    if value in ("critical", "high", "medium", "low"):
        return value  # type: ignore[return-value]
    return "info"


# Condition keys that tie a wildcard principal to a known account, organization, source or
# network. A statement with one of them is not open to everyone, unless the value is itself a
# wildcard (`*`, `0.0.0.0/0`).
_OPEN_VALUES = frozenset({"*", "0.0.0.0/0", "::/0"})
_SCOPING_KEYS = frozenset(
    {
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:sourceowner",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:sourceip",
        "aws:userid",
        "aws:resourceorgid",
    }
)


# Condition operators that limit access to the values named. Negated operators (StringNotEquals,
# NotIpAddress, ...) exclude callers instead; `...IfExists` and `ForAllValues:` also pass when
# the key is missing, so neither scopes the statement.
_SCOPING_OPERATORS = frozenset(
    {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress"}
)


def policy_document(raw: object) -> dict:
    """A policy as a dict: boto3 decodes most IAM documents, other services return JSON text,
    and some IAM shapes stay URL-encoded."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    text = raw if raw.lstrip().startswith("{") else unquote(raw)
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _statements(document: dict) -> list[dict]:
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict) and s.get("Effect") == "Allow"]


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else [value]


def public_actions(raw: object) -> list[str]:
    """Actions a resource policy allows to anyone: Principal "*" (or AWS "*") with no condition
    that scopes the caller. Empty when the policy is not public."""
    actions: list[str] = []
    for statement in _statements(policy_document(raw)):
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS")
        # Allow with NotPrincipal grants everyone except the named principals.
        if "*" not in _as_list(principal) and "NotPrincipal" not in statement:
            continue
        if _scoped(statement.get("Condition") or {}):
            continue
        actions += [str(a) for a in _as_list(statement.get("Action", "*"))]
    return sorted(set(actions))


def _scoped(condition: dict) -> bool:
    for name, operator in condition.items():
        if not isinstance(operator, dict) or not _scoping_operator(str(name)):
            continue
        for key, value in operator.items():
            values = {str(v) for v in _as_list(value)}
            if key.lower() in _SCOPING_KEYS and not values & _OPEN_VALUES:
                return True
    return False


def _scoping_operator(name: str) -> bool:
    operator = name.lower().removeprefix("foranyvalue:")
    return operator in _SCOPING_OPERATORS


def grants_full_admin(raw: object) -> bool:
    """True when an identity policy allows every action on every resource, unconditioned.
    Allow with NotAction on every resource counts too: it grants all but the listed actions.
    """
    return any(
        (
            {str(a) for a in _as_list(s.get("Action"))} & {"*", "*:*"}
            or ("NotAction" in s and "Action" not in s)
        )
        and "*" in _as_list(s.get("Resource"))
        and not s.get("Condition")
        for s in _statements(policy_document(raw))
    )
