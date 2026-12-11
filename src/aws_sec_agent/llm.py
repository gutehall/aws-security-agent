"""The optional local-model review of findings.

A model (Ollama or OpenAI-compatible) may later label findings; it never changes a finding,
its severity, or the counts. No analyzer is registered yet, so there is nothing to review
and no model is called: this module only says so in the report's LLM line.
"""

from __future__ import annotations

from collections.abc import Sequence

from aws_sec_agent.models import Finding


def review_line(findings: Sequence[Finding], *, use_llm: bool) -> str:
    """The report's LLM line for this scan."""
    if not use_llm:
        return "LLM: skipped"
    if not findings:
        return "LLM: not called (no findings to review)"
    return "LLM: not called (model review is not built yet)"
