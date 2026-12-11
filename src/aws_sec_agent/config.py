"""Scan-wide defaults shared by the CLI, the MCP server, and the analyzer runner."""

from __future__ import annotations

# Analyzers in flight at once when --concurrency is not given.
DEFAULT_CONCURRENCY = 4
# The highest --concurrency the CLI and the MCP server accept.
MAX_CONCURRENCY = 32
