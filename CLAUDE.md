# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

`aws-sec-agent`: a local, read-only Python CLI that scans one AWS account (via the user's own profile) and writes a self-contained HTML report of security findings. It is the security twin of aws-finops-agent and shares its shape. Scope and boundaries are in `docs/product.md`.

## Commands

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src
```

Run the CLI: `.venv/bin/aws-sec-agent --profile <p> --regions eu-west-1 --no-llm --out report.html`.

## Scan pipeline

`scan.run_pipeline` is shared by the CLI (`cli._scan`) and the MCP server (`mcp/tools.py`):

1. `aws.context.ScanContext`: the boto3 session and active region. `scan.caller_account` reads the account id with `sts:GetCallerIdentity`; the CLI exits 1 if that fails.
2. `analyze.analyze_account`: global analyzers once, then regional analyzers once per region (`ctx.use(region)` switches only between passes), bounded by `--concurrency`.
3. `llm.review_line`: the report's LLM line. No model is called yet.
4. `report.build_report`, then `render_html` / `render_json`. The HTML stays one file with inline CSS, no scripts, no external loads.

## Analyzers

The contract is in the docstring of `src/aws_sec_agent/analyzers/__init__.py`. Register analyzers in `BUILT_IN_ANALYZERS` in `analyzer_registry.py`. Analyzers raise on AWS errors; the registry turns the error into a failed result, which becomes a report warning.

## AWS access rules (enforced by tests)

- Only `aws/context.py` imports boto3 or builds clients. Elsewhere, declare module-level handles with `regional_client("svc")` / `global_client("svc")` from `aws.scan_scope`. Do not pass handles to other functions.
- Read-only: call only `describe_*`, `get_*`, `list_*`, `batch_get_*`; pass `get_paginator` a string literal. STS is `get_caller_identity` only. Never mention `put_item` or `assume_role`. `tests/test_readonly.py` scans the source statically (helper `tests/aws_calls.py`).
- Every AWS action called must be in `iam/read-only-policy.json`, and the policy grants nothing else. `tests/test_policy.py` checks both directions.
- Tests isolate boto3 from `~/.aws` with the `aws_env` fixture in `tests/conftest.py`; `tests/stubs.py` stubs STS.

## Releases

See CONTRIBUTING.md. The version lives only in `__version__` in `src/aws_sec_agent/__init__.py`. Never move or force-push tags.
