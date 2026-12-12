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
.venv/bin/ruff format --check src tests scripts
.venv/bin/mypy src
```

Run the CLI: `.venv/bin/aws-sec-agent --profile <p> --regions eu-west-1 --no-llm --out report.html`.

## Scan pipeline

`scan.run_pipeline` is shared by the CLI (`cli._scan`) and the MCP server (`mcp/tools.py`):

1. `aws.context.ScanContext`: the boto3 session and active region. `scan.caller_account` reads the account id with `sts:GetCallerIdentity`; the CLI exits 1 if that fails.
2. `analyze.analyze_account`: global analyzers once, then regional analyzers once per region (`ctx.use(region)` switches only between passes), bounded by `--concurrency`.
   After each regional pass, `suppress.suppressed_arns` reads `aws-sec-agent:suppress` tags; `suppress.apply` marks matching findings.
3. `llm.review`: optional Ollama labels (stdlib `urllib`, no extra dependency). It only adds `Finding.label`; it never changes findings, severities or counts. Tests replace `llm._http`; an autouse fixture refuses any real model call.
4. `report.build_report`, then `render_html` / `render_json`. The HTML stays one file with inline CSS, no scripts, no external loads. JSON is `ReportData` dumped with `by_alias=True` (camelCase); bump `SCHEMA_VERSION` in `models.py` when a field changes meaning.

## Analyzers

The contract is in the docstring of `src/aws_sec_agent/analyzers/__init__.py`. Register analyzers in `BUILT_IN_ANALYZERS` in `analyzer_registry.py`. Analyzers raise on AWS errors; the registry turns the error into a failed result, which becomes a report warning.

## AWS access rules (enforced by tests)

- Only `aws/context.py` imports boto3 or builds clients. Elsewhere, declare module-level handles with `regional_client("svc")` / `global_client("svc")` from `aws.scan_scope`. Do not pass handles to other functions.
- Read-only: call only `describe_*`, `get_*`, `list_*`, `batch_get_*`; pass `get_paginator` a string literal. STS is `get_caller_identity` only. Never mention `put_item` or `assume_role`. Reads that return data rather than configuration are banned (`DATA_READS` in `tests/aws_calls.py`: secret values, S3 objects, Lambda code, EC2 passwords and console output). Never create SSM, DynamoDB, SNS or Athena clients; Secrets Manager is metadata only. Never put a secret value in a finding (Lambda env checks report names). `tests/test_readonly.py` scans the source statically (helper `tests/aws_calls.py`).
- Do not pass client handles to helpers: the static scan only sees calls in the module that binds the handle. Shared helpers without AWS calls live in `analyzers/_shared.py`.
- Every AWS action called must be in `iam/read-only-policy.json`, and the policy grants nothing else. `tests/test_policy.py` checks both directions.
- Tests isolate boto3 from `~/.aws` with the `aws_env` fixture, and an autouse fixture fails any request a Stubber did not answer. Analyzer tests use `tests/analyzer_stubs.py` (botocore Stubber, responses validated against the models); pipeline tests use the `no_analyzers` fixture.

## Releases

See CONTRIBUTING.md. The version lives only in `__version__` in `src/aws_sec_agent/__init__.py`. Never move or force-push tags.
