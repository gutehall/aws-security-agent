# Changelog

## Unreleased

### Added
- Analyzers: `iam` and `s3` (global); `securityhub`, `inspector2`, `guardduty`, `access-analyzer`, `config`, `kms`, `secretsmanager`, `network`, `data` and `compute` (regional). They cover the security-adjacent StackWise rules; `docs/stackwise-parity.md` lists what is covered and why the rest is not.
- `iam/read-only-policy.json` now lists every action the analyzers call, and still nothing else.

### Changed
- The read-only tests reject reads that return data instead of configuration (`secretsmanager:GetSecretValue`, `s3:GetObject`, `lambda:GetFunction`, `ec2:GetPasswordData`, ...). Secrets Manager is allowed for metadata (`ListSecrets`).

## v0.1.0

### Added
- `aws-sec-agent`: a read-only scan of one AWS account that writes a self-contained HTML report (`--out`), and optionally JSON (`--json`). Flags: `--profile`, `--regions`, `--concurrency`, `--open`, `--no-llm`, `--version`.
- The scan reads the account id with `sts:GetCallerIdentity` and runs the built-in analyzers: global ones once, regional ones once per region. No analyzer is registered yet, so the report has no findings and says that nothing was checked.
- `iam/read-only-policy.json`: the IAM policy the scan needs. Tests check that every AWS call is a read and that the policy grants exactly the actions the code calls.
- `aws-sec-agent-mcp`: a stdio MCP server for editors (the `mcp` extra) with `scan_account` and `list_analyzers`.
