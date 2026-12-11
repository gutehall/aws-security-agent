# Changelog

## Unreleased

### Breaking Changes
- `--json` output is camelCase (`accountId`, `resourceId`, `checkId`) and has `schemaVersion`. `llm` is now an object (`status`, `line`, `model`, `labelled`).

### Added
- Analyzers: `iam` and `s3` (global); `securityhub`, `inspector2`, `guardduty`, `access-analyzer`, `config`, `kms`, `secretsmanager`, `network`, `data` and `compute` (regional). They cover the security-adjacent StackWise rules; `docs/stackwise-parity.md` lists what is covered and why the rest is not.
- `iam/read-only-policy.json` now lists every action the analyzers call, and still nothing else.
- Finding model: stable `id`, `service`, `source` (`rule`, `securityhub`, `inspector2`, `guardduty`, `access-analyzer`, `config`), `suppressed`, and `label`.
- HTML report: severity counts, Fix first, findings by service, coverage per analyzer and region, finding cards, and a Suppressed section. No script; the Content Security Policy blocks every load.
- Suppression: resources tagged `aws-sec-agent:suppress` keep their findings in a separate section, out of the counts. Adds `tag:GetResources` to the IAM policy.
- Local model labels: Ollama labels findings confirm, false positive or unsure. `--no-llm` skips it; an unreachable model leaves the findings as they are.
- MCP: `get_finding` and `get_analyzer`, next to `scan_account` and `list_analyzers`.
- New analyzers: `account` (root MFA and keys, password policy, stale access keys, full-admin managed policies), `cloudtrail`, `ebs`, `ecr`, and `public-resources` (public snapshots and AMIs, SQS and Lambda policies open to anyone). `iam` also flags full-admin inline policies and policies attached directly to users. The IAM policy gains the reads they need, all describe, get or list.

### Changed
- The read-only tests reject reads that return data instead of configuration (`secretsmanager:GetSecretValue`, `s3:GetObject`, `lambda:GetFunction`, `ec2:GetPasswordData`, ...). Secrets Manager is allowed for metadata (`ListSecrets`).

## v0.1.0

### Added
- `aws-sec-agent`: a read-only scan of one AWS account that writes a self-contained HTML report (`--out`), and optionally JSON (`--json`). Flags: `--profile`, `--regions`, `--concurrency`, `--open`, `--no-llm`, `--version`.
- The scan reads the account id with `sts:GetCallerIdentity` and runs the built-in analyzers: global ones once, regional ones once per region. No analyzer is registered yet, so the report has no findings and says that nothing was checked.
- `iam/read-only-policy.json`: the IAM policy the scan needs. Tests check that every AWS call is a read and that the policy grants exactly the actions the code calls.
- `aws-sec-agent-mcp`: a stdio MCP server for editors (the `mcp` extra) with `scan_account` and `list_analyzers`.
