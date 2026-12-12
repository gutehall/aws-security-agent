# Changelog

## v0.1.0

### Added
- `aws-sec-agent`: a read-only scan of one AWS account that writes a self-contained HTML report (`--out`), and optionally JSON (`--json`). Flags: `--profile`, `--regions`, `--concurrency`, `--open`, `--no-llm`, `--version`.
- The scan reads the account id with `sts:GetCallerIdentity`, then runs the built-in analyzers: global ones once, regional ones once per region. An analyzer that fails becomes a report warning; the others continue.
- Analyzers: `iam`, `s3` and `account` (global); `cloudtrail`, `securityhub`, `inspector2`, `guardduty`, `access-analyzer`, `config`, `kms`, `secretsmanager`, `network`, `data`, `ebs`, `public-resources`, `compute` and `ecr` (regional). They cover the security-adjacent StackWise rules plus root credentials, password policy, access keys, full-admin policies, CloudTrail, EBS encryption, ECR and public resources; `docs/stackwise-parity.md` lists what is covered and why the rest is not.
- Finding model: stable `id`, `service`, `source` (`rule`, `securityhub`, `inspector2`, `guardduty`, `access-analyzer`, `config`), `suppressed`, and `label`.
- HTML report: severity counts, Fix first, findings by service, coverage per analyzer and region, finding cards, and a Suppressed section. No script; the Content Security Policy blocks every load.
- JSON report: camelCase fields (`accountId`, `resourceId`, `checkId`) with `schemaVersion`.
- Suppression: resources tagged `aws-sec-agent:suppress` keep their findings in a separate section, out of the counts.
- Local model labels: Ollama labels findings confirm, false positive or unsure. `--no-llm` skips it; an unreachable model leaves the findings as they are.
- `iam/read-only-policy.json`: the IAM policy the scan needs. Tests check that every AWS call is a read, that no call reads data instead of configuration (`secretsmanager:GetSecretValue`, `s3:GetObject`, `lambda:GetFunction`, ...), and that the policy grants exactly the actions the code calls.
- `aws-sec-agent-mcp`: a stdio MCP server for editors (the `mcp` extra) with `scan_account`, `get_finding`, `get_analyzer` and `list_analyzers`.
