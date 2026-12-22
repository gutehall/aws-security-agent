# Changelog

## Unreleased

### Changed
- JSON `schemaVersion` 2: findings from GuardDuty, Security Hub, Access Analyzer and Inspector carry `sourceId`, the service's own finding id, and it is part of their `id`. Several such findings on one resource no longer share an id, so their ids differ from v0.1.0.
- `--regions` defaults to `AWS_REGION`, then `AWS_DEFAULT_REGION`, then the profile's region, else `eu-west-1`.
- The `--out` and `--json` paths are checked before the scan: a missing parent directory is created, and an unwritable path exits 1 at once.
- `s3` no longer checks bucket default encryption (DAT-002): S3 encrypts every bucket by default since January 2023. The policy drops `s3:GetEncryptionConfiguration`.

### Added
- MCP: `AWS_SEC_AGENT_PROFILES` limits the profiles `scan_account` accepts.
- `iam`: groups are scanned (SEC-020 on group inline policies), and SEC-023 flags AWS-managed `AdministratorAccess` attached to a user or group (high) or a role (medium).
- `network`: Classic Load Balancers get NET-006 and NET-007; API Gateway HTTP and WebSocket API custom domains get NET-013.
- `data`: DAT-027 (medium) when an ElastiCache replication group or cluster does not require encryption in transit.
- `inspector2`: INS-001 (medium) when Inspector is not enabled in the region, read with `inspector2:BatchGetAccountStatus` (added to the policy).

### Fixed
- `--out ""` and `--json ""` are usage errors instead of being ignored.
- A local Ollama is reached without `HTTP_PROXY`; a non-local `OLLAMA_HOST` is logged and named in the LLM line.
- CI runs on Python 3.11 to 3.14 with pinned actions.
- Policies: a negated condition (`StringNotEquals`, `NotIpAddress`), `...IfExists` or `ForAllValues:` no longer counts as scoping a `*` principal, so such policies are reported as public. Allow with `NotAction` on `*` counts as full admin (SEC-020, SEC-022).
- Security groups: sensitive ports count for TCP only (memcached also over UDP), so a UDP rule on port 22 is no longer SSH; a TCP rule over 0-65535 is all traffic (NET-005, high).
- `iam` lists at most 500 findings, most severe first, with an info row for the rest. The per-bucket S3 and per-snapshot RDS calls run 8 at a time.
- The MFA prompt works without `--profile` (an MFA profile from `AWS_PROFILE`, or the MCP server): botocore's own prompt no longer reads stdin.
- An EKS cluster deleted during the scan is skipped instead of failing the `compute` analyzer.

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
