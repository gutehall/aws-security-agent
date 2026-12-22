# aws-sec-agent

A local command-line tool that scans one AWS account and writes a self-contained HTML report of security findings. No SaaS, and no access granted to a third party.

- **Local:** runs on your machine with your own AWS profile. Nothing is sent anywhere except AWS, and your own model server if you set one up.
- **Read-only:** calls only Describe, Get, List and BatchGet APIs, and never changes your account.
- **Open source:** MIT licensed.

> **Zero findings is not an all-clear.** A finding is only as good as the analyzers and regions that ran. Read the warnings: an analyzer that was denied access checked nothing.

## Install

Needs Python 3.11 or newer. Releases are on [GitHub](https://github.com/gutehall/aws-security-agent/releases/latest) and [PyPI](https://pypi.org/project/aws-sec-agent/).

```bash
pipx install aws-sec-agent                                               # isolated command
pip install "aws-sec-agent==0.1.0"                                       # in a venv
pip install "git+https://github.com/gutehall/aws-security-agent@v0.1.0"  # from the tag, without PyPI
```

## Usage

Run a scan with a profile from your shared AWS config (`~/.aws/config`). SSO profiles need `aws sso login --profile prod` first.

```bash
aws-sec-agent --profile prod --regions eu-west-1,eu-north-1 --out report.html --open
aws-sec-agent --profile prod --no-llm --json report.json
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile` | default credential chain | AWS profile, including SSO, assume-role (with an MFA prompt) and `credential_process` profiles. Without it: environment variables, `AWS_PROFILE`, or the instance or container role. |
| `--regions` | `AWS_REGION`, then `AWS_DEFAULT_REGION`, then the profile's `region`, else `eu-west-1` | Comma-separated regions. Regional analyzers run once per region; global analyzers (IAM, for example) run once per scan. |
| `--concurrency` | `4` | Analyzers run at once, max 32. |
| `--out` | `aws-sec-report.html` | HTML report path. |
| `--json <file>` | | Also write the result as JSON. |
| `--open` | | Open the report when the scan finishes. |
| `--no-llm` | | Skip the local model review. |
| `--version`, `--help` | | Print the version or the usage, then exit. |

`LOG_LEVEL` (`info`, `warn`, `error`, `silent`; default `warn`) sets how much logging goes to stderr.

The scan first reads the account id with `sts:GetCallerIdentity`. If that fails (expired SSO session, wrong profile, no credentials), it exits with code 1 and writes no report. A summary goes to stdout: account, analyzers run, findings by severity, and the report paths.

The report is a single HTML file with inline CSS, no scripts and no external loads, so it opens offline and can be attached as is. It has:

- **Summary:** findings by severity, the number of warnings, **Fix first** (the checks with the highest severity and the most resources), and findings by service.
- **Findings:** one card per finding with resource, region, service, check, detail, the fix, and the model label if any.
- **Coverage:** every analyzer run per region, whether it succeeded, and why not. An analyzer that fails, for example on a denied call, is also listed under warnings; the others continue.
- **Suppressed:** findings on resources you tagged to suppress (below).

### JSON

`--json <file>` writes the same result as the HTML, model labels included. Fields are camelCase (`accountId`, `resourceId`, `checkId`, `bySeverity`, `topFixes`). `schemaVersion` changes when a field is renamed, removed or changes meaning. Each finding has an `id` that stays the same across scans for the same check, resource and region (and, for GuardDuty, Security Hub, Access Analyzer and Inspector findings, the same `sourceId`: that service's own finding id), so two runs can be compared. SARIF and ASFF export are not built yet; the JSON holds what they would need.

### Suppressing a finding

Tag a resource with `aws-sec-agent:suppress`, with the reason as the value (`aws ec2 create-tags --resources i-0abc --tags Key=aws-sec-agent:suppress,Value="bastion, reviewed 2026-12"`). Its findings move to the Suppressed section with that reason and are left out of the counts. Tags are read with the Resource Groups Tagging API in each scanned region; it covers most resources and S3 buckets, but not IAM users and roles. A finding is suppressed when its resource is the tagged ARN, or the ARN's last part for the same service and region. If the tags cannot be read (for example `tag:GetResources` is denied), nothing is suppressed and the report lists a warning.

### Local model review

A self-hosted Ollama can label each finding **confirm**, **false positive** or **unsure**, with a one-line reason. Labels appear in the HTML and the JSON. The model never changes, adds or drops a finding, and never changes a severity or a count; treat a label as a hint.

The review runs when Ollama answers at `OLLAMA_HOST` (default `http://localhost:11434`) and has a model pulled, using `OLLAMA_MODEL` or else the first chat model it lists. Findings are sent only to that host; set `OLLAMA_HOST` to a remote machine only if you trust it with them. A non-local host is logged as a warning and named in the report's LLM line. A local host (`localhost`, `127.0.0.1`, `::1`) is reached directly, never through `HTTP_PROXY`. Up to 100 findings are labelled, highest severity first; suppressed findings are not sent. If no server answers or a call fails, the scan still succeeds and the report's LLM line says what happened. `LLM_TIMEOUT_S` (default 300) limits the whole review; batches not done by then stay unlabelled. Pass `--no-llm` to turn the review off. Finding text comes from your account: the prompt marks it as data, and only labels for known findings are kept.

## Analyzers

Global analyzers run once per scan; regional ones run once per region in `--regions`. Each check has an id in the report (`SEC-002`, `NET-003`, ...). Ids taken over from StackWise keep their numbers; [docs/stackwise-parity.md](docs/stackwise-parity.md) lists which StackWise rules are covered and why the others are not.

| Analyzer | Scope | Checks |
| --- | --- | --- |
| `iam` | global | Inline policies on roles and users, inline policies on users, roles and groups that allow `*` on `*` (or `NotAction` on `*`), `AdministratorAccess` attached to a user, role or group, managed policies attached directly to users, console users without MFA, roles without a permissions boundary. AWS service roles are skipped. At most 500 findings, most severe first. |
| `s3` | global | Account and bucket Block Public Access. |
| `account` | global | Root user without MFA or with access keys (critical), no or weak password policy (CIS: 14 characters, 24 reused), active access keys unused for 90 days or older than 90 days, attached customer-managed policies that allow `*` on `*`. Recent root sign-ins are not checked: that needs the credential report, which only a write can create. |
| `cloudtrail` | regional | No trail logging the region (a multi-region or organization trail counts); log file validation off and no KMS encryption on trails homed in the region. |
| `securityhub` | regional | Active, failed Security Hub findings (critical, high, medium); Security Hub not enabled. |
| `inspector2` | regional | Active critical and high Inspector findings (EC2, ECR images, Lambda); Inspector not enabled. |
| `guardduty` | regional | No detector or a disabled detector (high); GuardDuty findings of severity 7 or more. |
| `access-analyzer` | regional | No account or organization analyzer; active external-access findings with principal and resource. |
| `config` | regional | No recorder or a stopped one; the 20 rules with the most noncompliant resources; the rest are named in one row. |
| `kms` | regional | Automatic rotation off on enabled customer-managed symmetric keys. |
| `secretsmanager` | regional | Secrets without automatic rotation. Reads metadata only, never secret values. |
| `network` | regional | VPCs without a VPC-level flow log, security groups open to `0.0.0.0/0` or `::/0` (all traffic, and sensitive ports such as SSH, RDP and databases, are high), load balancer access logs and internet-facing load balancers without TLS (Classic included), TLS policies older than 1.2, API Gateway domains (REST, HTTP and WebSocket) on TLS 1.0. Sensitive ports count for TCP (and memcached over UDP); a TCP rule over every port is all traffic. |
| `data` | regional | RDS instances and clusters not encrypted or publicly accessible, EFS and ElastiCache not encrypted at rest, ElastiCache not requiring encryption in transit. |
| `ebs` | regional | EBS encryption by default off; unencrypted volumes. |
| `public-resources` | regional | EBS snapshots, RDS and Aurora snapshots and AMIs shared with everyone; SQS queue and Lambda function policies that allow anyone (`Principal: "*"`, or `NotPrincipal`, without a condition on source account, ARN, organization, VPC or IP; a condition whose value is `*` or `0.0.0.0/0` does not count). |
| `compute` | regional | EC2 instances with a public IP or IMDSv1, launch templates allowing IMDSv1, deprecated Lambda runtimes, Lambda environment variable names that look like secrets (names only, never values), public EKS endpoints, EKS versions past standard support. |
| `ecr` | regional | Repositories no scan covers (a registry scan-on-push or continuous rule whose filter matches, or the repository's scan on push under basic scanning), mutable image tags, repository policies that allow anyone. |

Security Hub, Inspector and GuardDuty can return many findings: each analyzer lists at most 500 per region and adds a row saying it stopped.

## Permissions

Attach [`iam/read-only-policy.json`](iam/read-only-policy.json) to the role or user behind your profile. It lists every action the scan calls, and nothing else. Tests fail if the code and the policy disagree, if the source calls anything but `describe_*`, `get_*`, `list_*` or `batch_get_*`, or if it calls a read that returns data instead of configuration (`secretsmanager:GetSecretValue`, `s3:GetObject`, `lambda:GetFunction`, ...). A denied call turns that analyzer into a warning; the others continue.

```bash
aws iam create-policy --policy-name aws-sec-agent-read-only \
  --policy-document file://iam/read-only-policy.json
```

## Editors (MCP)

`aws-sec-agent-mcp` is a local stdio MCP server for editors such as Cursor, Kiro, Claude Code and VS Code. Install it with the `mcp` extra, `pipx install "aws-sec-agent[mcp]"` or `pip install "aws-sec-agent[mcp]"`, and point your editor at the `aws-sec-agent-mcp` command. It offers four read-only tools: `scan_account` (the same scan as the CLI, without a report file; model labels off unless asked), `get_finding` (one finding of the last scan in full), `get_analyzer` and `list_analyzers`. It cannot prompt for an MFA code, so refresh credentials before you use it.

The model in your editor chooses the `profile` argument, so text in its context could ask for a scan of any account your AWS config reaches. Set `AWS_SEC_AGENT_PROFILES` in the server's environment to a comma-separated list (`dev,staging`) to refuse every other profile; the default credential chain stays allowed. Unset, any profile is accepted.

## Limitations

- **One account per run.** The tool never assumes a role on its own. Run it once per account profile.
- **Managed services must be on to report.** Security Hub, Inspector, GuardDuty, Access Analyzer and Config findings come from those services. Where Security Hub, GuardDuty, Access Analyzer or Config is off, the report has a finding saying so; where Inspector is off, its analyzer fails and shows as a warning.
- **Findings, not remediation.** You decide what to change; the tool never changes anything.

## More

- [docs/product.md](docs/product.md): what this tool is for, and what it leaves to its sibling tools.
- [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md) (report security issues privately).

## License

[MIT](LICENSE)
