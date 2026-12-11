# aws-sec-agent

A local command-line tool that scans one AWS account and writes a self-contained HTML report of security findings. No SaaS, and no access granted to a third party.

- **Local:** runs on your machine with your own AWS profile. Nothing is sent anywhere except AWS, and your own model server if you set one up.
- **Read-only:** calls only Describe, Get, List and BatchGet APIs, and never changes your account.
- **Open source:** MIT licensed.

> **Status: v0.1.0 is the skeleton.** The scan pipeline, report, IAM policy and MCP server work, but no analyzer is registered yet. A scan reads your account id and writes a report with zero findings that says nothing was checked. Zero findings is not an all-clear.

## Install

Needs Python 3.11 or newer. The package is not on PyPI yet; install it from the repository:

```bash
git clone https://github.com/gutehall/aws-security-agent.git
cd aws-security-agent
python -m venv .venv
.venv/bin/pip install -e .
.venv/bin/aws-sec-agent --version
```

Or install the tag without cloning: `pip install "git+https://github.com/gutehall/aws-security-agent@v0.1.0"`.

## Usage

Run a scan with a profile from your shared AWS config (`~/.aws/config`). SSO profiles need `aws sso login --profile prod` first.

```bash
aws-sec-agent --profile prod --regions eu-west-1,eu-north-1 --out report.html --open
aws-sec-agent --profile prod --no-llm --json report.json
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile` | default credential chain | AWS profile, including SSO, assume-role (with an MFA prompt) and `credential_process` profiles. Without it: environment variables, `AWS_PROFILE`, or the instance or container role. |
| `--regions` | profile's `region`, else `eu-west-1` | Comma-separated regions. Regional analyzers run once per region; global analyzers (IAM, for example) run once per scan. |
| `--concurrency` | `4` | Analyzers run at once, max 32. |
| `--out` | `aws-sec-report.html` | HTML report path. |
| `--json <file>` | | Also write the result as JSON. |
| `--open` | | Open the report when the scan finishes. |
| `--no-llm` | | Skip the local model review. |
| `--version`, `--help` | | Print the version or the usage, then exit. |

`LOG_LEVEL` (`info`, `warn`, `error`, `silent`; default `warn`) sets how much logging goes to stderr.

The scan first reads the account id with `sts:GetCallerIdentity`. If that fails (expired SSO session, wrong profile, no credentials), it exits with code 1 and writes no report. A summary goes to stdout: account, analyzers run, findings by severity, and the report paths.

The report is a single HTML file with inline CSS, no scripts and no external loads. It shows the account, profile, regions, findings by severity (critical, high, medium, low, info), and any warnings. An analyzer that fails, for example on a denied call, becomes a warning; the others continue.

### Local model review

An optional self-hosted model (Ollama or an OpenAI-compatible server you run) will label findings. It never changes a finding, its severity or the counts. With no analyzers there is nothing to review, so no model is called yet. Pass `--no-llm` to turn the review off.

## Permissions

Attach [`iam/read-only-policy.json`](iam/read-only-policy.json) to the role or user behind your profile. It lists every action the scan calls, and nothing else; today that is `sts:GetCallerIdentity`. Tests fail if the code and the policy disagree, or if the source calls anything but `describe_*`, `get_*`, `list_*` or `batch_get_*`.

```bash
aws iam create-policy --policy-name aws-sec-agent-read-only \
  --policy-document file://iam/read-only-policy.json
```

## Editors (MCP)

`aws-sec-agent-mcp` is a local stdio MCP server for editors such as Cursor, Kiro, Claude Code and VS Code. Install it with the `mcp` extra, `pip install -e ".[mcp]"`, and point your editor at the `aws-sec-agent-mcp` command. It offers `scan_account` (the same read-only scan, without a report file) and `list_analyzers`. It cannot prompt for an MFA code, so refresh credentials before you use it.

## Limitations

- **One account per run.** The tool never assumes a role on its own. Run it once per account profile.
- **No analyzers yet.** See the status note above.
- **Findings, not remediation.** You decide what to change; the tool never changes anything.

## More

- [docs/product.md](docs/product.md): what this tool is for, and what it leaves to its sibling tools.
- [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
