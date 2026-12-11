# aws-sec-agent: product

## Vision

One command gives an engineer an honest picture of the security posture of an AWS account they own, from their own machine, without granting a vendor access. The output is a report they can read, share and act on.

## Who it is for

Engineers and small platform teams who run AWS accounts and want a security check without a SaaS onboarding, a cross-account role, or data leaving the machine.

## Scope

In scope:

- The live state of one AWS account, read through the user's own profile.
- Security findings: identity and access, data exposure, encryption, logging and detection, network exposure.
- A self-contained HTML report, plus JSON for automation, and an MCP server for editors.
- An optional self-hosted model that labels findings. It never changes a finding, its severity, or the counts.

Out of scope:

- **Infrastructure as code.** Reviewing CloudFormation, CDK or Terraform is aws-arch-agent's job.
- **Cost.** Savings and spend are aws-finops-agent's job. This tool reports no prices.
- **Remediation.** The tool never changes the account. Every finding says what to change; the user changes it.
- **Many accounts at once.** One account per run; no role assumption, no organization fan-out.
- **Hosted service.** No server, no telemetry, no account on our side.

## Relationship to other tools

- **aws-finops-agent** is the twin this tool is built from: same CLI shape, read-only rules, IAM policy tests, report style and MCP server. It covers cost; this tool covers security.
- **aws-arch-agent** reviews architecture and IaC. This tool looks at the running account.
- **StackWise** is replaced by this tool for security scanning. StackWise mixed security, cost, reliability and performance rules in one scanner; those concerns now live in the three focused tools above.

## Principles

- **Read-only, provably.** Only Describe, Get, List and BatchGet calls. Tests check every call against `iam/read-only-policy.json`, in both directions.
- **Zero is not clean.** A report says what was not checked: regions not scanned, analyzers that failed, analyzers that do not exist.
- **Local first.** Nothing leaves the machine except AWS API calls, and calls to a model server the user runs.
