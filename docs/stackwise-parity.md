# StackWise parity

aws-sec-agent replaces StackWise for security scanning. This list maps each security-adjacent StackWise rule to the check that covers it, or says why it is not carried over. Cost, reliability and performance rules belong to aws-finops-agent and aws-arch-agent and are not listed.

## Security (security.yaml)

| StackWise | Status | aws-sec-agent |
| --- | --- | --- |
| SEC-001 IAM role has inline policies | Covered | `iam` SEC-001. AWS service roles are skipped. |
| SEC-002 IAM user has no MFA | Covered | `iam` SEC-002, only for users with a console password: API-only users cannot use an MFA device to sign in. |
| SEC-003 IAM user has inline policies | Covered | `iam` SEC-003 |
| SEC-004 IAM role has no permissions boundary | Covered | `iam` SEC-004 (low). AWS service roles are skipped. The `iam` analyzer lists at most 500 findings, most severe first, so a large account's SEC-004 rows cannot push out the rest. |
| SEC-005 KMS key rotation disabled | Covered | `kms` SEC-005, for enabled customer-managed symmetric keys. AWS-managed keys rotate on their own. |
| SEC-006 KMS key is AWS managed | Deferred | Informational only, and not a weakness: AWS-managed keys are rotated by AWS. |
| SEC-007 Secret has rotation disabled | Covered | `secretsmanager` SEC-007. Secrets owned by another service (RDS, Redshift) are skipped. |
| SEC-008 Secret has no rotation configured | Merged | Same condition as SEC-007 in practice; reported once as SEC-007. |
| SEC-009 GuardDuty detector disabled | Covered | `guardduty` SEC-009 (high), also when no detector exists. |
| SEC-010 GuardDuty has findings | Covered | `guardduty` SEC-010: unarchived findings of severity 7 or more, with their own severity. |
| SEC-011 IAM role could not be verified | Not needed | Roles come from one `GetAccountAuthorizationDetails` call; if it fails, the whole analyzer becomes a warning. |
| SEC-012 IAM user could not be verified | Covered | `iam` SEC-012 (info) when the MFA check for a user fails. |
| SEC-013 KMS rotation could not be verified | Covered | `kms` SEC-013 (info), e.g. when a key policy denies the profile. |
| SEC-014 | Not in StackWise | StackWise defines no SEC-014. |
| SEC-015 | New | `account`: root user has no MFA (critical). |
| SEC-016 | New | `account`: root user has access keys (critical). |
| SEC-017 | New | `account`: no password policy (medium), or one below CIS length and reuse (low). |
| SEC-018 | New | `account`: active access key unused for 90 days. |
| SEC-019 | New | `account`: active access key older than 90 days. |
| SEC-020 | New | `iam`: inline policy on a user, role or group allows `*` on `*`, or `NotAction` on `*`. |
| SEC-021 | New | `iam`: managed policy attached directly to a user. |
| SEC-022 | New | `account`: attached customer-managed policy allows `*` on `*`, or `NotAction` on `*`. |
| SEC-023 | New | `iam`: AWS-managed `AdministratorAccess` attached to a user or group (high) or a role (medium). |

## Logging

| StackWise | Status | aws-sec-agent |
| --- | --- | --- |
| LOG-001 | New | `cloudtrail`: no trail logs the region. |
| LOG-002 | New | `cloudtrail`: log file validation off. |
| LOG-003 | New | `cloudtrail`: trail not encrypted with KMS. |

## Network (network.yaml)

| StackWise | Status | aws-sec-agent |
| --- | --- | --- |
| NET-001 Default VPC in use | Deferred | Hygiene, not exposure: the default VPC's risk is its security groups, which NET-003..005 check. |
| NET-002 VPC has no flow logs | Covered | `network` NET-002, for VPC-level flow logs. Subnet or interface flow logs do not count. |
| NET-003 SSH open to 0.0.0.0/0 | Covered | `network` NET-003, IPv4 and IPv6, port ranges included. Sensitive ports count for TCP only (and memcached over UDP). |
| NET-004 RDP open to 0.0.0.0/0 | Covered | `network` NET-004, as NET-003. |
| NET-005 Unrestricted ingress | Covered | `network` NET-005: high for all-traffic rules (protocol -1, or TCP over 0-65535), medium for open rules without a sensitive port. |
| NET-006 Load balancer access logs off | Covered | `network` NET-006 (low), Application, Network and Classic Load Balancers. |
| NET-007 Load balancer HTTP only | Covered | `network` NET-007, internet-facing load balancers only, Classic included. |
| NET-008 Load balancer deletion protection off | Deferred | Resilience, not security: aws-arch-agent's scope. |
| NET-009 NAT gateway in use | Out of scope | Cost: aws-finops-agent. |
| NET-010 API Gateway throttling | Deferred | Abuse and cost control rather than exposure. |
| NET-011 API Gateway API key | Deferred | API keys identify callers; they are not authentication. |
| NET-012 | New | `network` NET-012: load balancer listener TLS policy allows TLS older than 1.2. |
| NET-013 | New | `network` NET-013: API Gateway custom domain (REST, HTTP or WebSocket API) allows TLS 1.0. |
| NET-014 | New | `network` NET-014: a sensitive port other than SSH and RDP (databases, caches, Docker API ...) is open to the internet. |

## Data (data.yaml)

| StackWise | Status | aws-sec-agent |
| --- | --- | --- |
| DAT-001 S3 versioning off | Deferred | Recovery, not exposure. |
| DAT-002 S3 no default encryption | Dropped | Since January 2023 S3 encrypts every bucket with SSE-S3 by default, so the check cannot fire. |
| DAT-003 S3 public access block off | Covered | `s3` DAT-003: all four settings, and only when the account-level block is not fully on (DAT-020). |
| DAT-004 S3 no lifecycle policy | Out of scope | Cost. |
| DAT-005 RDS single-AZ | Deferred | Resilience. |
| DAT-006 RDS instance not encrypted | Covered | `data` DAT-006. Aurora instances are covered by their cluster. |
| DAT-007 RDS instance public | Covered | `data` DAT-007 |
| DAT-008 RDS deprecated engine | Deferred | Needs engine end-of-life data; planned with the version checks. |
| DAT-009 RDS cluster single-AZ | Deferred | Resilience. |
| DAT-010 RDS cluster not encrypted | Covered | `data` DAT-010 |
| DAT-011 DynamoDB PITR off | Deferred | Recovery, not exposure. |
| DAT-012 DynamoDB no SSE | Dropped | DynamoDB encrypts every table at rest; a missing `SSEDescription` means the AWS-owned key, so the StackWise rule is a false positive. The scan makes no DynamoDB calls. |
| DAT-013 DynamoDB provisioned capacity | Out of scope | Cost. |
| DAT-014 EFS not encrypted | Covered | `data` DAT-014 |
| DAT-015 EFS no lifecycle | Out of scope | Cost. |
| DAT-016 ElastiCache single node | Deferred | Resilience. |
| DAT-017 ElastiCache cluster not encrypted | Covered | `data` DAT-017, for clusters outside a replication group. |
| DAT-018 ElastiCache replication group not encrypted | Covered | `data` DAT-018 |
| DAT-019 S3 could not be verified | Covered | `s3` DAT-019 (info) per failed bucket check. |
| DAT-020 | New | `s3` DAT-020: account-level Block Public Access is not fully on. |
| DAT-021 | New | `ebs`: encryption by default off in the region. |
| DAT-022 | New | `ebs`: volume not encrypted. |
| DAT-023 | New | `public-resources`: EBS snapshot is public. |
| DAT-024 | New | `public-resources`: RDS or Aurora snapshot is public. |
| DAT-025 | New | `public-resources`: AMI is public. |
| DAT-026 | New | `public-resources`: SQS queue policy allows anyone. |
| DAT-027 | New | `data`: ElastiCache replication group or cluster does not require encryption in transit (off, or mode `preferred`). Serverless caches always encrypt, so they are not checked. |

## Compute (compute.yaml)

| StackWise | Status | aws-sec-agent |
| --- | --- | --- |
| CMP-001 EC2 public IP | Covered | `compute` CMP-001, for pending, running and stopped instances. |
| CMP-002, 003, 005, 006, 007, 009, 011, 012, 013, 014, 015, 018 | Out of scope | Performance, cost or resilience. |
| CMP-004 Lambda deprecated runtime | Covered | `compute` CMP-004, with the runtimes deprecated as of 2026-12. |
| CMP-008 EC2 allows IMDSv1 | Covered | `compute` CMP-008. Instances with the metadata endpoint off are skipped. |
| CMP-010 Lambda without VPC | Deferred | Not a weakness on its own; many functions need no VPC. |
| CMP-016 EKS public endpoint | Covered | `compute` CMP-016: medium when open to 0.0.0.0/0, low when limited by CIDR. |
| CMP-017 EKS deprecated version | Covered | `compute` CMP-017, from `eks:DescribeClusterVersions` (standard support) instead of a fixed version. |
| CMP-019 Launch template allows IMDSv1 | Covered | `compute` CMP-019, default version. Options the template leaves unset take the account-level IMDS default for the region. |
| CMP-020 | New | `compute` CMP-020: Lambda environment variable names that look like secrets. Values are never put in the report. |
| CMP-021 | New | `public-resources`: Lambda function policy allows anyone. |
| CMP-022 | New | `ecr`: repository does not scan images on push. |
| CMP-023 | New | `ecr`: image tags are mutable. |
| CMP-024 | New | `ecr`: repository policy allows anyone. |
