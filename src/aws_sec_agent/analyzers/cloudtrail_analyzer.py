"""CloudTrail (LOG-001..003): a trail records this region, and the trails homed here
validate and encrypt their log files. Regional."""

from __future__ import annotations

from botocore.exceptions import ClientError

from aws_sec_agent.analyzers._shared import error_code, unverified
from aws_sec_agent.aws.scan_scope import regional_client, scan_region
from aws_sec_agent.models import Finding

cloudtrail = regional_client("cloudtrail")

NAME = "cloudtrail"


def analyze_cloudtrail() -> list[Finding]:
    region = scan_region()
    trails = cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])
    findings: list[Finding] = []
    logging = False
    unknown: list[str] = []
    for trail in trails:
        arn = trail.get("TrailARN", trail.get("Name", ""))
        home = trail.get("HomeRegion") == region
        if not home and not trail.get("IsMultiRegionTrail"):
            continue
        try:
            # A trail homed elsewhere (or an organization trail) is read by its ARN.
            logging = logging or bool(cloudtrail.get_trail_status(Name=arn).get("IsLogging"))
        except ClientError as error:
            # An organization or other-region trail may not be readable from this account.
            if home:
                raise
            unknown.append(f"{arn} ({error_code(error) or 'error'})")
        if home:
            findings += _trail(arn, trail)
    if not logging:
        if unknown:
            findings.append(
                unverified(
                    NAME,
                    "LOG-001",
                    ", ".join(unknown),
                    "whether these trails are logging",
                    "Organization or other-region trails could not be read from this account.",
                )
            )
        else:
            findings.append(
                Finding(
                    analyzer=NAME,
                    check_id="LOG-001",
                    title="No CloudTrail trail is logging",
                    severity="high",
                    resource_id=region,
                    detail="No trail homed in this region, and no multi-region trail, is logging.",
                    remediation="Create a multi-region trail with log file validation and KMS "
                    "encryption, or turn logging back on.",
                )
            )
    return findings


def _trail(arn: str, trail: dict) -> list[Finding]:
    out = []
    if not trail.get("LogFileValidationEnabled"):
        out.append(
            Finding(
                analyzer=NAME,
                check_id="LOG-002",
                title="CloudTrail log file validation is off",
                severity="medium",
                resource_id=arn,
                remediation="Enable log file validation so changed or deleted logs can be detected.",
            )
        )
    if not trail.get("KmsKeyId"):
        out.append(
            Finding(
                analyzer=NAME,
                check_id="LOG-003",
                title="CloudTrail logs are not KMS-encrypted",
                severity="low",
                resource_id=arn,
                remediation="Encrypt the trail with a customer-managed KMS key.",
            )
        )
    return out
