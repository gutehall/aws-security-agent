"""Network exposure and TLS (StackWise NET-002..007, plus NET-012..014): VPC flow logs,
security groups open to the internet, load balancer logging and TLS (Application, Network and
Classic), API Gateway custom domain TLS (REST, HTTP and WebSocket APIs)."""

from __future__ import annotations

from aws_sec_agent.analyzers._shared import for_service
from aws_sec_agent.aws.scan_scope import regional_client
from aws_sec_agent.models import Finding, Severity

ec2 = regional_client("ec2")
elbv2 = regional_client("elbv2")
elb = regional_client("elb")
apigateway = regional_client("apigateway")
apigatewayv2 = regional_client("apigatewayv2")

NAME = "network"
OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"
# Ports where open-to-the-world ingress is high severity: remote admin and data stores.
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    23: "Telnet",
    21: "FTP",
    445: "SMB",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "SQL Server",
    1521: "Oracle",
    6379: "Redis",
    11211: "Memcached",
    27017: "MongoDB",
    9200: "Elasticsearch",
    5601: "Kibana",
    2375: "Docker API",
}
# Sensitive ports by protocol: the list above is TCP; over UDP only memcached (reflection).
_SENSITIVE = {"tcp": SENSITIVE_PORTS, "udp": {11211: "Memcached"}}
_PROTOCOL_NAMES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
OLD_TLS = {"SSLv3", "TLSv1", "TLSv1.1"}


def analyze_network() -> list[Finding]:
    return [
        *for_service("ec2", [*_flow_logs(), *_security_groups()]),
        # Classic Load Balancers share the elasticloadbalancing ARN service, which suppression
        # maps to elbv2: same service here, so their suppress tags apply.
        *for_service("elbv2", [*_load_balancers(), *_classic_load_balancers()]),
        *for_service("apigateway", _api_domains()),
    ]


def _flow_logs() -> list[Finding]:
    logged = {
        log.get("ResourceId")
        for page in ec2.get_paginator("describe_flow_logs").paginate()
        for log in page.get("FlowLogs", [])
        if log.get("FlowLogStatus") == "ACTIVE"
    }
    return [
        Finding(
            analyzer=NAME,
            check_id="NET-002",
            title="VPC has no VPC-level flow log",
            severity="medium",
            resource_id=vpc["VpcId"],
            detail="Flow logs on single subnets or network interfaces are not counted.",
            remediation="Enable VPC Flow Logs on the VPC, to CloudWatch Logs or S3.",
        )
        for page in ec2.get_paginator("describe_vpcs").paginate()
        for vpc in page.get("Vpcs", [])
        if vpc["VpcId"] not in logged
    ]


def _open_ranges(perm: dict) -> list[str]:
    return [r["CidrIp"] for r in perm.get("IpRanges") or [] if r.get("CidrIp") == OPEN_V4] + [
        r["CidrIpv6"] for r in perm.get("Ipv6Ranges") or [] if r.get("CidrIpv6") == OPEN_V6
    ]


def _ports(perm: dict) -> tuple[str, int, int] | None:
    """The protocol and port range a rule opens; None means all traffic: protocol -1, or TCP
    over every port."""
    protocol = str(perm.get("IpProtocol")).lower()
    if protocol == "-1":
        return None
    protocol = _PROTOCOL_NAMES.get(protocol, protocol)
    start, end = int(perm.get("FromPort", 0)), int(perm.get("ToPort", 65535))
    if protocol == "tcp" and start <= 0 and end >= 65535:
        return None
    return protocol, start, end


def _where(perm: dict, span: tuple[str, int, int] | None) -> str:
    if span is None:
        protocol = str(perm.get("IpProtocol")).lower()
        return "all ports" if protocol == "-1" else "all TCP ports"
    protocol, start, end = span
    if protocol not in _SENSITIVE:
        return protocol  # ICMP and other protocols have no ports
    ports = f"port {start}" if start == end else f"ports {start}-{end}"
    return ports if protocol == "tcp" else f"{protocol.upper()} {ports}"


def _security_groups() -> list[Finding]:
    """One finding per group, classified by its worst open rule, so ids stay unique."""
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for group in page.get("SecurityGroups", []):
            group_id = group["GroupId"]
            every_port = False
            exposed: list[str] = []
            rules: list[str] = []
            for perm in group.get("IpPermissions") or []:
                sources = _open_ranges(perm)
                if not sources:
                    continue
                span = _ports(perm)
                every_port = every_port or span is None
                sensitive = SENSITIVE_PORTS if span is None else _SENSITIVE.get(span[0], {})
                exposed += [
                    f"{port} ({label})"
                    for port, label in sensitive.items()
                    if (span is None or span[1] <= port <= span[2])
                    and f"{port} ({label})" not in exposed
                ]
                rules.append(f"{_where(perm, span)} from {', '.join(sources)}")
            if not rules:
                continue
            check, severity, title = _classify(exposed, every_port)
            findings.append(
                Finding(
                    analyzer=NAME,
                    check_id=check,
                    title=title,
                    severity=severity,
                    resource_id=group_id,
                    detail="; ".join(rules)
                    + (f"; includes {', '.join(exposed)}" if exposed else ""),
                    remediation="Limit ingress to known CIDR ranges, or reach admin ports "
                    "through SSM Session Manager or a VPN.",
                )
            )
    return findings


def _classify(exposed: list[str], every_port: bool) -> tuple[str, Severity, str]:
    if every_port:
        return "NET-005", "high", "Security group allows all traffic from the internet"
    if any(e.startswith("22 ") for e in exposed):
        return "NET-003", "high", "Security group allows SSH from the internet"
    if any(e.startswith("3389 ") for e in exposed):
        return "NET-004", "high", "Security group allows RDP from the internet"
    if exposed:
        return "NET-014", "high", "Security group opens a sensitive port to the internet"
    return "NET-005", "medium", "Security group allows ingress from the internet"


def _load_balancers() -> list[Finding]:
    findings = []
    policies: dict[str, set[str]] = {}
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        for lb in page.get("LoadBalancers", []):
            arn = lb["LoadBalancerArn"]
            if lb.get("Type") == "gateway":
                continue
            attributes = {
                a["Key"]: a.get("Value")
                for a in elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn).get(
                    "Attributes", []
                )
            }
            if attributes.get("access_logs.s3.enabled") != "true":
                findings.append(_no_access_logs(arn))
            listeners = [
                listener
                for lpage in elbv2.get_paginator("describe_listeners").paginate(LoadBalancerArn=arn)
                for listener in lpage.get("Listeners", [])
            ]
            internet = lb.get("Scheme") == "internet-facing"
            if (
                internet
                and listeners
                and not any(lst.get("Protocol") in ("HTTPS", "TLS") for lst in listeners)
            ):
                findings.append(
                    _no_tls(arn, [(lst.get("Protocol"), lst.get("Port")) for lst in listeners])
                )
            for listener in listeners:
                name = listener.get("SslPolicy")
                if not name:
                    continue
                if name not in policies:
                    policies[name] = {
                        proto
                        for ppage in elbv2.get_paginator("describe_ssl_policies").paginate(
                            Names=[name]
                        )
                        for policy in ppage.get("SslPolicies", [])
                        for proto in policy.get("SslProtocols", [])
                    }
                old = sorted(policies[name] & OLD_TLS)
                if old:
                    findings.append(
                        Finding(
                            analyzer=NAME,
                            check_id="NET-012",
                            title="Load balancer listener allows TLS older than 1.2",
                            severity="medium",
                            resource_id=listener.get("ListenerArn", arn),
                            detail=f"Policy {name} allows {', '.join(old)}.",
                            remediation="Use a TLS 1.2+ policy such as "
                            "ELBSecurityPolicy-TLS13-1-2-2021-06.",
                        )
                    )
    return findings


def _classic_load_balancers() -> list[Finding]:
    """NET-006 and NET-007 for Classic Load Balancers, which have no ARN: the name is the id."""
    findings = []
    for page in elb.get_paginator("describe_load_balancers").paginate():
        for lb in page.get("LoadBalancerDescriptions", []):
            name = lb["LoadBalancerName"]
            log = (
                elb.describe_load_balancer_attributes(LoadBalancerName=name)
                .get("LoadBalancerAttributes", {})
                .get("AccessLog")
                or {}
            )
            if log.get("Enabled") is not True:
                findings.append(_no_access_logs(name))
            listeners = [d.get("Listener") or {} for d in lb.get("ListenerDescriptions") or []]
            if (
                lb.get("Scheme") == "internet-facing"
                and listeners
                and not any(lst.get("Protocol") in ("HTTPS", "SSL") for lst in listeners)
            ):
                findings.append(
                    _no_tls(
                        name,
                        [(lst.get("Protocol"), lst.get("LoadBalancerPort")) for lst in listeners],
                    )
                )
    return findings


def _no_access_logs(resource_id: str) -> Finding:
    return Finding(
        analyzer=NAME,
        check_id="NET-006",
        title="Load balancer access logging is off",
        severity="low",
        resource_id=resource_id,
        remediation="Enable access logs to an S3 bucket.",
    )


def _no_tls(resource_id: str, listeners: list[tuple[object, object]]) -> Finding:
    return Finding(
        analyzer=NAME,
        check_id="NET-007",
        title="Internet-facing load balancer has no TLS listener",
        severity="medium",
        resource_id=resource_id,
        detail=", ".join(f"{protocol}:{port}" for protocol, port in listeners),
        remediation="Add an HTTPS or TLS listener with an ACM certificate and redirect HTTP to it.",
    )


def _api_domains() -> list[Finding]:
    """NET-013 for custom domains on TLS 1.0. The v1 API lists REST API domains, v2 also HTTP
    and WebSocket API domains; a domain both list is reported once."""
    old: dict[str, None] = {
        domain.get("domainName", ""): None
        for page in apigateway.get_paginator("get_domain_names").paginate()
        for domain in page.get("items", [])
        if domain.get("securityPolicy") == "TLS_1_0"
    }
    for page in apigatewayv2.get_paginator("get_domain_names").paginate():
        for domain in page.get("Items", []):
            configs = domain.get("DomainNameConfigurations") or []
            if any(c.get("SecurityPolicy") == "TLS_1_0" for c in configs):
                old.setdefault(domain.get("DomainName", ""), None)
    return [
        Finding(
            analyzer=NAME,
            check_id="NET-013",
            title="API Gateway custom domain allows TLS 1.0",
            severity="medium",
            resource_id=name,
            detail="Security policy TLS_1_0.",
            remediation="Set the domain's security policy to TLS_1_2.",
        )
        for name in old
    ]
