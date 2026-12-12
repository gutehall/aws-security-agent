"""Network exposure and TLS analyzer (StackWise NET-*)."""

import pytest
from analyzer_stubs import ACCOUNT, REGION, checks, run, stubs

from aws_sec_agent.analyzers.network_analyzer import analyze_network

pytestmark = pytest.mark.usefixtures("aws_env")
LB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/web/1"


def sg(group_id, *perms):
    return {
        "GroupId": group_id,
        "GroupName": group_id,
        "OwnerId": ACCOUNT,
        "Description": "d",
        "IpPermissions": list(perms),
    }


def perm(proto="tcp", start=None, end=None, v4=(), v6=()):
    out = {
        "IpProtocol": proto,
        "IpRanges": [{"CidrIp": c} for c in v4],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in v6],
    }
    if start is not None:
        out.update(FromPort=start, ToPort=end if end is not None else start)
    return out


def test_network_hits_and_misses():
    with stubs(("ec2", "elbv2", "apigateway")) as (ctx, s):
        ec2, elb, api = s["ec2"], s["elbv2"], s["apigateway"]
        ec2.add_response(
            "describe_flow_logs",
            {"FlowLogs": [{"ResourceId": "vpc-logged", "FlowLogStatus": "ACTIVE"}]},
        )
        ec2.add_response(
            "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-logged"}, {"VpcId": "vpc-dark"}]}
        )
        ec2.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    sg("sg-ssh", perm(start=22, v4=["0.0.0.0/0"])),
                    sg("sg-rdp6", perm(start=3389, v6=["::/0"])),
                    sg("sg-db", perm(start=5000, end=6000, v4=["0.0.0.0/0"])),
                    sg("sg-all", perm(proto="-1", v4=["0.0.0.0/0"])),
                    sg("sg-web", perm(start=443, v4=["0.0.0.0/0"])),
                    sg("sg-private", perm(start=22, v4=["10.0.0.0/8"])),
                    sg(
                        "sg-mixed",
                        perm(start=443, v4=["0.0.0.0/0"]),
                        perm(start=22, v6=["::/0"]),
                        perm(start=22, end=23, v4=["0.0.0.0/0"]),
                    ),
                ]
            },
        )
        elb.add_response(
            "describe_load_balancers",
            {
                "LoadBalancers": [
                    {"LoadBalancerArn": LB, "Type": "application", "Scheme": "internet-facing"}
                ]
            },
        )
        elb.add_response(
            "describe_load_balancer_attributes",
            {"Attributes": [{"Key": "access_logs.s3.enabled", "Value": "false"}]},
        )
        elb.add_response(
            "describe_listeners",
            {"Listeners": [{"ListenerArn": "arn:l80", "Protocol": "HTTP", "Port": 80}]},
        )
        api.add_response(
            "get_domain_names",
            {
                "items": [
                    {"domainName": "old.example.com", "securityPolicy": "TLS_1_0"},
                    {"domainName": "new.example.com", "securityPolicy": "TLS_1_2"},
                ]
            },
        )
        found = run(ctx, analyze_network)
    assert checks(found) == [
        ("NET-002", "medium", "vpc-dark"),
        ("NET-003", "high", "sg-ssh"),
        ("NET-004", "high", "sg-rdp6"),
        ("NET-014", "high", "sg-db"),
        ("NET-005", "high", "sg-all"),
        ("NET-005", "medium", "sg-web"),
        ("NET-003", "high", "sg-mixed"),
        ("NET-006", "low", LB),
        ("NET-007", "medium", LB),
        ("NET-013", "medium", "old.example.com"),
    ]
    assert "5432 (PostgreSQL)" in found[3].detail and "ports 5000-6000" in found[3].detail
    assert found[4].detail.startswith("all ports from 0.0.0.0/0")
    # One finding per group: every open rule in the detail, each sensitive port once.
    assert found[6].detail == (
        "port 443 from 0.0.0.0/0; port 22 from ::/0; ports 22-23 from 0.0.0.0/0; "
        "includes 22 (SSH), 23 (Telnet)"
    )
    assert len({f.id for f in found}) == len(found)


def test_old_tls_policy_is_flagged_once_per_listener_and_looked_up_once():
    listeners = [
        {
            "ListenerArn": f"arn:l{n}",
            "Protocol": "HTTPS",
            "Port": 443,
            "SslPolicy": "ELBSecurityPolicy-2016-08",
        }
        for n in (1, 2)
    ]
    with stubs(("ec2", "elbv2", "apigateway")) as (ctx, s):
        s["ec2"].add_response("describe_flow_logs", {"FlowLogs": []})
        s["ec2"].add_response("describe_vpcs", {"Vpcs": []})
        s["ec2"].add_response("describe_security_groups", {"SecurityGroups": []})
        s["elbv2"].add_response(
            "describe_load_balancers",
            {
                "LoadBalancers": [
                    {"LoadBalancerArn": LB, "Type": "application", "Scheme": "internet-facing"}
                ]
            },
        )
        s["elbv2"].add_response(
            "describe_load_balancer_attributes",
            {"Attributes": [{"Key": "access_logs.s3.enabled", "Value": "true"}]},
        )
        s["elbv2"].add_response("describe_listeners", {"Listeners": listeners})
        s["elbv2"].add_response(
            "describe_ssl_policies",
            {
                "SslPolicies": [
                    {
                        "Name": "ELBSecurityPolicy-2016-08",
                        "SslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"],
                    }
                ]
            },
            {"Names": ["ELBSecurityPolicy-2016-08"]},
        )
        s["apigateway"].add_response("get_domain_names", {"items": []})
        found = run(ctx, analyze_network)
    assert checks(found) == [("NET-012", "medium", "arn:l1"), ("NET-012", "medium", "arn:l2")]
    assert found[0].detail == "Policy ELBSecurityPolicy-2016-08 allows TLSv1, TLSv1.1."
