"""Stub sts:GetCallerIdentity on every ScanContext, through botocore's Stubber."""

from __future__ import annotations

from botocore.stub import Stubber

from aws_sec_agent.aws.context import ScanContext

ACCOUNT = "123456789012"


def stub_sts(monkeypatch, *, account: str = ACCOUNT, error: str | None = None) -> list[str]:
    """Each ScanContext's STS client answers GetCallerIdentity once with `account`, or fails
    with the `error` code. Returns the list of regions the stubbed clients were built in."""
    real = ScanContext._create
    built: list[str] = []

    def create(self, service, region):
        client = real(self, service, region)
        if service == "sts":
            stubber = Stubber(client)
            if error:
                stubber.add_client_error("get_caller_identity", error, "denied")
            else:
                stubber.add_response(
                    "get_caller_identity",
                    {"Account": account, "Arn": f"arn:aws:iam::{account}:user/me", "UserId": "U"},
                )
            stubber.activate()
            built.append(region)
        return client

    monkeypatch.setattr(ScanContext, "_create", create)
    return built


__all__ = ["ACCOUNT", "stub_sts"]
