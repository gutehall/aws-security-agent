import os

import pytest


@pytest.fixture(autouse=True)
def one_resource_worker(monkeypatch):
    """Per-resource calls in order: a Stubber answers in the order responses were queued."""
    monkeypatch.setattr("aws_sec_agent.analyzers._shared.RESOURCE_WORKERS", 1)


@pytest.fixture
def aws_env(monkeypatch, tmp_path):
    """Isolate boto3 from the developer's ~/.aws and environment; no metadata endpoint calls.

    Returns a function that writes the shared config and credentials files.
    """
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    config = tmp_path / "config"
    credentials = tmp_path / "credentials"
    config.write_text("")
    credentials.write_text("[default]\naws_access_key_id = chain\naws_secret_access_key = s\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    def write(config_body: str | None = None, credentials_body: str | None = None) -> None:
        if config_body is not None:
            config.write_text(config_body)
        if credentials_body is not None:
            credentials.write_text(credentials_body)

    return write


@pytest.fixture(autouse=True)
def _no_aws_network(monkeypatch):
    """No test reaches AWS: a request that a Stubber did not answer fails loudly."""

    def refuse(self, request):
        raise RuntimeError(f"test tried to reach AWS: {request.url}")

    monkeypatch.setattr("botocore.endpoint.Endpoint._send", refuse)


@pytest.fixture
def no_analyzers(monkeypatch):
    """Run the scan pipeline with an empty analyzer catalog."""
    monkeypatch.setattr("aws_sec_agent.analyze.BUILT_IN_ANALYZERS", {})


@pytest.fixture(autouse=True)
def _no_llm_network(monkeypatch):
    """No test reaches a model server unless it replaces llm._http itself."""

    def refuse(method, url, body, timeout):
        raise ConnectionRefusedError(f"test tried to reach {url}")

    monkeypatch.setattr("aws_sec_agent.llm._http", refuse)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
