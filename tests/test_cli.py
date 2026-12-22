import json

import pytest
from stubs import ACCOUNT, stub_sts

from aws_sec_agent import __version__, cli
from aws_sec_agent.cli import DEFAULT_OUT, UsageError, main, parse_cli

pytestmark = pytest.mark.usefixtures("aws_env", "no_analyzers")


class TestParse:
    def test_defaults(self):
        options = parse_cli([])
        assert options is not None
        assert (options.profile, options.regions, options.out, options.json) == (
            None,
            None,
            DEFAULT_OUT,
            None,
        )
        assert not options.open and not options.no_llm

    def test_flags(self):
        options = parse_cli(
            [
                "--profile",
                " prod ",
                "--regions",
                "eu-west-1, eu-north-1,eu-west-1",
                "--concurrency=8",
                "--out",
                "r.html",
                "--json",
                "r.json",
                "--open",
                "--no-llm",
            ]
        )
        assert options is not None
        assert options.profile == "prod"
        assert options.regions == ["eu-west-1", "eu-north-1"]
        assert options.concurrency == 8
        assert (options.out, options.json, options.open, options.no_llm) == (
            "r.html",
            "r.json",
            True,
            True,
        )

    @pytest.mark.parametrize(
        ("argv", "message"),
        [
            (["--regions", "nowhere"], "--regions: not a region name: nowhere"),
            (["--regions", " , "], "--regions needs at least one region"),
            (["--profile", " "], "--profile needs a name"),
            (["--out", ""], "--out needs a file path"),
            (["--json", " "], "--json needs a file path"),
            (["--concurrency", "0"], "--concurrency must be a positive whole number, got 0"),
            (["--concurrency", "33"], "--concurrency must be at most 32, got 33"),
            (["--days", "7"], "Unknown option '--days'"),
            (["--open=yes"], "Option '--open' does not take an argument"),
            (["scan"], "Unexpected argument 'scan'"),
        ],
    )
    def test_usage_errors(self, argv, message):
        with pytest.raises(UsageError, match=message.split(",")[0].replace("'", ".")):
            parse_cli(argv)

    def test_help_and_version(self, capsys):
        assert main(["-h"]) == 0
        assert capsys.readouterr().out.startswith("Usage: aws-sec-agent")
        assert main(["--version"]) == 0
        assert capsys.readouterr().out == f"{__version__}\n"
        assert main(["--nope"]) == 2
        assert "Unknown option '--nope'" in capsys.readouterr().err


class TestEmptyScan:
    def test_writes_the_html_report_with_the_account(self, monkeypatch, tmp_path, capsys):
        regions = stub_sts(monkeypatch)
        out = tmp_path / "report.html"
        code = main(["--profile", "default", "--regions", "eu-west-1", "--out", str(out)])
        assert code == 0
        assert regions == ["us-east-1"]
        html = out.read_text()
        assert ACCOUNT in html and "No analyzers ran" in html
        stdout = capsys.readouterr().out
        assert f"Account: {ACCOUNT}" in stdout
        assert "Findings: 0" in stdout
        assert "No analyzers ran: nothing was checked." in stdout
        assert f"Report: {out}" in stdout

    def test_json_and_open(self, monkeypatch, tmp_path, capsys):
        stub_sts(monkeypatch)
        opened: list[str] = []
        monkeypatch.setattr(cli, "_open_file", opened.append)
        out, js = tmp_path / "r.html", tmp_path / "r.json"
        code = main(
            [
                "--regions",
                "eu-west-1",
                "--out",
                str(out),
                "--json",
                str(js),
                "--open",
                "--no-llm",
            ]
        )
        assert code == 0
        data = json.loads(js.read_text())
        assert data["accountId"] == ACCOUNT
        assert data["findings"] == [] and data["analyzers"] == []
        assert data["regions"] == ["eu-west-1"]
        assert data["llm"]["line"] == "LLM: skipped (--no-llm)"
        assert opened == [str(out)]
        assert f"JSON: {js}" in capsys.readouterr().out

    def test_default_region_from_the_profile(self, aws_env, monkeypatch, tmp_path):
        aws_env(config_body="[default]\nregion = eu-north-1\n")
        stub_sts(monkeypatch)
        js = tmp_path / "r.json"
        assert main(["--out", str(tmp_path / "r.html"), "--json", str(js)]) == 0
        assert json.loads(js.read_text())["regions"] == ["eu-north-1"]

    def test_sts_failure_exits_1_without_a_report(self, monkeypatch, tmp_path, capsys):
        stub_sts(monkeypatch, error="AccessDenied")
        out = tmp_path / "r.html"
        assert main(["--regions", "eu-west-1", "--out", str(out)]) == 1
        assert "sts:GetCallerIdentity" in capsys.readouterr().err
        assert not out.exists()

    def test_creates_a_missing_report_directory(self, monkeypatch, tmp_path):
        stub_sts(monkeypatch)
        out, js = tmp_path / "new" / "r.html", tmp_path / "other" / "r.json"
        assert main(["--regions", "eu-west-1", "--out", str(out), "--json", str(js)]) == 0
        assert out.exists() and js.exists()


@pytest.mark.parametrize("flag", ["--out", "--json"])
def test_an_unwritable_report_path_exits_1_before_the_scan(monkeypatch, tmp_path, capsys, flag):
    regions = stub_sts(monkeypatch)
    blocker = tmp_path / "file"
    blocker.write_text("")
    argv = ["--regions", "eu-west-1", "--out", str(tmp_path / "r.html")]
    assert main([*argv, flag, str(blocker / "r")]) == 1
    assert "Cannot write the report" in capsys.readouterr().err
    assert regions == []  # no AWS call was made
    assert main(["--regions", "eu-west-1", "--out", str(tmp_path)]) == 1
    assert "is a directory" in capsys.readouterr().err


def test_open_file_never_goes_through_a_shell(monkeypatch):
    calls = []
    monkeypatch.setattr(cli.subprocess, "Popen", lambda cmd, **kw: calls.append((cmd, kw)))
    monkeypatch.setattr(cli.sys, "platform", "linux")
    cli._open_file("/tmp/a & b.html")
    assert calls[0][0] == ["xdg-open", "/tmp/a & b.html"]
    assert "shell" not in calls[0][1]


def test_unknown_profile_exits_1_with_a_message(tmp_path, capsys):
    out = tmp_path / "r.html"
    assert main(["--profile", "nope", "--regions", "eu-west-1", "--out", str(out)]) == 1
    assert "Could not use the AWS profile" in capsys.readouterr().err
    assert not out.exists()


def test_a_failing_pipeline_still_releases_the_context(monkeypatch, tmp_path):
    from aws_sec_agent import scan
    from aws_sec_agent.aws.context import ScanContext

    stub_sts(monkeypatch)
    destroyed: list[bool] = []
    real_destroy = ScanContext.destroy
    monkeypatch.setattr(
        ScanContext, "destroy", lambda self: (destroyed.append(True), real_destroy(self))
    )

    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(scan, "run_pipeline", boom)
    with pytest.raises(RuntimeError, match="boom"):
        main(["--regions", "eu-west-1", "--out", str(tmp_path / "r.html")])
    assert destroyed == [True]
