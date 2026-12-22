"""aws-sec-agent: a read-only security scan of one AWS account, written as a self-contained HTML page.

Flags are parsed first; only then is the scan context built with the profile and regions.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from aws_sec_agent import __version__
from aws_sec_agent.config import DEFAULT_CONCURRENCY, MAX_CONCURRENCY
from aws_sec_agent.models import ReportData
from aws_sec_agent.progress import Progress
from aws_sec_agent.scan import REGION_NAME

DEFAULT_OUT = "aws-sec-report.html"
_MAX_SAFE_INTEGER = 2**53 - 1

USAGE = f"""Usage: aws-sec-agent [options]

Scan one AWS account read-only and write a self-contained HTML security report.

Options:
  --profile <name>        AWS profile from the shared config (default: the default credential chain)
  --regions <a,b,...>     Regions to scan (default: AWS_REGION, AWS_DEFAULT_REGION, the
                          profile's region, else eu-west-1)
  --concurrency <n>       Analyzers in flight at once (default: {DEFAULT_CONCURRENCY})
  --out <file>            HTML report path (default: {DEFAULT_OUT})
  --json <file>           Also write the result as JSON
  --open                  Open the HTML report when done
  --no-llm                Skip the local model review
  --version               Print the version and exit
  -h, --help              Show this help

Environment:
  LOG_LEVEL               info, warn, error or silent (default: warn)
  OLLAMA_HOST             Ollama for the model review (default: http://localhost:11434)
  OLLAMA_MODEL            Model to use (default: the first chat model Ollama has pulled)
  LLM_TIMEOUT_S           Seconds the whole model review may take (default: 300)
"""


class UsageError(Exception):
    """A flag the CLI cannot use. The message is shown above the usage text."""


@dataclass(frozen=True)
class CliOptions:
    profile: str | None = None
    regions: list[str] | None = None
    concurrency: int = DEFAULT_CONCURRENCY
    out: str = DEFAULT_OUT
    json: str | None = None
    open: bool = False
    no_llm: bool = False
    version: bool = False


# ---------------------------------------------------------------- flag parsing

# name -> (type, short)
_OPTIONS: dict[str, tuple[str, str | None]] = {
    "profile": ("string", None),
    "regions": ("string", None),
    "concurrency": ("string", None),
    "out": ("string", None),
    "json": ("string", None),
    "open": ("boolean", None),
    "no-llm": ("boolean", None),
    "version": ("boolean", None),
    "help": ("boolean", "h"),
}

# String.prototype.trim: WhiteSpace and LineTerminator code points.
_JS_WHITESPACE = "\t\n\v\f\r                  　﻿"


def _trim(value: str) -> str:
    return value.strip(_JS_WHITESPACE)


@dataclass
class _Token:
    name: str
    raw_name: str
    value: str | None
    inline_value: bool


def _long_for_short(short: str) -> str:
    for name, (_, s) in _OPTIONS.items():
        if s == short:
            return name
    return short


def _type_of(name: str) -> str | None:
    spec = _OPTIONS.get(name)
    return spec[0] if spec else None


def _parse_args(argv: Sequence[str]) -> dict[str, str | bool]:
    """Strict flag parsing with the rules and messages of Node's util.parseArgs."""
    tokens: list[_Token | str] = []
    remaining = list(argv)
    while remaining:
        arg = remaining.pop(0)
        next_arg = remaining[0] if remaining else None
        if arg == "--":
            tokens.extend(remaining)
            break
        if len(arg) == 2 and arg[0] == "-" and arg[1] != "-":
            name = _long_for_short(arg[1])
            value = None
            if _type_of(name) == "string" and next_arg is not None:
                value = remaining.pop(0)
            tokens.append(_Token(name, arg, value, False))
            continue
        if len(arg) > 2 and arg[0] == "-" and arg[1] != "-":
            if _type_of(_long_for_short(arg[1])) != "string":
                expanded: list[str] = []
                for index in range(1, len(arg)):
                    name = _long_for_short(arg[index])
                    if _type_of(name) != "string" or index == len(arg) - 1:
                        expanded.append(f"-{arg[index]}")
                    else:
                        expanded.extend([f"-{arg[index]}", arg[index + 1 :]])
                        break
                remaining[0:0] = expanded
                continue
            # -fVALUE for a string short option: none is defined, so this is unreachable.
            name = _long_for_short(arg[1])
            tokens.append(_Token(name, arg[:2], arg[2:], True))
            continue
        if len(arg) > 2 and arg.startswith("--"):
            if "=" not in arg[3:]:
                name = arg[2:]
                value = None
                if _type_of(name) == "string" and next_arg is not None:
                    value = remaining.pop(0)
                tokens.append(_Token(name, arg, value, False))
            else:
                equals = arg.index("=", 3)
                name = arg[2:equals]
                tokens.append(_Token(name, f"--{name}", arg[equals + 1 :], True))
            continue
        tokens.append(arg)

    values: dict[str, str | bool] = {}
    for token in tokens:
        if isinstance(token, str):
            raise UsageError(
                f"Unexpected argument '{token}'. This command does not take positional arguments"
            )
        if token.name not in _OPTIONS:
            raise UsageError(f"Unknown option '{token.raw_name}'")
        kind, short = _OPTIONS[token.name]
        short_and_long = f"{f'-{short}, ' if short else ''}--{token.name}"
        if kind == "string" and token.value is None:
            raise UsageError(f"Option '{short_and_long} <value>' argument missing")
        if kind == "boolean" and token.value is not None:
            raise UsageError(f"Option '{short_and_long}' does not take an argument")
        value = token.value
        if not token.inline_value and value is not None and len(value) > 1 and value[0] == "-":
            example = (
                f"'{token.raw_name}=-XYZ'"
                if token.raw_name.startswith("--")
                else f"'--{token.name}=-XYZ' or '{token.raw_name}-XYZ'"
            )
            raise UsageError(
                f"Option '{token.raw_name}' argument is ambiguous.\n"
                f"Did you forget to specify the option argument for '{token.raw_name}'?\n"
                f"To specify an option argument starting with a dash use {example}."
            )
        values[token.name] = True if kind == "boolean" else (value or "")
    return values


def _str_value(values: dict[str, str | bool], name: str) -> str | None:
    value = values.get(name)
    return value if isinstance(value, str) else None


def parse_cli(argv: Sequence[str]) -> CliOptions | None:
    """Parse flags. Raises UsageError on anything it cannot use; returns None for --help.

    --version returns options with only `version` set; --help wins over it.
    """
    values = _parse_args(argv)
    if values.get("help") is True:
        return None
    if values.get("version") is True:
        return CliOptions(version=True)

    raw_regions = _str_value(values, "regions")
    regions = None
    if raw_regions is not None:
        regions = [r for r in (_trim(part) for part in raw_regions.split(",")) if r]
        if not regions:
            raise UsageError("--regions needs at least one region")
    for region in regions or []:
        if not REGION_NAME.fullmatch(region):
            raise UsageError(f"--regions: not a region name: {region}")
    raw_profile = _str_value(values, "profile")
    profile = _trim(raw_profile) if raw_profile is not None else None
    if raw_profile is not None and not profile:
        raise UsageError("--profile needs a name")

    concurrency = _positive_int(
        "--concurrency", _str_value(values, "concurrency"), DEFAULT_CONCURRENCY, MAX_CONCURRENCY
    )
    out = _path_value(values, "out") or DEFAULT_OUT
    json_path = _path_value(values, "json")
    return CliOptions(
        profile=profile,
        regions=list(dict.fromkeys(regions)) if regions is not None else None,
        concurrency=concurrency,
        out=out,
        json=json_path,
        open=values.get("open") is True,
        no_llm=values.get("no-llm") is True,
    )


def _path_value(values: dict[str, str | bool], name: str) -> str | None:
    """The trimmed path given for --name, None when the flag is absent. An empty value is a
    usage error, as for --profile and --regions."""
    raw = _str_value(values, name)
    if raw is None:
        return None
    path = _trim(raw)
    if not path:
        raise UsageError(f"--{name} needs a file path")
    return path


def _positive_int(flag: str, raw: str | None, fallback: int, max_: int = _MAX_SAFE_INTEGER) -> int:
    if raw is None:
        return fallback
    trimmed = _trim(raw)
    # Past 16 digits the value is not a safe integer; checking first keeps int() bounded.
    digits = trimmed.lstrip("0") if re.fullmatch(r"[0-9]+", trimmed) else ""
    n = int(digits) if 0 < len(digits) <= 16 else 0
    if n < 1 or n > _MAX_SAFE_INTEGER:
        raise UsageError(f"{flag} must be a positive whole number, got {raw}")
    if n > max_:
        raise UsageError(f"{flag} must be at most {max_}, got {raw}")
    return n


# ---------------------------------------------------------------- summary


def format_summary(data: ReportData, html_path: str, json_path: str | None = None) -> list[str]:
    """The closing summary: account, analyzers, findings by severity, LLM line, and paths."""
    counts = ", ".join(f"{n} {s}" for s, n in data.by_severity.items() if n)
    failed = sum(1 for a in data.analyzers if not a.ok)
    lines = [
        "",
        f"Account: {data.account_id}",
        f"Analyzers run: {len(data.analyzers)}{f' ({failed} failed)' if failed else ''}",
        f"Findings: {len(data.findings)}{f' ({counts})' if counts else ''}",
    ]
    if not data.analyzers:
        lines.append("No analyzers ran: nothing was checked.")
    lines.append(data.llm.line)
    if data.suppressed:
        lines.append(f"Suppressed by tag: {len(data.suppressed)}")
    if data.warnings:
        lines.append(f"Warnings: {len(data.warnings)} (listed in the report)")
    lines.append(f"Report: {html_path}")
    if json_path:
        lines.append(f"JSON: {json_path}")
    return lines


# ---------------------------------------------------------------- logging

# LOG_LEVEL values; anything else means warn. "silent" is above every level.
_LOG_LEVELS = {
    "info": logging.INFO,
    "warn": logging.WARNING,
    "error": logging.ERROR,
    "silent": logging.CRITICAL + 10,
}


def _level_name(levelno: int) -> str:
    if levelno >= logging.ERROR:
        return "error"
    if levelno >= logging.WARNING:
        return "warn"
    return "info"


class _LogFormatter(logging.Formatter):
    """`[level] message`, then ` Name: message` for an attached exception (no traceback)."""

    def format(self, record: logging.LogRecord) -> str:
        text = f"[{_level_name(record.levelno)}] {record.getMessage()}"
        error = record.exc_info[1] if record.exc_info else None
        if error is not None:
            text += f" {type(error).__name__}: {error}"
        return text


class _StderrHandler(logging.Handler):
    """Writes to the current sys.stderr, so stdout stays clean for the summary."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            sys.stderr.write(self.format(record) + "\n")
        except Exception:
            self.handleError(record)


def configure_logging(env: Mapping[str, str] | None = None) -> None:
    """Send this package's log records to stderr at LOG_LEVEL (info|warn|error|silent).

    The default is warn, so progress output is not drowned out. Calling it again replaces
    the handler it installed before.
    """
    level = (env if env is not None else os.environ).get("LOG_LEVEL", "warn").lower()
    package = logging.getLogger("aws_sec_agent")
    for handler in list(package.handlers):
        if isinstance(handler, _StderrHandler):
            package.removeHandler(handler)
    handler = _StderrHandler()
    handler.setFormatter(_LogFormatter())
    package.addHandler(handler)
    package.setLevel(_LOG_LEVELS.get(level, logging.WARNING))


# ---------------------------------------------------------------- run


def _output_path(name: str) -> str:
    """The resolved path for a report file. Creates the parent directory and raises OSError
    when the file cannot be written there.
    """
    path = Path(name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_dir():
        raise IsADirectoryError(f"{path} is a directory")
    target = path if path.exists() else path.parent
    if not os.access(target, os.W_OK):
        raise PermissionError(f"{target} is not writable")
    return str(path)


def _open_file(path: str) -> None:
    if sys.platform == "darwin":
        command = ["open", path]
    elif sys.platform == "win32":
        # explorer.exe takes the path as one argument; going through cmd would let `&` or `^` in it
        # run commands.
        command = ["explorer.exe", path]
    else:
        command = ["xdg-open", path]
    try:
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        sys.stderr.write(f"Could not open {path}; open it yourself.\n")


def _error_name(error: BaseException) -> str:
    """The AWS error code when there is one, else the exception class name."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        if code:
            return str(code)
    return type(error).__name__


def main(argv: Sequence[str]) -> int:
    """Run one scan. Returns the exit code."""
    try:
        options = parse_cli(argv)
    except UsageError as error:
        sys.stderr.write(f"{error}\n\n{USAGE}")
        return 2
    if options is None:
        sys.stdout.write(USAGE)
        return 0
    if options.version:
        sys.stdout.write(f"{__version__}\n")
        return 0
    configure_logging()
    return _scan(options)


def _scan(options: CliOptions) -> int:
    from botocore.exceptions import BotoCoreError

    from aws_sec_agent.aws.context import default_regions
    from aws_sec_agent.report import render_html, render_json
    from aws_sec_agent.scan import ScanRequest, caller_account, run_pipeline, scan_context

    # Check the output paths first: a scan takes minutes, and a failed write would lose it.
    try:
        html_path = _output_path(options.out)
        json_path = _output_path(options.json) if options.json else None
    except OSError as error:
        sys.stderr.write(f"Cannot write the report: {error}\n")
        return 1
    try:
        regions = options.regions or default_regions(options.profile)
    except BotoCoreError as error:  # a malformed shared config file
        sys.stderr.write(f"Could not read the AWS config: {error}\n")
        return 1
    request = ScanRequest(
        profile=options.profile,
        regions=tuple(regions),
        concurrency=options.concurrency,
        use_llm=not options.no_llm,
    )
    with ExitStack() as stack:
        try:
            ctx = stack.enter_context(scan_context(options.profile, regions[0]))
        except BotoCoreError as error:  # ProfileNotFound and friends, when the session is built
            sys.stderr.write(f"Could not use the AWS profile: {error}\n")
            return 1
        progress = Progress()
        try:
            progress.info(
                f"Profile: {options.profile or 'default credential chain'} · "
                f"regions: {', '.join(regions)}"
            )
            try:
                account_id = caller_account(ctx)
            except Exception as error:
                sys.stderr.write(
                    f"Could not read the account id (sts:GetCallerIdentity): "
                    f"{_error_name(error)}: {error}\n"
                    "Check the profile's credentials (for SSO: aws sso login).\n"
                )
                return 1
            data = run_pipeline(ctx, request, account_id, on_step=progress.start)
        finally:
            progress.stop()

    Path(html_path).write_text(render_html(data), encoding="utf-8")
    if json_path:
        Path(json_path).write_text(render_json(data), encoding="utf-8")

    sys.stdout.write("\n".join(format_summary(data, html_path, json_path)) + "\n")
    if options.open:
        _open_file(html_path)
    return 0


def app(argv: Sequence[str] | None = None) -> NoReturn:
    """Console script entry point: run `main` and exit with its code."""
    try:
        code = main(sys.argv[1:] if argv is None else argv)
    except Exception as error:
        sys.stderr.write(f"aws-sec-agent: {error}\n")
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    app()
