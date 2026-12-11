import re
import subprocess
import sys

import aws_sec_agent


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", aws_sec_agent.__version__)


def test_console_script_prints_the_version():
    result = subprocess.run(
        [sys.executable, "-m", "aws_sec_agent.cli", "--version"], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{aws_sec_agent.__version__}\n"
