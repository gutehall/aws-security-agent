# Contributing

## Setup

Python 3.11 or newer:

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Checks

CI runs these on Python 3.11, 3.12, 3.13 and 3.14. Run them before you open a pull request:

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/ruff format --check src tests scripts
.venv/bin/mypy src
```

## Adding an analyzer

Read the contract in the docstring of `src/aws_sec_agent/analyzers/__init__.py` first. In short:

- Add `src/aws_sec_agent/analyzers/<topic>_analyzer.py` with a function that takes no arguments and returns `list[Finding]`.
- Get AWS clients only through `regional_client("svc")` or `global_client("svc")` from `aws_sec_agent.aws.scan_scope`, declared at module level. Only `aws/context.py` imports boto3.
- Call only `describe_*`, `get_*`, `list_*` and `batch_get_*` methods.
- Add every IAM action you call to `iam/read-only-policy.json`, and nothing more. `tests/test_readonly.py` and `tests/test_policy.py` fail otherwise.
- Register it in `BUILT_IN_ANALYZERS` in `src/aws_sec_agent/analyzer_registry.py`, with scope `regional` or `global`.

## Releases (maintainers)

Releases come from `main` as a `vX.Y.Z` tag. Not every merge needs one.

- **Bump rules:** major for a CLI flag or report schema change (HTML or `--json`), minor for a new analyzer, patch for fixes only. If a release mixes these, the largest bump wins.
- **One number everywhere:** the version is set only in `__version__` in `src/aws_sec_agent/__init__.py`.
- **Cutting a release:** in one pull request, set `__version__`, add a `## vX.Y.Z` section at the top of `CHANGELOG.md`, and update the `==X.Y.Z` and `@vX.Y.Z` pins in `README.md`. Merge it to `main`, then tag the merged `main` by hand and push the tag:

  ```sh
  git switch main && git pull --ff-only
  git tag -a vX.Y.Z -m vX.Y.Z
  git push origin vX.Y.Z
  ```

- **The `Release` workflow** (`.github/workflows/release.yml`) creates the GitHub release from the changelog section, after `scripts/release_notes.py` checks the tag. It never creates or moves a tag. The PyPI job runs only when the repository variable `PUBLISH_TO_PYPI` is `true`, and uploads with PyPI trusted publishing from the `pypi` environment. To publish a tag that is already released, run the workflow by hand: `gh workflow run release.yml -f tag=vX.Y.Z`.
- **Tags are immutable:** never force-push or move a tag.
