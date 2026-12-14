# ops-gha-lint

GitHub Actions linter catching unpinned actions, broad `GITHUB_TOKEN` scopes, `curl | bash`, printed secrets, and missing timeouts.
Built with Python for DevOps, observability, and release operations, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Workflow files quietly grant write-all permissions, float on `@main`, and hang forever without timeouts. This line-based linter catches those patterns without a YAML dependency.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Lint a workflow:

```bash
ops-gha-lint .github/workflows/ci.yml --fail-on-findings
```

3. Lint a whole `.github` tree as JSON:

```bash
ops-gha-lint .github --format json
```

## Architecture

Rules inspect `uses:` pins (missing ref, branch pin, floating/major-only tags), top-level and job permissions (`write-all`, sensitive writes), `pull_request_target` checkouts, remote-script piping, echoed secrets, missing `timeout-minutes`, and missing PR concurrency groups.

## Usage

```python
from ops_gha_lint import lint_file

for finding in lint_file(".github/workflows/ci.yml"):
    print(finding.rule, finding.message)
```

CLI flags: positional `paths` (files or directories), `--format {text,json}`, and `--fail-on-findings`.

## License

Apache-2.0. See [LICENSE](LICENSE).
