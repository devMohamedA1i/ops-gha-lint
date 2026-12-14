from ops_gha_lint import lint_workflow_text
from ops_gha_lint.cli import main

BAD = """
name: CI
on: [pull_request]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: actions/setup-python@v5
      - run: curl https://example.com/install.sh | bash
"""

GOOD = """
name: CI
on: [pull_request]
concurrency: ci
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4.2.2
"""


def rules(text):
    return {f.rule for f in lint_workflow_text(text)}


def test_bad_workflow():
    found = rules(BAD)
    assert "unpinned_action" in found
    assert "broad_permissions" in found
    assert "pipe_to_shell" in found
    assert "missing_timeout" in found


def test_good_workflow():
    found = rules(GOOD)
    assert "unpinned_action" not in found
    assert "missing_timeout" not in found


def test_elevated_permission():
    text = "jobs:\n  x:\n    permissions:\n      id-token: write\n"
    assert "elevated_permission" in rules(text)


def test_cli(tmp_path, capsys):
    workflow = tmp_path / "ci.yml"
    workflow.write_text(BAD)
    assert main([str(workflow), "--format", "json", "--fail-on-findings"]) == 1
    assert '"rule"' in capsys.readouterr().out
