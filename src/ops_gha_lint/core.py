"""GitHub Actions workflow security linting (line-based, no YAML dependency)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

SECRET_PERMISSIONS = {"contents: write", "packages: write", "id-token: write", "actions: write"}


@dataclass(frozen=True, slots=True)
class Finding:
    line: int
    rule: str
    severity: str
    message: str

    def to_dict(self):
        return {
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
        }


def _uses_findings(lines):
    out = []
    for index, line in enumerate(lines, 1):
        match = re.search(r"uses:\s*(\S+)", line)
        if not match:
            continue
        ref = match.group(1).strip("'\"")
        if "@" not in ref:
            out.append(Finding(index, "unpinned_action", "high", f"action has no ref: {ref}"))
        else:
            name, _, version = ref.partition("@")
            if version in {"main", "master", "latest", "HEAD"}:
                out.append(
                    Finding(
                        index, "unpinned_action", "high", f"action pinned to a moving branch: {ref}"
                    )
                )
            elif not re.match(r"^v?\d+(\.\d+)*$", version) and len(version) < 40:
                out.append(
                    Finding(
                        index,
                        "floating_action_ref",
                        "medium",
                        f"prefer a tag or full SHA pin: {ref}",
                    )
                )
            elif re.match(r"^v?\d+$", version):
                out.append(
                    Finding(index, "floating_action_ref", "low", f"major-only pin drifts: {ref}")
                )
    return out


def lint_workflow_text(text):
    lines = str(text).splitlines()
    findings = _uses_findings(lines)
    has_timeout = "timeout-minutes" in text
    for index, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped == "permissions: write-all" or stripped.endswith(": write-all"):
            findings.append(
                Finding(
                    index,
                    "broad_permissions",
                    "high",
                    "write-all permissions are too broad; scope them per job",
                )
            )
        for perm in SECRET_PERMISSIONS:
            key, _, level = perm.partition(": ")
            if stripped.lower().startswith(key) and level in stripped.lower():
                findings.append(
                    Finding(
                        index,
                        "elevated_permission",
                        "medium",
                        f"sensitive permission granted: {perm}",
                    )
                )
        if re.search(r"pull_request_target", line) and "checkout" in text:
            findings.append(
                Finding(
                    index,
                    "pr_target_checkout",
                    "high",
                    "pull_request_target with checkout can run untrusted code",
                )
            )
        if "curl" in line and "| bash" in line or "curl" in line and "| sh" in line:
            findings.append(
                Finding(index, "pipe_to_shell", "high", "piping remote scripts to a shell")
            )
        if re.search(r"secrets\.\w+", line) and ("echo" in line or "printenv" in line):
            findings.append(
                Finding(index, "secret_printed", "high", "secrets must not be echoed to logs")
            )
    if not has_timeout and "jobs:" in text:
        findings.append(
            Finding(
                1, "missing_timeout", "medium", "add timeout-minutes to jobs so hung runs terminate"
            )
        )
    if "concurrency:" not in text and "pull_request:" in text:
        findings.append(
            Finding(
                1,
                "missing_concurrency",
                "low",
                "consider a concurrency group to cancel superseded PR runs",
            )
        )
    findings.sort(key=lambda f: (f.line, f.rule))
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.line, finding.rule, finding.message)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def lint_file(path):
    return lint_workflow_text(Path(path).read_text(encoding="utf-8"))
