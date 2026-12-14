"""GitHub Actions linting."""

from .core import Finding, lint_file, lint_workflow_text

__version__ = "0.1.0"
__all__ = ["Finding", "lint_file", "lint_workflow_text"]
