"""Incremental analysis for CI/CD pipeline efficiency.

Processes only changed code and its transitive dependencies,
addressing the latency constraints of CI/CD environments (Challenge 5).
"""

from __future__ import annotations

import logging
import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class IncrementalAnalyser:
    """Determines which files need re-analysis based on git changes."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root

    def get_changed_files(self, base_ref: str = "HEAD~1") -> list[Path]:
        """Get files changed since *base_ref* using git diff."""
        try:
            result = subprocess.run(
                ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref],
                capture_output=True,
                text=True,
                cwd=self.project_root,
                check=True,
            )
            files = []
            for line in result.stdout.strip().splitlines():
                path = self.project_root / line.strip()
                if path.exists():
                    files.append(path)
            return files
        except (subprocess.CalledProcessError, FileNotFoundError):
            logger.warning("Git diff failed; falling back to full analysis")
            return []

    def get_staged_files(self) -> list[Path]:
        """Get currently staged files."""
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                capture_output=True,
                text=True,
                cwd=self.project_root,
                check=True,
            )
            files = []
            for line in result.stdout.strip().splitlines():
                path = self.project_root / line.strip()
                if path.exists():
                    files.append(path)
            return files
        except (subprocess.CalledProcessError, FileNotFoundError):
            return []

    def get_affected_files(
        self, changed_files: list[Path], all_files: dict[str, list[Path]]
    ) -> list[Path]:
        """Determine transitive dependents of changed files.

        Simple heuristic: include files that import any changed module.
        """
        changed_modules = set()
        for f in changed_files:
            module_name = f.stem
            changed_modules.add(module_name)

        affected = set(changed_files)
        for lang_files in all_files.values():
            for path in lang_files:
                if path in affected:
                    continue
                try:
                    content = path.read_text(errors="replace")
                    for module in changed_modules:
                        if f"import {module}" in content or f"from {module}" in content:
                            affected.add(path)
                            break
                except OSError:
                    continue

        return list(affected)

    def should_do_full_analysis(self, changed_count: int, total_count: int) -> bool:
        """If too many files changed, full analysis may be more efficient."""
        if total_count == 0:
            return True
        ratio = changed_count / total_count
        return ratio > 0.3 or changed_count > 100
