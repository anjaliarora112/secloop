"""Coverage tracking and aggregation."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING

from secloop.core.models import CoverageData

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class CoverageTracker:
    """Aggregates coverage data from multiple sources."""

    def __init__(self) -> None:
        self._data: dict[str, CoverageData] = {}

    @property
    def files(self) -> dict[str, CoverageData]:
        return dict(self._data)

    def total_line_rate(self) -> float:
        total_covered = sum(len(c.covered_lines) for c in self._data.values())
        total_lines = sum(c.total_lines for c in self._data.values())
        return total_covered / max(total_lines, 1)

    def total_branch_rate(self) -> float:
        total_covered = sum(len(c.covered_branches) for c in self._data.values())
        total_branches = sum(c.total_branches for c in self._data.values())
        return total_covered / max(total_branches, 1)

    def merge(self, file_path: str, covered_lines: set[int], total_lines: int = 0) -> CoverageData:
        """Merge new coverage data for a file."""
        if file_path in self._data:
            existing = self._data[file_path]
            existing.covered_lines |= covered_lines
            existing.total_lines = max(existing.total_lines, total_lines)
        else:
            self._data[file_path] = CoverageData(
                file_path=file_path,
                covered_lines=covered_lines,
                total_lines=total_lines,
            )
        return self._data[file_path]

    def merge_branch(self, file_path: str, branch_id: str) -> None:
        if file_path in self._data:
            self._data[file_path].covered_branches.add(branch_id)

    def uncovered_lines(self, file_path: str) -> set[int]:
        """Return lines not yet covered in a file."""
        if file_path not in self._data:
            return set()
        cov = self._data[file_path]
        all_lines = set(range(1, cov.total_lines + 1))
        return all_lines - cov.covered_lines

    def coverage_delta(self, file_path: str, new_covered: set[int]) -> set[int]:
        """Return which lines in *new_covered* are newly covered."""
        existing = self._data.get(file_path)
        if existing is None:
            return new_covered
        return new_covered - existing.covered_lines

    def load_cobertura(self, xml_path: Path) -> None:
        """Import coverage from a Cobertura XML report."""
        try:
            tree = ET.parse(xml_path)
        except ET.ParseError:
            logger.warning("Failed to parse Cobertura XML: %s", xml_path)
            return
        root = tree.getroot()
        for pkg in root.iter("package"):
            for cls in pkg.iter("class"):
                filename = cls.get("filename", "")
                covered: set[int] = set()
                total = 0
                for line in cls.iter("line"):
                    line_num = int(line.get("number", 0))
                    hits = int(line.get("hits", 0))
                    total += 1
                    if hits > 0:
                        covered.add(line_num)
                self.merge(filename, covered, total)

    def load_lcov(self, lcov_path: Path) -> None:
        """Import coverage from an LCOV info file."""
        current_file = ""
        covered: set[int] = set()
        total = 0
        for line in lcov_path.read_text().splitlines():
            if line.startswith("SF:"):
                if current_file:
                    self.merge(current_file, covered, total)
                current_file = line[3:]
                covered = set()
                total = 0
            elif line.startswith("DA:"):
                parts = line[3:].split(",")
                if len(parts) >= 2:
                    line_num = int(parts[0])
                    hits = int(parts[1])
                    total += 1
                    if hits > 0:
                        covered.add(line_num)
            elif line == "end_of_record" and current_file:
                self.merge(current_file, covered, total)
                current_file = ""
                covered = set()
                total = 0

    def to_dict(self) -> dict[str, dict[str, int | float]]:
        return {
            fp: {
                "covered_lines": len(cov.covered_lines),
                "total_lines": cov.total_lines,
                "line_rate": round(cov.line_rate, 4),
            }
            for fp, cov in self._data.items()
        }
