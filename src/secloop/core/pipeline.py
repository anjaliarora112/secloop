"""Pipeline management for composable analysis stages."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


@dataclass
class StageResult:
    """Result of running a pipeline stage."""

    stage_name: str
    success: bool = True
    elapsed_seconds: float = 0.0
    output: dict[str, Any] = field(default_factory=dict)
    error: str = ""


class Pipeline:
    """Composable analysis pipeline with latency tracking."""

    def __init__(self, name: str = "secloop-pipeline") -> None:
        self.name = name
        self._stages: list[tuple[str, Callable[..., dict[str, Any]]]] = []
        self._results: list[StageResult] = []

    def add_stage(self, name: str, func: Callable[..., dict[str, Any]]) -> Pipeline:
        self._stages.append((name, func))
        return self

    def run(self, context: dict[str, Any] | None = None) -> list[StageResult]:
        """Execute all stages sequentially, passing context between them."""
        ctx = context or {}
        self._results.clear()

        for stage_name, func in self._stages:
            start = time.monotonic()
            try:
                output = func(**ctx)
                elapsed = time.monotonic() - start
                result = StageResult(
                    stage_name=stage_name,
                    success=True,
                    elapsed_seconds=elapsed,
                    output=output,
                )
                ctx.update(output)
            except Exception as exc:
                elapsed = time.monotonic() - start
                result = StageResult(
                    stage_name=stage_name,
                    success=False,
                    elapsed_seconds=elapsed,
                    error=str(exc),
                )
                logger.error("Stage %s failed: %s", stage_name, exc)

            self._results.append(result)
            logger.info(
                "Stage %s: %s (%.2fs)",
                stage_name,
                "OK" if result.success else "FAILED",
                elapsed,
            )

        return self._results

    @property
    def results(self) -> list[StageResult]:
        return list(self._results)

    @property
    def total_elapsed(self) -> float:
        return sum(r.elapsed_seconds for r in self._results)

    @property
    def all_succeeded(self) -> bool:
        return all(r.success for r in self._results)
