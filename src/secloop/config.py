"""Configuration management for SecLoop."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings


class AnalysisDepth(StrEnum):
    SHALLOW = "shallow"
    STANDARD = "standard"
    DEEP = "deep"


class FeedbackMode(StrEnum):
    OPEN_LOOP = "open_loop"
    CLOSED_LOOP = "closed_loop"


class SecLoopConfig(BaseSettings):
    """Root configuration for a SecLoop analysis session."""

    model_config = {"env_prefix": "SECLOOP_", "env_nested_delimiter": "__"}

    project_root: Path = Field(default=Path("."), description="Root of the project to analyse")
    output_dir: Path = Field(
        default=Path(".secloop"), description="Directory for analysis artefacts"
    )
    db_url: str = Field(
        default="sqlite+aiosqlite:///.secloop/secloop.db",
        description="SQLAlchemy async database URL",
    )

    analysis_depth: AnalysisDepth = AnalysisDepth.STANDARD
    feedback_mode: FeedbackMode = FeedbackMode.CLOSED_LOOP
    max_iterations: int = Field(default=10, ge=1, le=100)

    languages: list[str] = Field(
        default_factory=lambda: ["python", "javascript", "java", "go", "cpp"],
        description="Languages to analyse",
    )

    llm_model: str = Field(default="gpt-4o", description="LLM model identifier")
    llm_api_key: str = Field(default="", description="API key for LLM provider")
    llm_temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    llm_max_tokens: int = Field(default=4096, ge=256, le=32768)

    fuzzer_timeout_seconds: int = Field(default=300, ge=10)
    fuzzer_max_inputs: int = Field(default=10000, ge=100)

    ci_latency_budget_seconds: float = Field(
        default=180.0,
        ge=10.0,
        description="Max wall-clock seconds allowed per CI pipeline stage",
    )
    incremental: bool = Field(default=True, description="Enable incremental analysis")
    cache_enabled: bool = Field(default=True, description="Enable analysis result caching")

    triage_weight_decay: float = Field(
        default=0.9,
        ge=0.0,
        le=1.0,
        description="Weight decay applied when a triage dismisses a finding pattern",
    )
    triage_weight_boost: float = Field(
        default=1.5,
        ge=1.0,
        le=5.0,
        description="Weight boost applied when a triage confirms a true positive",
    )

    def ensure_output_dir(self) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        return self.output_dir

    def to_dict(self) -> dict[str, Any]:
        data = self.model_dump()
        for key, val in data.items():
            if isinstance(val, Path):
                data[key] = str(val)
        return data
