"""Typed configuration loader for IP1 pinned a priori parameters."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ExtractorSpec(BaseModel):
    """Pinned metadata for a containerized flow extractor."""

    model_config = ConfigDict(frozen=True)

    name: str
    role: str
    repo_url: str
    commit_sha: str
    image_tag: str


class IP1Config(BaseModel):
    """Immutable IP1 configuration enforcing a priori methodological constraints."""

    model_config = ConfigDict(frozen=True)

    pilot_day: Literal["monday", "tuesday", "wednesday", "thursday", "friday"]
    flow_timeout_s: int = Field(gt=0)
    activity_timeout_s: int = Field(gt=0)
    match_window_s: float = Field(gt=0)
    session_gap_s: float = Field(ge=0)
    split_ratios: tuple[float, float, float]
    random_seed: int
    min_match_rate: float = Field(gt=0, le=1.0)
    min_verified_flows: int = Field(ge=1)
    test_unbiased_min: int = Field(ge=1)
    test_delta_exceed_target: int = Field(ge=0)
    sample_oversample_ratio: float = Field(default=0.05, ge=0.0, le=0.50)
    appendix_sample_max: int = Field(ge=0)
    distrinet_max_row_diff: float = Field(ge=0, le=1.0)
    distrinet_min_feature_agree: float = Field(gt=0, le=1.0)
    needs_review_threshold: float = Field(gt=0, le=1.0)
    contract_path: Path
    attack_schedule_path: Path
    manifest_path: Path
    data_root: Path
    reports_dir: Path
    extractors: dict[str, ExtractorSpec]

    @field_validator("split_ratios")
    @classmethod
    def _validate_split_ratios(cls, ratios: tuple[float, float, float]) -> tuple[float, float, float]:
        if any(r <= 0.0 for r in ratios):
            raise ValueError("All split_ratios entries must be positive.")
        if abs(sum(ratios) - 1.0) > 1e-9:
            raise ValueError(f"split_ratios must sum to 1.0, got {sum(ratios):.6f}.")
        return ratios

    @field_validator("extractors")
    @classmethod
    def _validate_extractors(cls, extractors: dict[str, ExtractorSpec]) -> dict[str, ExtractorSpec]:
        required = {"extractor_a", "extractor_b"}
        missing = required - set(extractors.keys())
        if missing:
            raise ValueError(f"Missing required extractor specs: {sorted(missing)}")
        return extractors


def load_ip1_config(path: Path) -> IP1Config:
    """Load and validate an IP1 YAML configuration file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected mapping in IP1 config file: {path}")
    return IP1Config.model_validate(raw)
