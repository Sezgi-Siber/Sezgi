"""Canonical feature contract loader and strict CSV schema validator."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Literal

import numpy as np
import pandas as pd
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FORBIDDEN_FEATURE_NAMES: frozenset[str] = frozenset(
    {
        "flow_id",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "timestamp_str",
        "start_epoch_us",
        "end_epoch_us",
        "raw_label",
    }
)


class FeatureSpec(BaseModel):
    """Single canonical column definition with a priori tolerance and verification metadata."""

    model_config = ConfigDict(frozen=True)

    name: str
    source_columns: dict[str, str]
    dtype: Literal["string", "int64", "float64"]
    unit: str
    definition: str
    definition_source: Literal["engelen_2021", "cic_official", "team"]
    direction: Literal["forward", "backward", "both", "none"]
    aggregation: str
    missing_behavior: str
    sentinel_values: list[float] = Field(default_factory=list)
    epsilon: float = Field(gt=0.0)
    tolerance_abs: float = Field(ge=0.0)
    tolerance_rel: float = Field(ge=0.0)
    group: str
    role: Literal["feature", "identifier", "label", "timestamp_meta"]
    verifiable: bool

    @model_validator(mode="after")
    def _enforce_identifier_not_feature(self) -> FeatureSpec:
        if self.name in FORBIDDEN_FEATURE_NAMES and self.role == "feature":
            raise ValueError(f"Non-behavioral identifier '{self.name}' cannot have role='feature'.")
        return self


class FeatureContract(BaseModel):
    """Versioned canonical schema governing all IP1 extractors and reference CSVs."""

    model_config = ConfigDict(frozen=True)

    version: str
    ignored_duplicate_columns: dict[str, list[str]] = Field(default_factory=dict)
    non_canonical_extra_columns: dict[str, list[str]] = Field(default_factory=dict)
    features: list[FeatureSpec]

    @field_validator("features")
    @classmethod
    def _validate_unique_names(cls, features: list[FeatureSpec]) -> list[FeatureSpec]:
        counts = Counter(f.name for f in features)
        duplicates = sorted(name for name, count in counts.items() if count > 1)
        if duplicates:
            raise ValueError(f"Duplicate canonical feature names in contract: {duplicates}")
        return features

    def by_name(self) -> dict[str, FeatureSpec]:
        return {spec.name: spec for spec in self.features}

    def feature_names(self) -> list[str]:
        return [spec.name for spec in self.features if spec.role == "feature"]

    def verifiable_feature_names(self) -> list[str]:
        return [spec.name for spec in self.features if spec.role == "feature" and spec.verifiable]

    def identifier_names(self) -> list[str]:
        return [spec.name for spec in self.features if spec.role == "identifier"]


def load_contract(path: Path) -> FeatureContract:
    """Load and validate a YAML feature contract file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected mapping in feature contract: {path}")
    return FeatureContract.model_validate(raw)


def _coerce_numeric_preserving_nonfinite(series: pd.Series) -> pd.Series:
    """Convert raw CSV values to float64 while preserving Infinity/-Infinity/NaN for E3 tracking."""
    if pd.api.types.is_numeric_dtype(series):
        return series.astype("float64")
    cleaned = series.astype("string").str.strip()
    lower = cleaned.str.lower()
    # Replace textual infinity/nan representations explicitly before numeric coercion.
    mapped = cleaned.mask(lower.isin({"inf", "+inf", "infinity", "+infinity"}), "inf")
    mapped = mapped.mask(lower.isin({"-inf", "-infinity"}), "-inf")
    mapped = mapped.mask(lower.isin({"nan", "", "none", "null"}), np.nan)
    return pd.to_numeric(mapped, errors="raise").astype("float64")


def map_and_validate_frame(
    df: pd.DataFrame,
    contract: FeatureContract,
    source_key: str,
    require_all_expected: bool = True,
) -> pd.DataFrame:
    """Strictly normalize, validate, rename, and coerce a DataFrame against the feature contract."""
    stripped_cols = [str(col).strip() for col in df.columns]
    dup_counts = Counter(stripped_cols)
    duplicates = sorted(col for col, count in dup_counts.items() if count > 1)
    if duplicates:
        raise ValueError(f"Duplicate columns detected for '{source_key}': {duplicates}")

    work = df.copy()
    work.columns = stripped_cols

    ignored_dups = set(contract.ignored_duplicate_columns.get(source_key, []))
    non_canonical_extras = set(contract.non_canonical_extra_columns.get(source_key, []))
    drop_allowed = ignored_dups | non_canonical_extras
    present_ignored = [col for col in work.columns if col in drop_allowed]
    if present_ignored:
        work = work.drop(columns=present_ignored)

    rename_map: dict[str, str] = {}
    spec_by_raw: dict[str, FeatureSpec] = {}
    for spec in contract.features:
        if source_key in spec.source_columns:
            raw_name = spec.source_columns[source_key].strip()
            if raw_name in rename_map:
                raise ValueError(
                    f"Contract maps duplicate raw column '{raw_name}' for '{source_key}'."
                )
            rename_map[raw_name] = spec.name
            spec_by_raw[raw_name] = spec

    unmapped = sorted(set(work.columns) - set(rename_map.keys()))
    if unmapped:
        raise ValueError(f"Unmapped columns detected for '{source_key}': {unmapped}")

    if require_all_expected:
        missing = sorted(set(rename_map.keys()) - set(work.columns))
        if missing:
            raise ValueError(f"Missing expected columns for '{source_key}': {missing}")

    work = work.rename(columns=rename_map)

    for canonical_name in work.columns:
        spec = contract.by_name()[canonical_name]
        if spec.dtype == "string":
            work[canonical_name] = work[canonical_name].astype("string").str.strip()
        elif spec.dtype == "int64":
            work[canonical_name] = pd.to_numeric(work[canonical_name], errors="raise").astype("int64")
        elif spec.dtype == "float64":
            work[canonical_name] = _coerce_numeric_preserving_nonfinite(work[canonical_name])

    return work
