"""Pinned configuration loader and provenance hashing for IP2 (D-IP2-1..D-IP2-9)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class IP2Config:
    version: str
    label_source: str
    comparison_label_source: str
    extractor_version: str
    dataset_version: str
    seeds: list[int]
    label_policy: str
    comparison_label_policy: str
    comparison_feature_sets: list[str]
    optional_sensitivity_policies: list[str]
    feature_sets: list[str]
    tasks: list[str]
    models: list[str]
    val_select_ratio: float
    val_group_col: str
    val_time_col: str
    calibration_policy: str
    force_identity_models: tuple[str, ...]
    calibration_cv_folds: int
    val_select_transfer_max_ece: float
    val_select_transfer_max_f1_drop: float
    exp2d_policy: str
    exp2d_feature_sets: list[str]
    exp2d_tasks: list[str]
    error_types: list[str]
    observational_only_types: list[str]
    injection_rates: list[float]
    severities: list[str]
    modes: list[str]
    arities: list[str]
    paths: dict[str, Path]
    config_hash: str


def compute_config_hash(path: Path) -> str:
    """Return SHA-256 hex digest of the raw configuration YAML bytes."""
    if not path.exists():
        raise FileNotFoundError(f"IP2 config file not found: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _require_nonempty_list(raw: dict[str, Any], key: str) -> list[Any]:
    val = raw.get(key)
    if not isinstance(val, list) or len(val) == 0:
        raise ValueError(f"IP2 config key '{key}' must be a non-empty list.")
    return val


def load_ip2_config(path: Path) -> IP2Config:
    """Load and validate the pinned IP2 YAML configuration."""
    if not path.exists():
        raise FileNotFoundError(f"IP2 config file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("IP2 config must be a YAML mapping.")

    prov = raw["provenance"]
    val_cfg = raw["validation"]
    cal_cfg = raw.get("calibration", {})
    inj_cfg = raw["injection"]
    paths_raw = raw["paths"]

    select_ratio = float(val_cfg["select_ratio"])
    if not (0.0 < select_ratio < 1.0):
        raise ValueError(f"validation.select_ratio must be in (0, 1), got {select_ratio}")

    return IP2Config(
        version=str(raw["version"]),
        label_source=str(prov["label_source"]),
        comparison_label_source=str(
            prov.get("comparison_label_source", "ip1_wtmc2021_deterministic_matched_subset")
        ),
        extractor_version=str(prov["extractor_version"]),
        dataset_version=str(prov["dataset_version"]),
        seeds=[int(s) for s in _require_nonempty_list(raw, "seeds")],
        label_policy=str(raw["label_policy"]),
        comparison_label_policy=str(raw.get("comparison_label_policy", "P1-WTMC2021")),
        comparison_feature_sets=[str(f) for f in raw.get("comparison_feature_sets", ["without_ports"])],
        optional_sensitivity_policies=[str(p) for p in raw.get("optional_sensitivity_policies", [])],
        feature_sets=[str(f) for f in _require_nonempty_list(raw, "feature_sets")],
        tasks=[str(t) for t in _require_nonempty_list(raw, "tasks")],
        models=[str(m) for m in _require_nonempty_list(raw, "models")],
        val_select_ratio=select_ratio,
        val_group_col=str(val_cfg["group_col"]),
        val_time_col=str(val_cfg["time_col"]),
        calibration_policy=str(cal_cfg.get("policy", "K2")),
        force_identity_models=tuple(str(m) for m in cal_cfg.get("force_identity_models", ["logistic_regression"])),
        calibration_cv_folds=int(cal_cfg.get("cv_folds", 5)),
        val_select_transfer_max_ece=float(cal_cfg.get("val_select_transfer_max_ece", 0.025)),
        val_select_transfer_max_f1_drop=float(cal_cfg.get("val_select_transfer_max_f1_drop", 0.015)),
        exp2d_policy=str(inj_cfg.get("exp2d_policy", raw["label_policy"])),
        exp2d_feature_sets=[str(f) for f in inj_cfg.get("exp2d_feature_sets", ["without_ports"])],
        exp2d_tasks=[str(t) for t in inj_cfg.get("exp2d_tasks", ["binary", "multiclass"])],
        error_types=[str(e) for e in _require_nonempty_list(inj_cfg, "error_types")],
        observational_only_types=[str(e) for e in inj_cfg.get("observational_only_types", [])],
        injection_rates=[float(r) for r in _require_nonempty_list(inj_cfg, "rates")],
        severities=[str(s) for s in _require_nonempty_list(inj_cfg, "severities")],
        modes=[str(m) for m in _require_nonempty_list(inj_cfg, "modes")],
        arities=[str(a) for a in _require_nonempty_list(inj_cfg, "arities")],
        paths={str(k): Path(v) for k, v in paths_raw.items()},
        config_hash=compute_config_hash(path),
    )
