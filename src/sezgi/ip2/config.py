"""Pinned configuration loader and provenance hashing for IP2."""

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
    extractor_version: str
    dataset_version: str
    seeds: list[int]
    label_policy: str
    optional_sensitivity_policies: list[str]
    feature_sets: list[str]
    tasks: list[str]
    models: list[str]
    val_select_ratio: float
    val_group_col: str
    val_time_col: str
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
    inj_cfg = raw["injection"]
    paths_raw = raw["paths"]

    select_ratio = float(val_cfg["select_ratio"])
    if not (0.0 < select_ratio < 1.0):
        raise ValueError(f"validation.select_ratio must be in (0, 1), got {select_ratio}")

    return IP2Config(
        version=str(raw["version"]),
        label_source=str(prov["label_source"]),
        extractor_version=str(prov["extractor_version"]),
        dataset_version=str(prov["dataset_version"]),
        seeds=[int(s) for s in _require_nonempty_list(raw, "seeds")],
        label_policy=str(raw["label_policy"]),
        optional_sensitivity_policies=[str(p) for p in raw.get("optional_sensitivity_policies", [])],
        feature_sets=[str(f) for f in _require_nonempty_list(raw, "feature_sets")],
        tasks=[str(t) for t in _require_nonempty_list(raw, "tasks")],
        models=[str(m) for m in _require_nonempty_list(raw, "models")],
        val_select_ratio=select_ratio,
        val_group_col=str(val_cfg["group_col"]),
        val_time_col=str(val_cfg["time_col"]),
        error_types=[str(e) for e in _require_nonempty_list(inj_cfg, "error_types")],
        observational_only_types=[str(e) for e in inj_cfg.get("observational_only_types", [])],
        injection_rates=[float(r) for r in _require_nonempty_list(inj_cfg, "rates")],
        severities=[str(s) for s in _require_nonempty_list(inj_cfg, "severities")],
        modes=[str(m) for m in _require_nonempty_list(inj_cfg, "modes")],
        arities=[str(a) for a in _require_nonempty_list(inj_cfg, "arities")],
        paths={str(k): Path(v) for k, v in paths_raw.items()},
        config_hash=compute_config_hash(path),
    )
