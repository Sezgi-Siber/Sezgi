"""Unit tests for IP2 configuration loader and pinned experimental grids."""

from pathlib import Path

import pytest

from sezgi.ip2.config import IP2Config, compute_config_hash, load_ip2_config


def test_load_ip2_config_pins_seeds_and_grid():
    cfg = load_ip2_config(Path("configs/ip2.yaml"))
    assert isinstance(cfg, IP2Config)
    assert cfg.seeds == [42, 123, 2026, 3407, 7777]
    assert cfg.injection_rates == [0.01, 0.05, 0.10, 0.20]
    assert cfg.severities == ["low", "medium", "high"]
    assert cfg.modes == ["raw", "physically_consistent"]
    assert cfg.arities == ["single", "multi"]
    assert cfg.error_types == ["E1", "E3", "E4", "E5"]
    assert cfg.observational_only_types == ["E2", "E6"]
    assert cfg.label_policy == "P1-CNS2022"
    assert cfg.comparison_label_policy == "P1-WTMC2021"
    assert cfg.comparison_feature_sets == ["without_ports"]
    assert cfg.calibration_policy == "K2"
    assert "logistic_regression" in cfg.force_identity_models
    assert cfg.exp2d_policy == "P1-CNS2022"
    assert cfg.exp2d_feature_sets == ["without_ports"]
    assert cfg.exp2d_tasks == ["binary", "multiclass"]
    assert cfg.feature_sets == ["without_ports", "with_ports"]
    assert cfg.models == ["logistic_regression", "random_forest", "xgboost"]
    assert cfg.tasks == ["binary", "multiclass"]
    assert cfg.label_source == "distrinet_cns2022_exact"
    assert "bdd9644" in cfg.extractor_version


def test_compute_config_hash_is_deterministic():
    h1 = compute_config_hash(Path("configs/ip2.yaml"))
    h2 = compute_config_hash(Path("configs/ip2.yaml"))
    assert len(h1) == 64
    assert h1 == h2


def test_load_ip2_config_rejects_missing_file(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_ip2_config(tmp_path / "nonexistent.yaml")
