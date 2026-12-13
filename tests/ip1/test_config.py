from pathlib import Path

import pytest

from sezgi.ip1.config import IP1Config, load_ip1_config


def test_load_default_ip1_config_matches_pinned_spec_values() -> None:
    cfg = load_ip1_config(Path("configs/ip1.yaml"))
    assert isinstance(cfg, IP1Config)
    assert cfg.pilot_day == "wednesday"
    assert cfg.flow_timeout_s == 120
    assert cfg.activity_timeout_s == 5
    assert cfg.match_window_s == 1.0
    assert cfg.session_gap_s == 5.0
    assert cfg.split_ratios == (0.60, 0.20, 0.20)
    assert cfg.random_seed == 42
    assert cfg.min_match_rate == 0.90
    assert cfg.min_verified_flows == 1000
    assert cfg.test_unbiased_min == 300
    assert cfg.test_delta_exceed_target == 100
    assert cfg.sample_oversample_ratio == 0.05
    assert cfg.distrinet_max_row_diff == 0.01
    assert cfg.distrinet_min_feature_agree == 0.99
    assert cfg.needs_review_threshold == 0.05
    assert set(cfg.extractors.keys()) == {"extractor_a", "extractor_b"}
    assert cfg.extractors["extractor_a"].commit_sha == "9d91f721cc3ef588f0d82ec0f19970660904812b"
    assert cfg.extractors["extractor_b"].commit_sha == "bdd9644d446a962dde63e44fc960d5523cf5a8f3"


def test_invalid_split_ratios_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    original = Path("configs/ip1.yaml").read_text(encoding="utf-8")
    bad.write_text(original.replace("- 0.60", "- 0.50", 1), encoding="utf-8")
    with pytest.raises(ValueError, match="sum to 1.0"):
        load_ip1_config(bad)


def test_non_positive_timeouts_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad_timeout.yaml"
    original = Path("configs/ip1.yaml").read_text(encoding="utf-8")
    bad.write_text(original.replace("flow_timeout_s: 120", "flow_timeout_s: 0", 1), encoding="utf-8")
    with pytest.raises(ValueError):
        load_ip1_config(bad)
