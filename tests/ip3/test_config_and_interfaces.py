"""TDD tests for IP3 configuration, exact feature-set partitions, URG exclusion, and Protocol interfaces."""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip3.config import (
    IP3Config,
    compute_config_hash,
    get_cross_gbdt_predictors_for,
    get_full_gbdt_predictors_for,
    load_ip3_config,
)
from sezgi.ip3.interfaces import (
    ConformalMethodMeta,
    PreparedFeatureMatrices,
    ReliabilityOutput,
    RuleEngineProtocol,
    RuleEvaluationResult,
    assert_no_test_split_in_t1,
    extract_schema_and_gbdt_matrices,
)

CONFIG_PATH = Path("configs/ip3.yaml")


@pytest.fixture(scope="module")
def ip3_cfg() -> IP3Config:
    return load_ip3_config(CONFIG_PATH)


def _make_clean_flow_df(cfg: IP3Config, n_rows: int = 4) -> pd.DataFrame:
    data: dict[str, np.ndarray] = {}
    for col in cfg.verifiable_66:
        data[col] = np.zeros(n_rows, dtype=np.float64)
    for col in cfg.non_verifiable_10:
        data[col] = np.zeros(n_rows, dtype=np.float64)
    data["protocol"] = np.array([6, 17, 6, 0][:n_rows], dtype=np.int64)
    return pd.DataFrame(data)


def test_load_ip3_config_pins_exact_seeds_conformal_h2_and_bootstrap(ip3_cfg: IP3Config) -> None:
    assert ip3_cfg.seeds == [42, 123, 2026, 3407, 7777]
    assert len(ip3_cfg.config_hash) == 64
    assert ip3_cfg.config_hash == compute_config_hash(CONFIG_PATH)

    # D-IP3-3: Conformal settings & honest exploratory C2 classification
    assert ip3_cfg.conformal_reference_method == "C0"
    assert ip3_cfg.conformal_methods == ("C0", "C1", "C2")
    assert ip3_cfg.c1_n_min_group == 500
    assert ip3_cfg.c2_default_w_cap == 10.0
    assert ip3_cfg.c2_w_cap_grid[:4] == (2.0, 5.0, 10.0, 20.0)
    assert math.isinf(ip3_cfg.c2_w_cap_grid[4])
    assert ip3_cfg.c2_ess_min_group == 300.0
    assert ip3_cfg.c2_theoretical_status == "exploratory_heuristic"
    assert ip3_cfg.c2_is_theoretically_guaranteed is False
    assert ip3_cfg.conformal_alphas == (0.01, 0.05, 0.10)

    # D-IP3-4 & D-IP3-5: Binding synthetic H2 vs standalone real validation & R33 policy
    assert ip3_cfg.synthetic_auroc_target == 0.90
    assert ip3_cfg.synthetic_hit_rate_at_3_target == 0.80
    assert ip3_cfg.t1_real_unbiased_feasibility_auroc == 0.80
    assert ip3_cfg.forbid_merging_synthetic_and_real is True
    assert ip3_cfg.primary_real_sample_kind == "unbiased"
    assert ip3_cfg.exploratory_real_sample_kind == "error_enriched"
    assert ip3_cfg.expected_rule_count == 48
    assert ip3_cfg.r33_real_default is True
    assert ip3_cfg.r33_synthetic_primary is False
    assert ip3_cfg.r33_synthetic_sensitivity is True

    # D-IP3-6 & clustered bootstrap settings
    assert ip3_cfg.t1_forbid_test_access is True
    assert ip3_cfg.bootstrap_cluster_col == "weekly_group_id"
    assert ip3_cfg.bootstrap_t1_resamples == 2000
    assert ip3_cfg.bootstrap_t2_resamples == 10000
    assert ip3_cfg.bootstrap_keep_scenarios_same_cluster is True


def test_feature_set_cardinalities_unions_and_intersections(ip3_cfg: IP3Config) -> None:
    v_ver = set(ip3_cfg.verifiable_66)
    v_nonver = set(ip3_cfg.non_verifiable_10)
    v_active = set(ip3_cfg.active_targets_63)
    v_urg = set(ip3_cfg.constant_zero_urg_3)
    clique_t = set(ip3_cfg.clique_t_27)
    non_temp = set(ip3_cfg.non_temporal_verifiable_39)

    assert len(v_ver) == 66
    assert len(v_nonver) == 10
    assert len(v_ver | v_nonver) == 76
    assert len(v_ver & v_nonver) == 0

    assert len(v_active) == 63
    assert len(v_urg) == 3
    assert v_urg == {"fwd_urg_flags", "bwd_urg_flags", "urg_flag_cnt"}
    assert len(v_active | v_urg) == 66
    assert len(v_active & v_urg) == 0

    assert len(clique_t) == 27
    assert clique_t < v_active
    assert len(clique_t & v_urg) == 0
    assert len(non_temp) == 39
    assert len(clique_t | non_temp) == 66
    assert len(clique_t & non_temp) == 0

    # Exact 7 verifiable groups sum to 66
    assert set(ip3_cfg.verifiable_groups.keys()) == {
        "duration_iat",
        "rates",
        "active_idle",
        "fwd_bwd_counts",
        "length_stats",
        "flags",
        "header_window",
    }
    assert sum(len(v) for v in ip3_cfg.verifiable_groups.values()) == 66
    expected_clique_t = (
        set(ip3_cfg.verifiable_groups["duration_iat"])
        | set(ip3_cfg.verifiable_groups["rates"])
        | set(ip3_cfg.verifiable_groups["active_idle"])
    )
    assert clique_t == expected_clique_t


def test_schema_40_vs_gbdt_37_and_27_plus_40_67_vs_27_plus_37_64(ip3_cfg: IP3Config) -> None:
    clique_t = set(ip3_cfg.clique_t_27)
    schema_40 = set(ip3_cfg.clique_t_schema_40)
    gbdt_37 = set(ip3_cfg.clique_t_gbdt_predictors_37)
    v_urg = set(ip3_cfg.constant_zero_urg_3)

    assert len(ip3_cfg.schema_universe_67) == 67
    assert len(schema_40) == 40
    assert len(clique_t | schema_40) == 67
    assert len(clique_t & schema_40) == 0

    assert len(ip3_cfg.gbdt_universe_64) == 64
    assert len(gbdt_37) == 37
    assert len(clique_t | gbdt_37) == 64
    assert len(clique_t & gbdt_37) == 0

    # Exact difference between 40-col schema contract and 37-col GBDT matrix is the 3 URG features
    assert schema_40 - gbdt_37 == v_urg
    assert gbdt_37 < schema_40


def test_urg_features_preserved_in_schema_but_excluded_from_all_gbdt_matrices(
    ip3_cfg: IP3Config,
) -> None:
    v_urg = set(ip3_cfg.constant_zero_urg_3)

    assert v_urg < set(ip3_cfg.schema_universe_67)
    assert v_urg < set(ip3_cfg.clique_t_schema_40)
    assert v_urg.isdisjoint(ip3_cfg.gbdt_universe_64)
    assert v_urg.isdisjoint(ip3_cfg.clique_t_gbdt_predictors_37)

    df = _make_clean_flow_df(ip3_cfg)
    prepared = extract_schema_and_gbdt_matrices(df, ip3_cfg)
    assert isinstance(prepared, PreparedFeatureMatrices)
    assert v_urg < set(prepared.schema_df.columns)
    assert set(prepared.urg_df.columns) == v_urg
    assert v_urg.isdisjoint(prepared.gbdt_df.columns)
    assert list(prepared.gbdt_df.columns) == list(ip3_cfg.gbdt_universe_64)


def test_target_feature_never_in_own_predictors_all_63_full_and_27_cross(
    ip3_cfg: IP3Config,
) -> None:
    v_urg = set(ip3_cfg.constant_zero_urg_3)
    v_nonver = set(ip3_cfg.non_verifiable_10)
    clique_t = set(ip3_cfg.clique_t_27)

    for target in ip3_cfg.active_targets_63:
        preds = get_full_gbdt_predictors_for(target, ip3_cfg)
        assert len(preds) == 63
        assert target not in preds
        assert "protocol" in preds
        assert v_urg.isdisjoint(preds)
        assert v_nonver.isdisjoint(preds)

    for target in ip3_cfg.clique_t_27:
        preds = get_cross_gbdt_predictors_for(target, ip3_cfg)
        assert len(preds) == 37
        assert target not in preds
        assert "protocol" in preds
        assert clique_t.isdisjoint(preds)
        assert v_urg.isdisjoint(preds)
        assert v_nonver.isdisjoint(preds)

    # Reject URG or non-verifiable as GBDT targets
    with pytest.raises(ValueError, match="active GBDT target"):
        get_full_gbdt_predictors_for("fwd_urg_flags", ip3_cfg)
    with pytest.raises(ValueError, match="active GBDT target"):
        get_full_gbdt_predictors_for("subflow_fwd_pkts", ip3_cfg)
    with pytest.raises(ValueError, match="Clique T"):
        get_cross_gbdt_predictors_for("tot_fwd_pkts", ip3_cfg)


def test_extract_matrices_blocks_forbidden_columns_and_isolates_non_verifiable(
    ip3_cfg: IP3Config,
) -> None:
    df = _make_clean_flow_df(ip3_cfg, n_rows=3)
    prepared = extract_schema_and_gbdt_matrices(df, ip3_cfg)
    assert prepared.schema_df.shape == (3, 67)
    assert prepared.gbdt_df.shape == (3, 64)
    assert prepared.urg_df.shape == (3, 3)
    assert prepared.non_verifiable_present == ip3_cfg.non_verifiable_10
    assert set(ip3_cfg.non_verifiable_10).isdisjoint(prepared.schema_df.columns)
    assert set(ip3_cfg.non_verifiable_10).isdisjoint(prepared.gbdt_df.columns)

    for forbidden_col in (
        "src_ip",
        "dst_ip",
        "label_binary",
        "verification_status",
        "weekly_group_id",
        "four_way_split",
        "is_injected_row",
    ):
        bad_df = df.copy()
        bad_df[forbidden_col] = "leak"
        with pytest.raises(ValueError, match="Forbidden"):
            extract_schema_and_gbdt_matrices(bad_df, ip3_cfg)


def test_t1_test_split_guard_blocks_test_rows_and_allows_dev_splits() -> None:
    assert_no_test_split_in_t1(["train", "val_select", "val_calib"])
    with pytest.raises(ValueError, match="test"):
        assert_no_test_split_in_t1(["train", "val_select", "test"])


def test_rule_result_protocol_conformal_meta_and_reliability_output_validation(
    ip3_cfg: IP3Config,
) -> None:
    n = 3
    rule_ids = tuple(f"R{i:02d}" for i in range(1, 49))
    valid_res = RuleEvaluationResult(
        violations=np.zeros((n, 48), dtype=np.float32),
        rule_ids=rule_ids,
        feature_names=ip3_cfg.verifiable_66,
        feature_suspicion=np.zeros((n, 66), dtype=np.float32),
        feature_violation_count=np.zeros((n, 66), dtype=np.int32),
        r33_enabled=False,
        rules_sha256="0" * 64,
    )
    assert valid_res.violations.shape == (n, 48)
    assert valid_res.feature_suspicion.shape == (n, 66)

    # Structural Protocol conformance check (for Ömer's Task 2 engine)
    class _DummyRuleEngine:
        @property
        def rule_ids(self) -> tuple[str, ...]:
            return rule_ids

        @property
        def enable_r33(self) -> bool:
            return False

        @property
        def rules_sha256(self) -> str:
            return "0" * 64

        def evaluate(
            self, df: pd.DataFrame, *, enable_r33: bool | None = None
        ) -> RuleEvaluationResult:
            return valid_res

    assert isinstance(_DummyRuleEngine(), RuleEngineProtocol)

    # Out-of-range suspicion must fail fast
    with pytest.raises(ValueError, match="feature_suspicion"):
        RuleEvaluationResult(
            violations=np.zeros((n, 48), dtype=np.float32),
            rule_ids=rule_ids,
            feature_names=ip3_cfg.verifiable_66,
            feature_suspicion=np.full((n, 66), 1.5, dtype=np.float32),
            feature_violation_count=np.zeros((n, 66), dtype=np.int32),
            r33_enabled=False,
            rules_sha256="0" * 64,
        )

    # C2 must NEVER be flagged as theoretically guaranteed
    c2_ok = ConformalMethodMeta(
        method_id="C2",
        theoretical_status="exploratory_heuristic",
        is_theoretically_guaranteed=False,
        w_cap=10.0,
    )
    assert c2_ok.is_theoretically_guaranteed is False
    with pytest.raises(ValueError, match="exploratory"):
        ConformalMethodMeta(
            method_id="C2",
            theoretical_status="exploratory_heuristic",
            is_theoretically_guaranteed=True,
            w_cap=10.0,
        )

    # ReliabilityOutput (IP3 -> IP4 contract) validation
    out = ReliabilityOutput(
        feature_names_66=ip3_cfg.verifiable_66,
        r_matrix=np.full((n, 66), 0.9, dtype=np.float32),
        u_score=np.full((n,), 0.1, dtype=np.float32),
        p_values_full=np.full((n, 66), 0.5, dtype=np.float32),
        p_values_cross=np.full((n, 27), 0.5, dtype=np.float32),
        g_hat=np.zeros((n, 66), dtype=np.float32),
        sigma_hat=np.ones((n, 66), dtype=np.float32),
        conformal_intervals_95=np.zeros((n, 66, 2), dtype=np.float32),
        root_cause_top3_features=[("flow_duration", "flow_byts_s", "flow_pkts_s")] * n,
        root_cause_top3_groups=[("duration_iat", "rates", "fwd_bwd_counts")] * n,
        non_verifiable_features=ip3_cfg.non_verifiable_10,
        provenance={"conformal_method": "C0", "r33_enabled": False},
    )
    assert out.conformal_intervals_95.shape == (n, 66, 2)
    assert len(out.non_verifiable_features) == 10


def test_config_rejects_tampered_c2_guarantee_and_isotonic_and_missing_cols(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    raw_text = CONFIG_PATH.read_text(encoding="utf-8")

    # Tampered C2 guaranteed flag must fail fast
    bad_c2 = tmp_path / "bad_c2.yaml"
    bad_c2.write_text(
        raw_text.replace("c2_is_theoretically_guaranteed: false", "c2_is_theoretically_guaranteed: true"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="D-IP3-3"):
        load_ip3_config(bad_c2)

    # Tampered isotonic combiner flag must fail fast
    bad_iso = tmp_path / "bad_iso.yaml"
    bad_iso.write_text(
        raw_text.replace("forbid_isotonic: true", "forbid_isotonic: false"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Isotonic"):
        load_ip3_config(bad_iso)

    # Missing required column in runtime input must fail fast
    incomplete_df = _make_clean_flow_df(ip3_cfg, n_rows=2).drop(columns=["protocol"])
    with pytest.raises(ValueError, match="Missing required IP3 schema"):
        extract_schema_and_gbdt_matrices(incomplete_df, ip3_cfg)

    # Duplicate rule IDs in RuleEvaluationResult must fail fast
    dup_ids = ("R01",) * 48
    with pytest.raises(ValueError, match="unique"):
        RuleEvaluationResult(
            violations=np.zeros((2, 48), dtype=np.float32),
            rule_ids=dup_ids,
            feature_names=ip3_cfg.verifiable_66,
            feature_suspicion=np.zeros((2, 66), dtype=np.float32),
            feature_violation_count=np.zeros((2, 66), dtype=np.int32),
            r33_enabled=False,
            rules_sha256="0" * 64,
        )

