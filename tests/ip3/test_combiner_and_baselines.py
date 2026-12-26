"""Task 6 TDD tests: Logistic Regression ReliabilityCombiner (Eqs. 4 & 8) and clean-train anomaly baselines."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip3.config import IP3Config, load_ip3_config
from sezgi.ip3.interfaces import (
    ConformalMethodMeta,
    ConformalResult,
    RootCauseResult,
    RuleEvaluationResult,
)


@pytest.fixture(scope="module")
def ip3_cfg() -> IP3Config:
    return load_ip3_config(Path("configs/ip3.yaml"))


def _make_clean_verifiable_df(cfg: IP3Config, n_rows: int = 160, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    data: dict[str, np.ndarray] = {}
    for col in cfg.schema_universe_67:
        if col == "protocol":
            data[col] = rng.choice([6, 17], size=n_rows, p=[0.7, 0.3]).astype(np.int64)
        elif col in cfg.constant_zero_urg_3:
            data[col] = np.zeros(n_rows, dtype=np.float64)
        else:
            data[col] = np.abs(rng.normal(loc=100.0, scale=15.0, size=n_rows))
    return pd.DataFrame(data)


def _make_mock_upstream_outputs(
    cfg: IP3Config,
    n_rows: int,
    corrupted_mask: np.ndarray,
    *,
    nonfinite_mask: np.ndarray | None = None,
    seed: int = 11,
) -> tuple[RuleEvaluationResult, ConformalResult, RootCauseResult, np.ndarray, np.ndarray]:
    """Generate coherent synthetic Rule/Conformal/DAG outputs where corrupted cells have strong anomaly evidence."""
    rng = np.random.default_rng(seed)
    n_feat = len(cfg.verifiable_66)
    n_cross = len(cfg.clique_t_27)

    # Clean cells: near-zero suspicion, high p-value, small residual; corrupted: high suspicion, tiny p, big residual
    rule_susp = np.where(
        corrupted_mask,
        rng.uniform(0.65, 1.0, size=(n_rows, n_feat)),
        rng.uniform(0.0, 0.05, size=(n_rows, n_feat)),
    ).astype(np.float32)
    rule_cnt = np.where(corrupted_mask, rng.integers(1, 5, size=(n_rows, n_feat)), 0).astype(np.int32)
    rule_res = RuleEvaluationResult(
        violations=np.zeros((n_rows, 48), dtype=np.float32),
        rule_ids=tuple(f"R{i:02d}" for i in range(1, 49)),
        feature_names=cfg.verifiable_66,
        feature_suspicion=rule_susp,
        feature_violation_count=rule_cnt,
        r33_enabled=False,
        rules_sha256="a" * 64,
    )

    p_full = np.where(
        corrupted_mask,
        rng.uniform(1e-4, 0.015, size=(n_rows, n_feat)),
        rng.uniform(0.15, 0.99, size=(n_rows, n_feat)),
    ).astype(np.float64)
    p_cross = np.full((n_rows, n_cross), 0.75, dtype=np.float64)
    for k, feat in enumerate(cfg.clique_t_27):
        j = cfg.verifiable_66.index(feat)
        p_cross[:, k] = np.where(
            corrupted_mask[:, j],
            rng.uniform(1e-4, 0.01, size=n_rows),
            rng.uniform(0.20, 0.99, size=n_rows),
        )

    intervals = np.zeros((n_rows, n_feat, 2), dtype=np.float32)
    intervals[:, :, 1] = 1.0
    conf_res = ConformalResult(
        method_meta=ConformalMethodMeta(
            method_id="C1",
            theoretical_status="protocol_mondrian_reference",
            is_theoretically_guaranteed=True,
            w_cap=None,
        ),
        p_values_full=p_full,
        p_values_cross=p_cross,
        conformal_intervals_95=intervals,
    )

    dag_root = np.where(
        corrupted_mask,
        rng.uniform(0.5, 1.0, size=(n_rows, n_feat)),
        rng.uniform(0.0, 0.05, size=(n_rows, n_feat)),
    ).astype(np.float32)
    dag_desc = np.where(corrupted_mask, 0.6, 0.01).astype(np.float32)
    dag_par = np.where(corrupted_mask, 0.4, 0.01).astype(np.float32)
    rc_res = RootCauseResult(
        dag_root_score=dag_root,
        dag_desc_anom_frac=dag_desc,
        dag_parent_anom_max=dag_par,
        top3_features=[("flow_duration", "flow_byts_s", "flow_pkts_s")] * n_rows,
        top3_groups=[("duration_iat", "rates", "packet_counts")] * n_rows,
    )

    s_full = np.where(
        corrupted_mask,
        rng.uniform(8.0, 40.0, size=(n_rows, n_feat)),
        rng.uniform(0.0, 1.5, size=(n_rows, n_feat)),
    ).astype(np.float32)
    x_ver = np.abs(rng.normal(50.0, 10.0, size=(n_rows, n_feat))).astype(np.float64)
    for urg in cfg.constant_zero_urg_3:
        x_ver[:, cfg.verifiable_66.index(urg)] = 0.0

    if nonfinite_mask is not None and nonfinite_mask.any():
        x_ver[nonfinite_mask] = np.nan
        s_full[nonfinite_mask] = np.inf

    return rule_res, conf_res, rc_res, s_full, x_ver


def test_evidence_matrix_shape_finiteness_and_cross_group_ablation_flag(ip3_cfg: IP3Config) -> None:
    from sezgi.ip3.combiner import EVIDENCE_FEATURE_NAMES, build_evidence_matrix

    assert len(EVIDENCE_FEATURE_NAMES) == 10
    corrupted = np.zeros((12, 66), dtype=bool)
    idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
    corrupted[0, idx_dur] = True
    nonfin = np.zeros((12, 66), dtype=bool)
    nonfin[1, 3] = True

    rule_res, conf_res, rc_res, s_full, x_ver = _make_mock_upstream_outputs(
        ip3_cfg, 12, corrupted, nonfinite_mask=nonfin
    )

    ev_on = build_evidence_matrix(rule_res, conf_res, rc_res, s_full, x_ver, ip3_cfg, use_cross_group=True)
    ev_off = build_evidence_matrix(rule_res, conf_res, rc_res, s_full, x_ver, ip3_cfg, use_cross_group=False)

    assert ev_on.shape == (12, 66, 10)
    assert ev_off.shape == (12, 66, 10)
    assert np.all(np.isfinite(ev_on))
    assert np.all(np.isfinite(ev_off))

    cross_col = EVIDENCE_FEATURE_NAMES.index("neg_log_p_cross_or_1")
    nonfin_col = EVIDENCE_FEATURE_NAMES.index("is_nonfinite")
    # Clique-T feature gets positive -log(p_cross) when enabled, strictly 0.0 when disabled
    assert ev_on[0, idx_dur, cross_col] > 3.0
    assert np.all(ev_off[:, :, cross_col] == 0.0)
    # Non-Clique-T feature always has 0.0 in cross-group channel
    idx_non_ct = ip3_cfg.verifiable_66.index("tot_fwd_pkts")
    assert np.all(ev_on[:, idx_non_ct, cross_col] == 0.0)
    # Non-finite cell flagged cleanly without NaN/inf leakage into evidence vector
    assert ev_on[1, 3, nonfin_col] == 1.0
    assert ev_on[0, 3, nonfin_col] == 0.0


def test_combiner_r_bounds_u_score_exact_max_and_urg_deterministic_override(ip3_cfg: IP3Config) -> None:
    from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix

    rng = np.random.default_rng(42)
    n_tr = 80
    y_tr = rng.random((n_tr, 66)) < 0.08
    rule_tr, conf_tr, rc_tr, s_tr, x_tr = _make_mock_upstream_outputs(ip3_cfg, n_tr, y_tr, seed=101)
    ev_tr = build_evidence_matrix(rule_tr, conf_tr, rc_tr, s_tr, x_tr, ip3_cfg, use_cross_group=True)

    comb = ReliabilityCombiner(ip3_cfg, use_cross_group=True, seed=42)
    comb.fit(
        ev_tr,
        y_tr.astype(np.int8),
        splits=np.full(n_tr, "train", dtype=object),
    )

    # Evaluate on fresh probe with 1 clean row, 1 corrupted flow_duration row, and 1 anomalous URG row
    y_eval = np.zeros((3, 66), dtype=bool)
    idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
    idx_urg = ip3_cfg.verifiable_66.index("fwd_urg_flags")
    y_eval[1, idx_dur] = True

    rule_ev, conf_ev, rc_ev, s_ev, x_ev = _make_mock_upstream_outputs(ip3_cfg, 3, y_eval, seed=202)
    # Inject non-zero URG on row 2 while keeping its mock upstream evidence clean to prove deterministic R10 override!
    x_ev[2, idx_urg] = 1.0
    ev_eval = build_evidence_matrix(rule_ev, conf_ev, rc_ev, s_ev, x_ev, ip3_cfg, use_cross_group=True)

    r_mat, u_score = comb.predict_reliability(ev_eval, x_verifiable=x_ev)
    assert r_mat.shape == (3, 66)
    assert u_score.shape == (3,)
    assert np.all(np.isfinite(r_mat)) and np.all(np.isfinite(u_score))
    assert float(np.min(r_mat)) >= 0.0 and float(np.max(r_mat)) <= 1.0
    assert float(np.min(u_score)) >= 0.0 and float(np.max(u_score)) <= 1.0
    # Eq. 8 exactness: U(x_i) == max_j (1 - r_j(x_i))
    assert np.allclose(u_score, np.max(1.0 - r_mat, axis=1), atol=1e-6)
    # Corrupted cell reliability << clean cell reliability
    assert r_mat[1, idx_dur] < 0.25
    assert r_mat[0, idx_dur] > 0.75
    # Deterministic R10 URG override forces r == 0.0 and U == 1.0 on row 2
    assert r_mat[2, idx_urg] == 0.0
    assert u_score[2] == pytest.approx(1.0)


def test_combiner_forbids_isotonic_and_flags_identity_calibration_and_split_guards(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix

    rng = np.random.default_rng(7)
    n_tr, n_vs, n_vc = 60, 40, 40
    y_tr = rng.random((n_tr, 66)) < 0.10
    y_vs = rng.random((n_vs, 66)) < 0.10
    y_vc = rng.random((n_vc, 66)) < 0.10

    r1, c1, rc1, s1, x1 = _make_mock_upstream_outputs(ip3_cfg, n_tr, y_tr, seed=1)
    r2, c2, rc2, s2, x2 = _make_mock_upstream_outputs(ip3_cfg, n_vs, y_vs, seed=2)
    r3, c3, rc3, s3, x3 = _make_mock_upstream_outputs(ip3_cfg, n_vc, y_vc, seed=3)
    ev_tr = build_evidence_matrix(r1, c1, rc1, s1, x1, ip3_cfg)
    ev_vs = build_evidence_matrix(r2, c2, rc2, s2, x2, ip3_cfg)
    ev_vc = build_evidence_matrix(r3, c3, rc3, s3, x3, ip3_cfg)

    comb = ReliabilityCombiner(ip3_cfg, seed=42)

    # Split & source guards on fit()
    for bad_split in ("val_calib", "val_select", "test"):
        with pytest.raises(ValueError, match="train"):
            comb.fit(ev_tr, y_tr.astype(np.int8), splits=np.full(n_tr, bad_split, dtype=object))
    with pytest.raises(ValueError, match="extractor_a"):
        comb.fit(
            ev_tr,
            y_tr.astype(np.int8),
            splits=np.full(n_tr, "train", dtype=object),
            source_name="extractor_a",
        )
    with pytest.raises(ValueError, match="val_select"):
        comb.fit(
            ev_tr,
            y_tr.astype(np.int8),
            splits=np.full(n_tr, "train", dtype=object),
            evidence_val_select=ev_vs,
            y_val_select=y_vs.astype(np.int8),
            splits_val_select=np.full(n_vs, "test", dtype=object),
        )

    # Fit with C selection strictly on val_select
    comb.fit(
        ev_tr,
        y_tr.astype(np.int8),
        splits=np.full(n_tr, "train", dtype=object),
        evidence_val_select=ev_vs,
        y_val_select=y_vs.astype(np.int8),
        splits_val_select=np.full(n_vs, "val_select", dtype=object),
    )
    assert comb.selected_c in ip3_cfg.combiner_c_grid
    # Before post-calibration, explicitly flagged as uncalibrated Identity!
    assert comb.post_calibrator_method == "identity"
    assert comb.is_post_calibrated is False

    # Isotonic must ALWAYS raise ValueError
    with pytest.raises(ValueError, match="(?i)isotonic"):
        comb.calibrate_post_hoc(
            ev_vs,
            y_vs.astype(np.int8),
            ev_vc,
            y_vc.astype(np.int8),
            splits_val_select=np.full(n_vs, "val_select", dtype=object),
            splits_val_calib=np.full(n_vc, "val_calib", dtype=object),
            candidate_methods=("identity", "isotonic"),
        )

    # Split guard on calibrate_post_hoc rejects 'test'
    with pytest.raises(ValueError, match="val_calib"):
        comb.calibrate_post_hoc(
            ev_vs,
            y_vs.astype(np.int8),
            ev_vc,
            y_vc.astype(np.int8),
            splits_val_select=np.full(n_vs, "val_select", dtype=object),
            splits_val_calib=np.full(n_vc, "test", dtype=object),
        )

    # Transfer audit across identity / platt / temperature
    audit_df = comb.calibrate_post_hoc(
        ev_vs,
        y_vs.astype(np.int8),
        ev_vc,
        y_vc.astype(np.int8),
        splits_val_select=np.full(n_vs, "val_select", dtype=object),
        splits_val_calib=np.full(n_vc, "val_calib", dtype=object),
    )
    assert set(audit_df["method"]) == {"identity", "platt", "temperature"}
    assert comb.post_calibrator_method in {"identity", "platt", "temperature"}
    assert comb.is_post_calibrated == (comb.post_calibrator_method != "identity")

    # Force failed transfer (flipped labels on val_calib) -> MUST safely retain Identity with is_post_calibrated=False
    comb.calibrate_post_hoc(
        ev_vs,
        y_vs.astype(np.int8),
        ev_vc,
        (~y_vc).astype(np.int8),
        splits_val_select=np.full(n_vs, "val_select", dtype=object),
        splits_val_calib=np.full(n_vc, "val_calib", dtype=object),
    )
    assert comb.post_calibrator_method == "identity"
    assert comb.is_post_calibrated is False
    assert comb.post_calibration_status == "uncalibrated_identity_raw_scores"

    # Joblib round-trip determinism & config_hash guard
    out = tmp_path / "combiner.joblib"
    comb.save(out)
    loaded = ReliabilityCombiner.load(out, ip3_cfg)
    r_a, u_a = comb.predict_reliability(ev_vs, x_verifiable=x2)
    r_b, u_b = loaded.predict_reliability(ev_vs, x_verifiable=x2)
    assert np.allclose(r_a, r_b)
    assert np.allclose(u_a, u_b)

    tampered = replace(ip3_cfg, config_hash="0" * 64)
    with pytest.raises(ValueError, match="Config hash mismatch"):
        ReliabilityCombiner.load(out, tampered)


def test_baselines_fit_only_on_clean_train_detect_anomalies_and_roundtrip(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.baselines import (
        FeatureZScoreBaseline,
        IsolationForestBaseline,
        MahalanobisBaseline,
    )

    df_tr = _make_clean_verifiable_df(ip3_cfg, n_rows=200, seed=42)
    pair_ids = np.array([f"monday:p_{i}" for i in range(len(df_tr))], dtype=object)
    # Inject natural_b_error & NaN on first two train rows to verify Karar 1 masking
    df_tr_dirty = df_tr.copy()
    df_tr_dirty.loc[0, "flow_duration"] = 1e12
    df_tr_dirty.loc[1, "flow_byts_s"] = np.inf
    masks = FeatureReliabilityMasks(
        non_verifiable_features=frozenset(ip3_cfg.non_verifiable_10),
        verified_pair_ids=frozenset([pair_ids[0]]),
        cell_status={(str(pair_ids[0]), "flow_duration"): "natural_b_error"},
    )

    # Probe batch: row 0 clean, row 1 extreme outlier, row 2 NaN cell, row 3 non-zero URG
    df_eval = _make_clean_verifiable_df(ip3_cfg, n_rows=4, seed=99)
    df_eval.loc[1, "flow_duration"] = 1e9
    df_eval.loc[1, "flow_byts_s"] = 1e9
    df_eval.loc[2, "pkt_len_mean"] = np.nan
    df_eval.loc[3, "fwd_urg_flags"] = 3.0

    baselines = [
        ("zscore", FeatureZScoreBaseline(ip3_cfg)),
        ("iforest", IsolationForestBaseline(ip3_cfg, n_estimators=50, seed=42)),
        ("mahalanobis", MahalanobisBaseline(ip3_cfg)),
    ]

    for name, det in baselines:
        # Must reject test / val_calib / val_select splits
        for bad_split in ("test", "val_calib", "val_select"):
            with pytest.raises(ValueError, match="train"):
                det.fit(df_tr_dirty, splits=np.full(len(df_tr_dirty), bad_split, dtype=object))

        det.fit(
            df_tr_dirty,
            splits=np.full(len(df_tr_dirty), "train", dtype=object),
            pair_ids=pair_ids,
            reliability_masks=masks,
        )
        scores = det.score_flows(df_eval)
        assert scores.shape == (4,)
        assert np.all(np.isfinite(scores)), f"{name} returned non-finite flow score!"
        # Extreme outlier, NaN row, and non-zero URG row must all rank strictly above clean row 0
        assert scores[1] > scores[0], f"{name} failed to flag extreme outlier"
        assert scores[2] > scores[0], f"{name} failed to flag NaN cell"
        assert scores[3] > scores[0], f"{name} failed to flag non-zero URG"

        if isinstance(det, FeatureZScoreBaseline):
            cell_scores = det.score_cells(df_eval)
            assert cell_scores.shape == (4, 66)
            assert np.all(np.isfinite(cell_scores))
            idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
            idx_pm = ip3_cfg.verifiable_66.index("pkt_len_mean")
            idx_urg = ip3_cfg.verifiable_66.index("fwd_urg_flags")
            assert cell_scores[1, idx_dur] > cell_scores[0, idx_dur]
            assert cell_scores[2, idx_pm] > cell_scores[0, idx_pm]
            assert cell_scores[3, idx_urg] > cell_scores[0, idx_urg]

        # Save / load round-trip determinism + config_hash check
        p = tmp_path / f"{name}.joblib"
        det.save(p)
        loaded = type(det).load(p, ip3_cfg)
        assert np.allclose(scores, loaded.score_flows(df_eval))

        tampered = replace(ip3_cfg, config_hash="0" * 64)
        with pytest.raises(ValueError, match="Config hash mismatch"):
            type(det).load(p, tampered)


def test_combiner_karar1_negative_label_masking_and_unfitted_guards(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.baselines import (
        FeatureZScoreBaseline,
        IsolationForestBaseline,
        MahalanobisBaseline,
    )
    from sezgi.ip3.combiner import EVIDENCE_FEATURE_NAMES, ReliabilityCombiner, build_evidence_matrix

    # Unfitted guards
    comb = ReliabilityCombiner(ip3_cfg, seed=42)
    with pytest.raises(RuntimeError, match="fit"):
        comb.predict_reliability(np.zeros((2, 66, 10), dtype=np.float32))
    with pytest.raises(RuntimeError, match="unfitted"):
        comb.save(tmp_path / "unfitted_comb.joblib")

    df_probe = _make_clean_verifiable_df(ip3_cfg, n_rows=2, seed=5)
    for det in (
        FeatureZScoreBaseline(ip3_cfg),
        IsolationForestBaseline(ip3_cfg, n_estimators=10),
        MahalanobisBaseline(ip3_cfg),
    ):
        with pytest.raises(RuntimeError, match="fit"):
            det.score_flows(df_probe)
        with pytest.raises(RuntimeError, match="unfitted"):
            det.save(tmp_path / "unfitted_det.joblib")

    # Masked cells (y == -1) excluded cleanly during combiner fit even if their evidence contains NaN
    rng = np.random.default_rng(13)
    y_tr = (rng.random((40, 66)) < 0.10).astype(np.int8)
    r_tr, c_tr, rc_tr, s_tr, x_tr = _make_mock_upstream_outputs(ip3_cfg, 40, y_tr.astype(bool), seed=13)
    ev_tr = build_evidence_matrix(r_tr, c_tr, rc_tr, s_tr, x_tr, ip3_cfg)
    y_tr[0, :5] = -1
    ev_tr[0, :5, 0] = np.nan

    comb.fit(ev_tr, y_tr, splits=np.full(40, "train", dtype=object))
    weights = comb.feature_weights()
    assert tuple(weights.keys()) == EVIDENCE_FEATURE_NAMES
    assert all(np.isfinite(v) for v in weights.values())


def test_leakage_empty_nan_inf_single_class_insufficient_sample_and_fair_comparison(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.baselines import (
        FeatureZScoreBaseline,
        IsolationForestBaseline,
        MahalanobisBaseline,
    )
    from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix

    # 1. Mixed-split leakage (train + val_select / val_calib / test) MUST fail across all baselines & combiner
    df_tr = _make_clean_verifiable_df(ip3_cfg, n_rows=40, seed=7)
    for leak_split in ("val_select", "val_calib", "test"):
        mixed = np.array(["train"] * 39 + [leak_split], dtype=object)
        for det in (
            FeatureZScoreBaseline(ip3_cfg),
            IsolationForestBaseline(ip3_cfg, n_estimators=20, seed=42),
            MahalanobisBaseline(ip3_cfg),
        ):
            with pytest.raises(ValueError, match="train"):
                det.fit(df_tr, splits=mixed)

        comb_leak = ReliabilityCombiner(ip3_cfg, seed=42)
        with pytest.raises(ValueError, match="train"):
            comb_leak.fit(np.zeros((40, 66, 10), dtype=np.float32), np.zeros((40, 66), dtype=np.int8), splits=mixed)

    # 2. Forbidden metadata / label column at baseline inference MUST fail closed
    z_det = FeatureZScoreBaseline(ip3_cfg).fit(df_tr, splits=np.full(40, "train", dtype=object))
    if_det = IsolationForestBaseline(ip3_cfg, n_estimators=20, seed=42).fit(df_tr, splits=np.full(40, "train", dtype=object))
    mh_det = MahalanobisBaseline(ip3_cfg).fit(df_tr, splits=np.full(40, "train", dtype=object))
    df_with_label = df_tr.iloc[:3].copy()
    df_with_label["label_binary"] = 1
    for det in (z_det, if_det, mh_det):
        with pytest.raises(ValueError, match="Forbidden"):
            det.score_flows(df_with_label)

    # 3. Empty cells, empty DataFrames, insufficient sample size
    empty_df = df_tr.iloc[:0].copy()
    for det in (
        FeatureZScoreBaseline(ip3_cfg),
        IsolationForestBaseline(ip3_cfg, n_estimators=10),
        MahalanobisBaseline(ip3_cfg),
    ):
        with pytest.raises(ValueError, match="at least"):
            det.fit(empty_df, splits=np.zeros(0, dtype=object))
    # Mahalanobis requires >= 2 rows for covariance
    with pytest.raises(ValueError, match="at least 2"):
        MahalanobisBaseline(ip3_cfg).fit(df_tr.iloc[:1], splits=np.array(["train"], dtype=object))
    # Empty inference batch returns clean empty arrays without crashing
    assert z_det.score_flows(empty_df).shape == (0,)
    assert z_det.score_cells(empty_df).shape == (0, 66)
    assert if_det.score_flows(empty_df).shape == (0,)
    assert mh_det.score_flows(empty_df).shape == (0,)

    # 4. All-NaN / +-Inf column during training + mixed NaN/+inf/-inf at inference
    df_nan_col = df_tr.copy()
    df_nan_col["flow_byts_s"] = np.nan
    df_nan_col.loc[0, "flow_pkts_s"] = np.inf
    df_nan_col.loc[1, "flow_pkts_s"] = -np.inf
    df_eval_bad = df_tr.iloc[:3].copy()
    df_eval_bad.loc[1, "flow_duration"] = np.inf
    df_eval_bad.loc[2, "pkt_len_mean"] = -np.inf
    df_eval_bad.loc[2, "flow_byts_s"] = np.nan
    for det in (
        FeatureZScoreBaseline(ip3_cfg),
        IsolationForestBaseline(ip3_cfg, n_estimators=20, seed=42),
        MahalanobisBaseline(ip3_cfg),
    ):
        det.fit(df_nan_col, splits=np.full(len(df_nan_col), "train", dtype=object))
        sc = det.score_flows(df_eval_bad)
        assert sc.shape == (3,) and np.all(np.isfinite(sc))
        assert sc[1] > sc[0] and sc[2] > sc[0]

    # 5. Single-class & all-masked (-1) combiner scenarios + explicit no-coverage-guarantee metadata
    comb = ReliabilityCombiner(ip3_cfg, seed=42)
    assert comb.has_theoretical_coverage_guarantee is False
    assert comb.coverage_guarantee_scope == "none_learned_reliability_score_only"

    ev_dummy = np.zeros((10, 66, 10), dtype=np.float32)
    for bad_y in (
        np.full((10, 66), -1, dtype=np.int8),  # all masked -> 0 valid cells
        np.zeros((10, 66), dtype=np.int8),     # single class 0
        np.ones((10, 66), dtype=np.int8),      # single class 1
    ):
        with pytest.raises(ValueError, match="clean \\(0\\) and erroneous \\(1\\)"):
            comb.fit(ev_dummy, bad_y, splits=np.full(10, "train", dtype=object))

    # Single-class val_select during C selection & post-calibration -> gracefully retains Identity without crash
    rng = np.random.default_rng(55)
    y_tr = (rng.random((30, 66)) < 0.10).astype(np.int8)
    r_tr, c_tr, rc_tr, s_tr, x_tr = _make_mock_upstream_outputs(ip3_cfg, 30, y_tr.astype(bool), seed=55)
    ev_tr = build_evidence_matrix(r_tr, c_tr, rc_tr, s_tr, x_tr, ip3_cfg)
    y_single_vs = np.zeros((10, 66), dtype=np.int8)
    r_vs, c_vs, rc_vs, s_vs, x_vs = _make_mock_upstream_outputs(ip3_cfg, 10, np.zeros((10, 66), dtype=bool), seed=56)
    ev_vs = build_evidence_matrix(r_vs, c_vs, rc_vs, s_vs, x_vs, ip3_cfg)

    comb.fit(
        ev_tr,
        y_tr,
        splits=np.full(30, "train", dtype=object),
        evidence_val_select=ev_vs,
        y_val_select=y_single_vs,
        splits_val_select=np.full(10, "val_select", dtype=object),
    )
    post_audit = comb.calibrate_post_hoc(
        ev_vs,
        y_single_vs,
        ev_vs,
        y_single_vs,
        splits_val_select=np.full(10, "val_select", dtype=object),
        splits_val_calib=np.full(10, "val_calib", dtype=object),
    )
    assert comb.post_calibrator_method == "identity"
    assert comb.is_post_calibrated is False
    assert (post_audit["val_calib_shared_with_conformal_pool"] == True).all()
    assert (post_audit["has_theoretical_coverage_guarantee"] == False).all()

    # Empty inference batch on fitted combiner
    r_empty, u_empty = comb.predict_reliability(np.zeros((0, 66, 10), dtype=np.float32))
    assert r_empty.shape == (0, 66) and u_empty.shape == (0,)

    # 6. Fair comparison contract: identical sample & Karar 1 cell shapes across all 3 baselines and SEZGI combiner
    r_comb, u_comb = comb.predict_reliability(ev_vs, x_verifiable=x_vs)
    df_fair = _make_clean_verifiable_df(ip3_cfg, n_rows=10, seed=56)
    assert u_comb.shape == z_det.score_flows(df_fair).shape == if_det.score_flows(df_fair).shape == mh_det.score_flows(df_fair).shape == (10,)
    assert r_comb.shape == z_det.score_cells(df_fair).shape == (10, 66)


