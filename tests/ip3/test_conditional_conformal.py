"""TDD unit tests for IP3 Task 4: Conditional OOF Regressors, Karar 1 Masking, URG Exclusion, and Checkpointing."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip3.conditional import (
    ConditionalRegressorSuite,
    DegenerateConstantEstimator,
    SignedLogTransformer,
    apply_karar1_training_masks,
    build_group_kfold_splits,
    subsample_train_by_sessions,
)
from sezgi.ip3.config import IP3Config, load_ip3_config
from sezgi.ip3.interfaces import ConditionalEstimatorProtocol, ConditionalPrediction

CONFIG_PATH = Path("configs/ip3.yaml")


@pytest.fixture(scope="module")
def ip3_cfg() -> IP3Config:
    return load_ip3_config(CONFIG_PATH)


def _make_synthetic_train_df(cfg: IP3Config, n_rows: int = 120, seed: int = 42) -> tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    data: dict[str, np.ndarray] = {}
    tot_fwd = rng.integers(1, 20, size=n_rows).astype(np.float64)
    tot_bwd = rng.integers(0, 20, size=n_rows).astype(np.float64)
    dur = rng.uniform(100.0, 50000.0, size=n_rows)
    totlen_fwd = tot_fwd * rng.uniform(40.0, 400.0, size=n_rows)
    totlen_bwd = tot_bwd * rng.uniform(40.0, 400.0, size=n_rows)

    for col in cfg.verifiable_66:
        if col in cfg.constant_zero_urg_3:
            data[col] = np.zeros(n_rows, dtype=np.float64)
        else:
            data[col] = rng.uniform(0.0, 100.0, size=n_rows)

    data["flow_duration"] = dur
    data["tot_fwd_pkts"] = tot_fwd
    data["tot_bwd_pkts"] = tot_bwd
    data["totlen_fwd_pkts"] = totlen_fwd
    data["totlen_bwd_pkts"] = totlen_bwd
    data["flow_byts_s"] = (totlen_fwd + totlen_bwd) / (dur / 1e6)
    data["flow_pkts_s"] = (tot_fwd + tot_bwd) / (dur / 1e6)
    data["fwd_pkts_s"] = tot_fwd / (dur / 1e6)
    data["bwd_pkts_s"] = tot_bwd / (dur / 1e6)
    data["down_up_ratio"] = tot_bwd / tot_fwd

    for col in cfg.non_verifiable_10:
        data[col] = rng.uniform(0.0, 50.0, size=n_rows)
    data["protocol"] = rng.choice([6, 17], size=n_rows).astype(np.int64)

    # 30 distinct sessions (4 rows per session) so GroupKFold has clean multi-row sessions
    group_ids = np.array([f"sess_{i // 4}" for i in range(n_rows)], dtype=object)
    pair_ids = np.array([f"monday:p_{i}" for i in range(n_rows)], dtype=object)
    return pd.DataFrame(data), group_ids, pair_ids


def test_signed_log_transformer_exact_roundtrip_and_nonfinite_safety() -> None:
    y_train = np.array([-50.0, 0.0, 0.0, 10.0, 100.0, 1000.0, 1e6], dtype=np.float64)
    tf = SignedLogTransformer().fit(y_train)
    assert tf.scale_lambda >= 1.0

    y_probe = np.array([-1000.0, -1.5, 0.0, 1.5, 1000.0, 1e7], dtype=np.float64)
    z = tf.transform(y_probe)
    y_rec = tf.inverse_transform(z)
    assert np.allclose(y_rec, y_probe, rtol=1e-6, atol=1e-6)

    z_nf = tf.transform(np.array([np.nan, np.inf, -np.inf], dtype=np.float64))
    assert np.isnan(z_nf[0])
    assert np.isposinf(z_nf[1])
    assert np.isneginf(z_nf[2])


def test_group_kfold_oof_has_zero_session_overlap_across_folds() -> None:
    groups = np.array([f"g_{i // 3}" for i in range(60)], dtype=object)
    folds = build_group_kfold_splits(groups, n_splits=3)
    assert len(folds) == 3
    seen_val = set()
    for tr_idx, va_idx in folds:
        g_tr = set(groups[tr_idx])
        g_va = set(groups[va_idx])
        assert g_tr.isdisjoint(g_va)
        assert seen_val.isdisjoint(set(va_idx.tolist()))
        seen_val.update(va_idx.tolist())
    assert len(seen_val) == len(groups)


def test_karar1_masking_drops_bad_targets_and_nans_bad_predictors(ip3_cfg: IP3Config) -> None:
    df, _, pair_ids = _make_synthetic_train_df(ip3_cfg, n_rows=20)
    gbdt_df = df.loc[:, list(ip3_cfg.gbdt_universe_64)].copy()
    gbdt_df.loc[0, "flow_duration"] = np.inf  # non-finite target -> drop row 0
    gbdt_df.loc[1, "tot_fwd_pkts"] = np.inf   # non-finite predictor -> NaN cell, keep row 1

    masks = FeatureReliabilityMasks(
        non_verifiable_features=frozenset(ip3_cfg.non_verifiable_10),
        verified_pair_ids=frozenset(pair_ids[:5].tolist()),
        cell_status={
            (str(pair_ids[2]), "flow_duration"): "natural_b_error",  # drop row 2
            (str(pair_ids[3]), "flow_duration"): "needs_review",     # drop row 3
            (str(pair_ids[4]), "init_bwd_win_byts"): "needs_review", # NaN predictor cell, keep row 4
        },
    )
    preds = tuple(c for c in ip3_cfg.gbdt_universe_64 if c != "flow_duration")
    keep, x_masked, y_clean, stats = apply_karar1_training_masks(
        gbdt_df=gbdt_df,
        target_col="flow_duration",
        predictor_cols=preds,
        pair_ids=pair_ids,
        reliability_masks=masks,
    )
    # Rows 0 (inf), 2 (b_error), 3 (needs_review) dropped; rows 1 and 4 kept!
    assert not keep[0] and not keep[2] and not keep[3]
    assert keep[1] and keep[4]
    assert stats["n_dropped_nonfinite"] == 1
    assert stats["n_dropped_karar1"] == 2
    assert len(y_clean) == 17

    # Row 1 (now index 0 in kept) has tot_fwd_pkts masked to NaN
    idx_fwd = preds.index("tot_fwd_pkts")
    idx_win = preds.index("init_bwd_win_byts")
    kept_positions = {orig_i: new_i for new_i, orig_i in enumerate(np.where(keep)[0])}
    assert np.isnan(x_masked[kept_positions[1], idx_fwd])
    assert np.isnan(x_masked[kept_positions[4], idx_win])


def test_conditional_suite_rejects_test_or_val_splits_and_excludes_urg_and_target_in_boosters(
    ip3_cfg: IP3Config,
) -> None:
    df, group_ids, pair_ids = _make_synthetic_train_df(ip3_cfg, n_rows=90)
    suite = ConditionalRegressorSuite(ip3_cfg, device="cpu", seed=42)
    assert isinstance(suite, ConditionalEstimatorProtocol)

    # Hard guard: non-train split must fail fast
    bad_splits = np.array(["train"] * 89 + ["test"], dtype=object)
    with pytest.raises(ValueError, match="train"):
        suite.fit(
            df,
            group_ids=group_ids,
            pair_ids=pair_ids,
            splits=bad_splits,
            target_subset_full=("flow_duration",),
            target_subset_cross=("flow_duration",),
            n_estimators_override=8,
        )

    # Fit subset: 2 full targets + 2 Clique-T cross targets
    suite.fit(
        df,
        group_ids=group_ids,
        pair_ids=pair_ids,
        splits=np.array(["train"] * len(df), dtype=object),
        target_subset_full=("flow_duration", "tot_fwd_pkts"),
        target_subset_cross=("flow_duration", "flow_byts_s"),
        n_estimators_override=8,
    )

    v_urg = set(ip3_cfg.constant_zero_urg_3)
    v_nonver = set(ip3_cfg.non_verifiable_10)
    clique_t = set(ip3_cfg.clique_t_27)

    # Inspect actual trained XGBoost booster feature names!
    for target, model in suite.full_models.items():
        assert len(model.predictor_names) == 63
        assert target not in model.predictor_names
        assert v_urg.isdisjoint(model.predictor_names)
        assert v_nonver.isdisjoint(model.predictor_names)
        for booster_feats in model.booster_feature_names():
            assert len(booster_feats) == 63
            assert target not in booster_feats
            assert v_urg.isdisjoint(booster_feats)
            assert v_nonver.isdisjoint(booster_feats)

    for target, model in suite.cross_models.items():
        assert len(model.predictor_names) == 37
        assert target not in model.predictor_names
        assert clique_t.isdisjoint(model.predictor_names)
        assert v_urg.isdisjoint(model.predictor_names)
        assert v_nonver.isdisjoint(model.predictor_names)
        for booster_feats in model.booster_feature_names():
            assert len(booster_feats) == 37
            assert clique_t.isdisjoint(booster_feats)
            assert v_urg.isdisjoint(booster_feats)
            assert v_nonver.isdisjoint(booster_feats)


def test_conditional_checkpoint_resume_determinism_and_nonfinite_prediction(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    df, group_ids, pair_ids = _make_synthetic_train_df(ip3_cfg, n_rows=90, seed=7)
    ckpt_dir = tmp_path / "ckpt_cond"

    # Run 1: fit 1 full target and 1 cross target with checkpointing
    s1 = ConditionalRegressorSuite(ip3_cfg, device="cpu", seed=42)
    s1.fit(
        df,
        group_ids=group_ids,
        pair_ids=pair_ids,
        target_subset_full=("flow_duration",),
        target_subset_cross=("flow_duration",),
        checkpoint_dir=ckpt_dir,
        resume=True,
        n_estimators_override=8,
    )
    assert (ckpt_dir / "full" / "flow_duration.joblib").exists()
    assert (ckpt_dir / "cross" / "flow_duration.joblib").exists()
    assert (ckpt_dir / "checkpoint_manifest.json").exists()

    # Run 2: resume from checkpoint and extend with a second target; first target must be loaded from checkpoint!
    s2 = ConditionalRegressorSuite(ip3_cfg, device="cpu", seed=42)
    s2.fit(
        df,
        group_ids=group_ids,
        pair_ids=pair_ids,
        target_subset_full=("flow_duration", "flow_byts_s"),
        target_subset_cross=("flow_duration", "flow_byts_s"),
        checkpoint_dir=ckpt_dir,
        resume=True,
        n_estimators_override=8,
    )
    assert "flow_duration" in s2.resumed_full_targets
    assert "flow_duration" in s2.resumed_cross_targets
    assert "flow_byts_s" not in s2.resumed_full_targets

    # Save & load round-trip determinism + non-finite target s_j == +inf + URG degenerate rule
    bundle_dir = tmp_path / "saved_bundle"
    s2.save(bundle_dir)
    s_loaded = ConditionalRegressorSuite.load(bundle_dir, ip3_cfg)

    probe = df.iloc[:5].copy()
    probe.loc[probe.index[0], "flow_duration"] = np.nan
    probe.loc[probe.index[1], "fwd_urg_flags"] = 2.0

    pred_orig = s2.predict(probe)
    pred_load = s_loaded.predict(probe)
    assert isinstance(pred_orig, ConditionalPrediction)
    assert pred_orig.s_full.shape == (5, 66)
    assert pred_orig.s_cross.shape == (5, 27)
    assert np.allclose(pred_orig.s_full, pred_load.s_full, equal_nan=True)
    assert np.allclose(pred_orig.s_cross, pred_load.s_cross, equal_nan=True)

    idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
    idx_urg = ip3_cfg.verifiable_66.index("fwd_urg_flags")
    assert np.isposinf(pred_orig.s_full[0, idx_dur])
    assert np.isposinf(pred_orig.s_cross[0, ip3_cfg.clique_t_27.index("flow_duration")])
    # Constant-zero URG feature yields residual == |x_j| / 1.0 == 2.0 on row 1, 0.0 on row 0
    assert pred_orig.s_full[0, idx_urg] == pytest.approx(0.0)
    assert pred_orig.s_full[1, idx_urg] == pytest.approx(2.0)

    # DegenerateConstantEstimator direct sanity
    deg = DegenerateConstantEstimator("fwd_urg_flags")
    g_d, sig_d, s_d = deg.score_array(np.array([0.0, 3.0, np.nan], dtype=np.float64))
    assert np.allclose(g_d, 0.0) and np.allclose(sig_d, 1.0)
    assert s_d[0] == 0.0 and s_d[1] == 3.0 and np.isposinf(s_d[2])

    # OOF summary DataFrame schema check
    summary = s2.oof_summary_df()
    assert len(summary) == 4
    assert {"model_kind", "target", "n_predictors", "oof_r2", "oof_mae", "epsilon", "fit_seconds"} <= set(summary.columns)


def test_subsample_train_by_sessions_preserves_entire_sessions_deterministically() -> None:
    # 50 sessions, 4 rows each = 200 rows; subsample to ~80 rows
    groups = np.array([f"sess_{i // 4}" for i in range(200)], dtype=object)
    protocols = np.array([6 if (i // 4) % 2 == 0 else 17 for i in range(200)], dtype=np.int64)
    days = np.array(["monday" if i < 100 else "tuesday" for i in range(200)], dtype=object)

    idx1 = subsample_train_by_sessions(groups, protocols, days, max_rows=80, seed=42)
    idx2 = subsample_train_by_sessions(groups, protocols, days, max_rows=80, seed=42)
    assert np.array_equal(idx1, idx2)

    selected_groups = set(groups[idx1])
    unselected_groups = set(groups) - selected_groups
    # Every selected session must have ALL 4 of its rows present (zero partial session splits)
    for g in selected_groups:
        assert int(np.sum(groups[idx1] == g)) == 4
    assert selected_groups.isdisjoint(unselected_groups)


# =============================================================================
# Task 5 TDD Tests: Conformal Calibrators (C0 Ref, C1 Mondrian, Exploratory C2)
# =============================================================================


def _make_conformal_calibration_arrays(
    n_tcp: int = 600,
    n_udp: int = 600,
    n_other: int = 120,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_tot = n_tcp + n_udp + n_other
    protocol = np.concatenate(
        [
            np.full(n_tcp, 6, dtype=np.int64),
            np.full(n_udp, 17, dtype=np.int64),
            np.full(n_other, 0, dtype=np.int64),
        ]
    )
    # Skewed day distribution mimicking val_calib (Thursday dominant, Tuesday tiny)
    days = np.empty(n_tot, dtype=object)
    days[:] = "thursday"
    days[:120] = "friday"
    days[120:240] = "wednesday"
    days[240:252] = "tuesday"
    days[n_tcp : n_tcp + 80] = "wednesday"

    # Distinct scales: TCP wide (scale=4.0), UDP narrow (scale=0.5), Other medium (scale=1.5)
    s_full = np.empty((n_tot, 66), dtype=np.float32)
    s_full[:n_tcp] = rng.exponential(scale=4.0, size=(n_tcp, 66)).astype(np.float32)
    s_full[n_tcp : n_tcp + n_udp] = rng.exponential(scale=0.5, size=(n_udp, 66)).astype(np.float32)
    s_full[n_tcp + n_udp :] = rng.exponential(scale=1.5, size=(n_other, 66)).astype(np.float32)

    s_cross = np.empty((n_tot, 27), dtype=np.float32)
    s_cross[:n_tcp] = rng.exponential(scale=3.0, size=(n_tcp, 27)).astype(np.float32)
    s_cross[n_tcp : n_tcp + n_udp] = rng.exponential(scale=0.4, size=(n_udp, 27)).astype(np.float32)
    s_cross[n_tcp + n_udp :] = rng.exponential(scale=1.2, size=(n_other, 27)).astype(np.float32)
    return s_full, s_cross, protocol, days


def test_conformal_c0_marginal_monotone_p_values_iid_coverage_and_intervals(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.conformal import ConformalSuite, audit_conformal_coverage
    from sezgi.ip3.interfaces import ConformalCalibratorProtocol, ConformalResult

    rng = np.random.default_rng(123)
    n_cal, n_eval = 1000, 1500
    s_cal_full = rng.exponential(scale=1.0, size=(n_cal, 66)).astype(np.float32)
    s_cal_cross = rng.exponential(scale=1.0, size=(n_cal, 27)).astype(np.float32)
    proto_cal = np.full(n_cal, 6, dtype=np.int64)
    day_cal = np.full(n_cal, "thursday", dtype=object)

    suite = ConformalSuite(ip3_cfg)
    assert isinstance(suite, ConformalCalibratorProtocol)
    suite.fit(
        s_full_cal=s_cal_full,
        s_cross_cal=s_cal_cross,
        protocol_cal=proto_cal,
        day_cal=day_cal,
        splits=np.full(n_cal, "val_calib", dtype=object),
    )

    # Monotonicity and boundary checks on feature 0
    s_probe = np.zeros((4, 66), dtype=np.float32)
    s_probe[:, 0] = np.array([0.0, 0.5, 5.0, np.inf], dtype=np.float32)
    s_probe[2, 1] = np.nan
    s_cross_probe = np.zeros((4, 27), dtype=np.float32)
    s_cross_probe[3, 0] = np.inf
    res_probe = suite.score(s_probe, s_cross_probe, np.full(4, 6, dtype=np.int64), method="C0")
    assert isinstance(res_probe, ConformalResult)
    assert res_probe.method_meta.method_id == "C0"
    assert res_probe.method_meta.theoretical_status == "theoretical_marginal_reference"
    assert res_probe.method_meta.is_theoretically_guaranteed is True
    assert res_probe.p_values_full[0, 0] >= res_probe.p_values_full[1, 0] >= res_probe.p_values_full[2, 0]
    assert res_probe.p_values_full[3, 0] == pytest.approx(1.0 / (n_cal + 1), rel=1e-5)
    assert res_probe.p_values_full[2, 1] == pytest.approx(1.0 / (n_cal + 1), rel=1e-5)
    assert res_probe.p_values_cross[3, 0] == pytest.approx(1.0 / (n_cal + 1), rel=1e-5)

    # Valid finite-sample coverage on i.i.d. draw + original-unit interval inversion
    s_eval_full = rng.exponential(scale=1.0, size=(n_eval, 66)).astype(np.float32)
    s_eval_cross = rng.exponential(scale=1.0, size=(n_eval, 27)).astype(np.float32)
    g_hat_z = np.zeros((n_eval, 66), dtype=np.float32)
    sigma_hat_z = np.ones((n_eval, 66), dtype=np.float32)
    tf_map = {col: SignedLogTransformer(scale_lambda=10.0) for col in ip3_cfg.verifiable_66}
    res_eval = suite.score(
        s_eval_full,
        s_eval_cross,
        np.full(n_eval, 6, dtype=np.int64),
        method="C0",
        g_hat_full_transformed=g_hat_z,
        sigma_hat_full_transformed=sigma_hat_z,
        transformers=tf_map,
    )
    assert res_eval.conformal_intervals_95.shape == (n_eval, 66, 2)
    assert np.all(res_eval.conformal_intervals_95[:, :, 0] <= res_eval.conformal_intervals_95[:, :, 1])

    cov_df = audit_conformal_coverage(
        res_eval,
        protocol=np.full(n_eval, 6, dtype=np.int64),
        day=np.full(n_eval, "thursday", dtype=object),
        alphas=(0.01, 0.05, 0.10),
    )
    marg_05 = cov_df[(cov_df["scope"] == "marginal") & (cov_df["alpha"] == 0.05)]["empirical_coverage"].iloc[0]
    assert 0.92 <= marg_05 <= 0.98


def test_conformal_c1_protocol_mondrian_enforces_n_min_group_and_logs_c0_fallback(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.conformal import ConformalSuite

    s_full, s_cross, protocol, days = _make_conformal_calibration_arrays(n_tcp=600, n_udp=600, n_other=120)
    suite = ConformalSuite(ip3_cfg)
    suite.fit(s_full, s_cross, protocol, days, splits=np.full(len(protocol), "val_calib", dtype=object))

    audit = suite.calibration_audit_df()
    c1_rows = audit[audit["method"] == "C1"]
    assert not c1_rows.empty
    # TCP (600 >= 500) and UDP (600 >= 500) must NOT fall back; Other (120 < 500) MUST fall back!
    assert (c1_rows[c1_rows["protocol"] == 6]["fallback_to_global"] == False).all()
    assert (c1_rows[c1_rows["protocol"] == 17]["fallback_to_global"] == False).all()
    assert (c1_rows[c1_rows["protocol"] == 0]["fallback_to_global"] == True).all()
    assert (c1_rows[c1_rows["protocol"] == 0]["fallback_reason"] == "n_group_below_min").all()

    # On UDP (scale=0.5), C1 quantile must be much sharper (narrower) than C0 pooled quantile!
    s_eval = np.full((3, 66), 2.5, dtype=np.float32)
    s_cross_eval = np.full((3, 27), 2.0, dtype=np.float32)
    # Row 0: TCP(6), Row 1: UDP(17), Row 2: unseen ICMP(1) -> must safely fallback to C0
    p_eval = np.array([6, 17, 1], dtype=np.int64)
    res_c0 = suite.score(s_eval, s_cross_eval, p_eval, method="C0")
    res_c1 = suite.score(s_eval, s_cross_eval, p_eval, method="C1")
    assert res_c1.method_meta.theoretical_status == "protocol_mondrian_reference"
    assert res_c1.method_meta.is_theoretically_guaranteed is True
    # Residual 2.5 is extreme for UDP (scale=0.5) -> C1 p-value much smaller than C0!
    assert float(res_c1.p_values_full[1].mean()) < float(res_c0.p_values_full[1].mean()) * 0.25
    # Unseen protocol (1) falls back cleanly to exact C0 p-values
    assert np.allclose(res_c1.p_values_full[2], res_c0.p_values_full[2])


def test_conformal_c2_exploratory_status_exact_ess_w_cap_sensitivity_and_fallback(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.conformal import ConformalSuite, compute_effective_sample_size

    # Direct ESS unit check
    assert compute_effective_sample_size(np.ones(100)) == pytest.approx(100.0)
    w_skew = np.array([1.0] * 99 + [100.0], dtype=np.float64)
    expected_ess = (w_skew.sum() ** 2) / (w_skew**2).sum()
    assert compute_effective_sample_size(w_skew) == pytest.approx(expected_ess)

    s_full, s_cross, protocol, days = _make_conformal_calibration_arrays(n_tcp=600, n_udp=600, n_other=120)
    suite = ConformalSuite(ip3_cfg)
    suite.fit(s_full, s_cross, protocol, days, splits=np.full(len(protocol), "val_calib", dtype=object))

    res_c2 = suite.score(
        np.ones((3, 66), dtype=np.float32),
        np.ones((3, 27), dtype=np.float32),
        np.array([6, 17, 0], dtype=np.int64),
        method="C2",
        w_cap=10.0,
    )
    assert res_c2.method_meta.method_id == "C2"
    assert res_c2.method_meta.theoretical_status == "exploratory_heuristic"
    assert res_c2.method_meta.is_theoretically_guaranteed is False
    assert res_c2.method_meta.w_cap == 10.0

    audit = suite.calibration_audit_df()
    c2_rows = audit[(audit["method"] == "C2") & (audit["feature"] == ip3_cfg.verifiable_66[0])]
    # All 5 w_cap values (2, 5, 10, 20, inf) audited with weight quantiles & ESS
    assert len(c2_rows["w_cap"].unique()) == 5
    for col in ("n_raw", "ess", "ess_ratio", "w_min", "w_median", "w_p95", "w_max", "fallback_to_global"):
        assert col in c2_rows.columns

    # On TCP (where tuesday has tiny count=12), w_cap=10 must preserve higher ESS than w_cap=inf!
    ess_cap10 = float(c2_rows[(c2_rows["protocol"] == 6) & (c2_rows["w_cap"] == 10.0)]["ess"].iloc[0])
    ess_inf = float(c2_rows[(c2_rows["protocol"] == 6) & (np.isinf(c2_rows["w_cap"]))]["ess"].iloc[0])
    assert ess_cap10 > ess_inf

    # Other (n=120 -> ESS <= 120 < 300) MUST trigger logged ESS fallback
    other_c2 = c2_rows[(c2_rows["protocol"] == 0) & (c2_rows["w_cap"] == 10.0)]
    assert bool(other_c2["fallback_to_global"].iloc[0]) is True
    assert "ess" in str(other_c2["fallback_reason"].iloc[0]).lower()


def test_conformal_split_guards_karar1_masking_val_select_protocol_and_roundtrip(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.conformal import ConformalSuite, select_conformal_method_on_val_select

    s_full, s_cross, protocol, days = _make_conformal_calibration_arrays(n_tcp=600, n_udp=600, n_other=120)
    n_tot = len(protocol)
    pair_ids = np.array([f"thursday:p_{i}" for i in range(n_tot)], dtype=object)

    # Hard guard: fit must reject test, train, or val_select
    suite = ConformalSuite(ip3_cfg)
    for bad_split in ("test", "train", "val_select"):
        with pytest.raises(ValueError, match="val_calib"):
            suite.fit(s_full, s_cross, protocol, days, splits=np.full(n_tot, bad_split, dtype=object))

    # Karar 1 masking: mark first 10 rows of feature 0 as natural_b_error / needs_review and inject inf
    s_full_masked = s_full.copy()
    s_full_masked[0, 0] = np.inf
    masks = FeatureReliabilityMasks(
        non_verifiable_features=frozenset(ip3_cfg.non_verifiable_10),
        verified_pair_ids=frozenset(pair_ids[:10].tolist()),
        cell_status={
            (str(pair_ids[1]), ip3_cfg.verifiable_66[0]): "natural_b_error",
            (str(pair_ids[2]), ip3_cfg.verifiable_66[0]): "needs_review",
        },
    )
    suite.fit(
        s_full_masked,
        s_cross,
        protocol,
        days,
        pair_ids_cal=pair_ids,
        reliability_masks=masks,
        splits=np.full(n_tot, "val_calib", dtype=object),
    )
    audit_c0_f0 = suite.calibration_audit_df()
    n_c0_f0 = int(
        audit_c0_f0[(audit_c0_f0["method"] == "C0") & (audit_c0_f0["feature"] == ip3_cfg.verifiable_66[0])]["n_raw"].iloc[0]
    )
    # Row 0 (inf), Row 1 (b_error), Row 2 (needs_review) excluded -> n_tot - 3
    assert n_c0_f0 == n_tot - 3

    # val_select selection protocol must block 'test' and return comparable table across C0, C1, C2
    s_vs, s_vs_cross, p_vs, d_vs = _make_conformal_calibration_arrays(n_tcp=200, n_udp=200, n_other=40, seed=99)
    with pytest.raises(ValueError, match="val_select"):
        select_conformal_method_on_val_select(
            suite,
            s_vs,
            s_vs_cross,
            p_vs,
            d_vs,
            splits=np.full(len(p_vs), "test", dtype=object),
        )

    sel1 = select_conformal_method_on_val_select(
        suite,
        s_vs,
        s_vs_cross,
        p_vs,
        d_vs,
        splits=np.full(len(p_vs), "val_select", dtype=object),
    )
    sel2 = select_conformal_method_on_val_select(
        suite,
        s_vs,
        s_vs_cross,
        p_vs,
        d_vs,
        splits=np.full(len(p_vs), "val_select", dtype=object),
    )
    assert sel1["selected_method"] == sel2["selected_method"]
    assert sel1["selected_w_cap"] == sel2["selected_w_cap"]
    comp_df = sel1["comparison_table"]
    assert {"C0", "C1", "C2"} <= set(comp_df["method"])
    assert {"marginal_cov_95", "worst_protocol_cov_95", "worst_day_cov_95", "median_width_95", "is_theoretically_guaranteed"} <= set(comp_df.columns)

    # Save / load round-trip determinism
    out_path = tmp_path / "conformal_suite.joblib"
    suite.save(out_path)
    loaded = ConformalSuite.load(out_path, ip3_cfg)
    r_orig = suite.score(s_vs, s_vs_cross, p_vs, method="C1")
    r_load = loaded.score(s_vs, s_vs_cross, p_vs, method="C1")
    assert np.allclose(r_orig.p_values_full, r_load.p_values_full)
    assert np.allclose(r_orig.p_values_cross, r_load.p_values_cross)
    assert np.allclose(r_orig.conformal_intervals_95, r_load.conformal_intervals_95)


def test_conformal_boundary_and_negative_cases(ip3_cfg: IP3Config, tmp_path: Path) -> None:
    from dataclasses import replace

    from sezgi.ip3.conformal import (
        ConformalSuite,
        audit_conformal_coverage,
        compute_capped_day_weights,
        compute_effective_sample_size,
    )

    # Empty / non-positive weights -> ESS == 0.0; invalid w_cap -> ValueError
    assert compute_effective_sample_size(np.array([], dtype=np.float64)) == 0.0
    assert compute_effective_sample_size(np.array([0.0, -1.0, np.nan])) == 0.0
    for bad_cap in (0.0, -2.0, float("nan")):
        with pytest.raises(ValueError, match="w_cap"):
            compute_capped_day_weights(np.array(["thursday"], dtype=object), w_cap=bad_cap)

    # Unfitted suite rejects score() and save(); empty calibration rejected
    suite = ConformalSuite(ip3_cfg)
    with pytest.raises(RuntimeError, match="fit"):
        suite.score(np.zeros((2, 66), dtype=np.float32), np.zeros((2, 27), dtype=np.float32), np.array([6, 6]))
    with pytest.raises(RuntimeError, match="unfitted"):
        suite.save(tmp_path / "unfitted.joblib")
    with pytest.raises(ValueError, match="at least 1"):
        suite.fit(
            np.zeros((0, 66), dtype=np.float32),
            np.zeros((0, 27), dtype=np.float32),
            np.zeros(0, dtype=np.int64),
            np.zeros(0, dtype=object),
        )

    # Small global pool (n=100 < ess_min_group=300) triggers C2 global fallback to C0 AND handles constant-zero URG scores
    rng = np.random.default_rng(7)
    n_small = 100
    s_small = rng.exponential(scale=1.0, size=(n_small, 66)).astype(np.float32)
    idx_urg = ip3_cfg.verifiable_66.index("fwd_urg_flags")
    s_small[:, idx_urg] = 0.0
    s_small_cross = rng.exponential(scale=1.0, size=(n_small, 27)).astype(np.float32)
    p_small = np.full(n_small, 6, dtype=np.int64)
    d_small = np.array(["thursday"] * 90 + ["wednesday"] * 10, dtype=object)

    suite.fit(s_small, s_small_cross, p_small, d_small, splits=np.full(n_small, "val_calib", dtype=object))
    audit = suite.calibration_audit_df()
    c2_small = audit[(audit["method"] == "C2") & (audit["w_cap"] == 10.0) & (audit["feature"] == ip3_cfg.verifiable_66[0])]
    assert bool(c2_small["fallback_to_global"].iloc[0]) is True
    assert c2_small["fallback_reason"].iloc[0] == "ess_group_below_min_fallback_c0"

    # Constant-zero URG: clean s=0 -> p=1.0; anomalous s=1.0 -> p=1/(n+1)
    q_urg = np.zeros((2, 66), dtype=np.float32)
    q_urg[1, idx_urg] = 1.0
    res_urg = suite.score(q_urg, np.zeros((2, 27), dtype=np.float32), np.array([6, 6]), method="C0")
    assert res_urg.p_values_full[0, idx_urg] == pytest.approx(1.0)
    assert res_urg.p_values_full[1, idx_urg] == pytest.approx(1.0 / (n_small + 1), rel=1e-5)

    # Invalid method, unfitted w_cap, partial g_hat/sigma_hat, mismatched shape
    with pytest.raises(ValueError, match="Unknown conformal method"):
        suite.score(q_urg, np.zeros((2, 27), dtype=np.float32), np.array([6, 6]), method="C9")
    with pytest.raises(ValueError, match="c2_w_cap_grid"):
        suite.score(q_urg, np.zeros((2, 27), dtype=np.float32), np.array([6, 6]), method="C2", w_cap=7.5)
    with pytest.raises(ValueError, match="both be provided"):
        suite.score(
            q_urg,
            np.zeros((2, 27), dtype=np.float32),
            np.array([6, 6]),
            method="C0",
            g_hat_full_transformed=np.zeros((2, 66), dtype=np.float32),
        )
    with pytest.raises(ValueError, match="s_full shape"):
        suite.score(np.zeros((2, 10), dtype=np.float32), np.zeros((2, 27), dtype=np.float32), np.array([6, 6]))

    # Coverage audit supports attack_family & day_protocol scopes
    cov_full = audit_conformal_coverage(
        res_urg,
        protocol=np.array([6, 6], dtype=np.int64),
        day=np.array(["thursday", "friday"], dtype=object),
        attack_family=np.array(["Benign", "DoS"], dtype=object),
        alphas=(0.05,),
    )
    assert {"marginal", "protocol", "day", "day_protocol", "attack_family"} == set(cov_full["scope"])

    # Tampered config_hash rejected on load()
    saved_path = tmp_path / "hash_check.joblib"
    suite.save(saved_path)
    tampered_cfg = replace(ip3_cfg, config_hash="0" * 64)
    with pytest.raises(ValueError, match="Config hash mismatch"):
        ConformalSuite.load(saved_path, tampered_cfg)


def test_conformal_exact_finite_sample_math_ties_quantiles_and_c2_formula(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.conformal import ConformalSuite, _SortedCalibrationPool, compute_capped_day_weights

    # 1. Exact (+1) finite-sample p-values & 95% quantile index ceil((1 - alpha) * (n + 1))
    for n, expected_q95 in ((99, 95.0), (100, 96.0), (19, 19.0)):
        scores = np.arange(1.0, n + 1.0, dtype=np.float32)
        pool = _SortedCalibrationPool.from_scores(scores, weights=None, alphas=(0.01, 0.05, 0.10))
        assert pool.quantile(0.05) == pytest.approx(expected_q95)
        # Duality check: score == q95 has p > 0.05; next strictly larger distinct score has p <= 0.05
        p_at_q = float(pool.p_values(np.array([expected_q95], dtype=np.float32))[0])
        assert p_at_q > 0.05
        if expected_q95 < n:
            p_above_q = float(pool.p_values(np.array([expected_q95 + 1.0], dtype=np.float32))[0])
            assert p_above_q <= 0.05
        # Exact (+1) numerator & denominator at boundary points
        p_min_q = float(pool.p_values(np.array([0.5], dtype=np.float32))[0])
        p_max_q = float(pool.p_values(np.array([n + 1.0], dtype=np.float32))[0])
        assert p_min_q == pytest.approx((1.0 + n) / (n + 1.0), rel=1e-6)
        assert p_max_q == pytest.approx(1.0 / (n + 1.0), rel=1e-6)

    # Tiny n=18 at alpha=0.05: ceil(0.95 * 19) = 19 > 18 => exact conservative quantile is +inf
    pool_tiny = _SortedCalibrationPool.from_scores(
        np.arange(1.0, 19.0, dtype=np.float32), weights=None, alphas=(0.05,)
    )
    assert np.isposinf(pool_tiny.quantile(0.05))
    assert float(pool_tiny.p_values(np.array([999.0], dtype=np.float32))[0]) == pytest.approx(1.0 / 19.0, rel=1e-6)

    # 2. Conservative tie handling: S = [1, 2, 2, 2, 5] -> at q = 2, count(S_i >= 2) == 4 -> p(2) = (1 + 4) / 6
    tie_pool = _SortedCalibrationPool.from_scores(
        np.array([1.0, 2.0, 2.0, 2.0, 5.0], dtype=np.float32), weights=None, alphas=(0.05,)
    )
    assert float(tie_pool.p_values(np.array([2.0], dtype=np.float32))[0]) == pytest.approx(5.0 / 6.0, rel=1e-6)
    assert float(tie_pool.p_values(np.array([2.0001], dtype=np.float32))[0]) == pytest.approx(2.0 / 6.0, rel=1e-6)

    # 3. Exact C2 capped inverse-day weighting formula with conservative w_test = w_max_group
    days = np.array(["thursday"] * 80 + ["wednesday"] * 20, dtype=object)
    w = compute_capped_day_weights(days, w_cap=10.0)
    # 80/20 = 4.0 <= 10.0 -> thursday weight=1.0, wednesday weight=4.0, w_max=4.0, sum(w)=160.0
    assert np.allclose(w[:80], 1.0)
    assert np.allclose(w[80:], 4.0)
    s_w = np.concatenate([np.full(80, 1.0), np.full(20, 3.0)]).astype(np.float32)
    w_pool = _SortedCalibrationPool.from_scores(s_w, weights=w, alphas=(0.05,))
    # Query q = 2.0 -> calibration points >= 2.0 are the 20 wednesday rows (weight sum = 80.0)
    # Formula: (w_max + sum_{S_i >= q} w_i) / (w_max + sum w_i) = (4 + 80) / (4 + 160) = 84 / 164
    assert float(w_pool.p_values(np.array([2.0], dtype=np.float32))[0]) == pytest.approx(84.0 / 164.0, rel=1e-6)
    # Query q = 3.0 (exact tie with wednesday rows) -> conservative >= includes all 20 wednesday rows
    assert float(w_pool.p_values(np.array([3.0], dtype=np.float32))[0]) == pytest.approx(84.0 / 164.0, rel=1e-6)
    # Query q = 4.0 (> max) -> minimum p = w_max / (w_max + W) = 4 / 164
    assert float(w_pool.p_values(np.array([4.0], dtype=np.float32))[0]) == pytest.approx(4.0 / 164.0, rel=1e-6)

    # Audit provenance records exact scheme & test-weight policy
    s_full, s_cross, protocol, d_arr = _make_conformal_calibration_arrays(n_tcp=600, n_udp=600, n_other=120)
    suite = ConformalSuite(ip3_cfg)
    suite.fit(s_full, s_cross, protocol, d_arr, splits=np.full(len(protocol), "val_calib", dtype=object))
    audit = suite.calibration_audit_df()
    assert set(audit[audit["method"] == "C0"]["weighting_scheme"]) == {"unweighted"}
    assert set(audit[audit["method"] == "C0"]["test_weight_policy"]) == {"unit_plus_one"}
    assert set(audit[audit["method"] == "C1"]["weighting_scheme"]) == {"unweighted"}
    assert set(audit[audit["method"] == "C1"]["test_weight_policy"]) == {"unit_plus_one"}
    assert set(audit[audit["method"] == "C2"]["weighting_scheme"]) == {"capped_inverse_day_weighting"}
    assert set(audit[audit["method"] == "C2"]["test_weight_policy"]) == {"conservative_w_max_group"}




