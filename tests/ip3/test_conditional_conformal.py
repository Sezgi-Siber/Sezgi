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

