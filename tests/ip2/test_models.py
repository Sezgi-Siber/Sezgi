"""Unit tests for leakage-free preprocessor, metrics (Heartbleed policy), calibration, and bundles."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip2.models.bundle import load_model_bundle, save_model_bundle
from sezgi.ip2.models.calibrate import CalibratorWrapper, evaluate_calibration_candidates_cv
from sezgi.ip2.models.metrics import (
    compute_binary_metrics,
    compute_multiclass_metrics,
    compute_reliability_diagram_bins,
)
from sezgi.ip2.models.preprocess import FlowPreprocessor
from sezgi.ip2.models.train import train_reference_model


def _make_mini_dataset(n: int = 180) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    rng = np.random.default_rng(42)
    cols = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", "protocol"]
    frames = []
    for split_name, size, include_hb in [
        ("train", 90, True),
        ("val_select", 30, False),
        ("val_calib", 30, False),
        ("test", 30, False),
    ]:
        data = {
            "flow_duration": rng.uniform(100.0, 50000.0, size=size),
            "tot_fwd_pkts": rng.integers(1, 20, size=size).astype(float),
            "tot_bwd_pkts": rng.integers(0, 15, size=size).astype(float),
            "flow_byts_s": rng.uniform(10.0, 10000.0, size=size),
            "protocol": rng.choice([6, 17, 0], size=size),
        }
        df = pd.DataFrame(data)
        # Inject one NaN and one Inf in train to test finite sanitization
        if split_name == "train":
            df.loc[0, "flow_byts_s"] = np.inf
            df.loc[1, "flow_byts_s"] = np.nan
        y_multi = np.array(["Benign"] * (size // 2) + ["DoS"] * (size - size // 2), dtype=object)
        if include_hb:
            y_multi[-3:] = "Heartbleed"
        # Add mild signal so models learn
        df.loc[y_multi != "Benign", "tot_fwd_pkts"] += 25.0
        df["label_multiclass"] = y_multi
        df["label_binary"] = np.where(y_multi == "Benign", "Benign", "Attack")
        frames.append(df)
    return tuple(frames)  # type: ignore[return-value]


def test_preprocessor_fits_only_on_train_and_handles_inf_nan():
    tr, vs, vc, te = _make_mini_dataset()
    feat_cols = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", "protocol"]
    prep = FlowPreprocessor(feature_names=feat_cols, scale_numeric=True)
    X_tr = prep.fit_transform(tr)
    X_te = prep.transform(te)
    assert X_tr.dtype == np.float32
    assert X_te.dtype == np.float32
    assert np.isfinite(X_tr).all()
    assert np.isfinite(X_te).all()
    assert X_tr.shape[1] == X_te.shape[1]


def test_multiclass_metrics_flags_heartbleed_zero_test_support_cleanly():
    classes = ("Benign", "DoS", "Heartbleed")
    y_true = np.array([0, 0, 1, 1])
    y_pred = np.array([0, 0, 1, 1])
    y_prob = np.array(
        [
            [0.9, 0.08, 0.02],
            [0.85, 0.10, 0.05],
            [0.10, 0.88, 0.02],
            [0.05, 0.90, 0.05],
        ]
    )
    m = compute_multiclass_metrics(y_true, y_pred, y_prob, class_names=classes, zero_test_support_classes=("Heartbleed",))
    assert m["macro_f1_supported"] == pytest.approx(1.0)
    assert m["macro_f1_all9"] == pytest.approx(2.0 / 3.0)
    assert m["weighted_f1"] == pytest.approx(1.0)
    hb = m["per_class"]["Heartbleed"]
    assert hb["support"] == 0
    assert hb["zero_test_support"] is True
    assert hb["performance_status"] == "unmeasurable_zero_test_support"


@pytest.mark.parametrize("model_name", ["logistic_regression", "random_forest", "xgboost"])
@pytest.mark.parametrize("task", ["binary", "multiclass"])
def test_train_calibrate_save_load_all_models_and_tasks(tmp_path: Path, model_name: str, task: str):
    tr, vs, vc, te = _make_mini_dataset()
    feat_cols = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_byts_s", "protocol"]
    class_names = ("Benign", "Attack") if task == "binary" else ("Benign", "DoS", "Heartbleed")

    bundle = train_reference_model(
        model_name=model_name,
        task=task,
        feature_set="without_ports",
        feature_names=feat_cols,
        class_names=class_names,
        train_df=tr,
        val_select_df=vs,
        val_calib_df=vc,
        seed=42,
        provenance={"label_source": "ip1_wtmc2021_deterministic", "extractor_version": "bdd9644"},
        fast_smoke=True,
    )

    bundle_dir = tmp_path / task / model_name / "seed_42"
    save_model_bundle(bundle, bundle_dir)
    loaded = load_model_bundle(bundle_dir)

    p1 = bundle.predict_proba(te)
    p2 = loaded.predict_proba(te)
    assert np.allclose(p1, p2, atol=1e-5)
    assert loaded.manifest["task"] == task
    assert loaded.manifest["label_policy"] == "P1"
    assert loaded.manifest["seed"] == 42
    assert "calibration_method" in loaded.manifest
    assert "uncalibratable_classes" in loaded.manifest

    if task == "binary":
        bm = compute_binary_metrics((te["label_binary"] == "Attack").astype(int).to_numpy(), (p2[:, 1] >= 0.5).astype(int), p2[:, 1])
        assert 0.0 <= bm["macro_f1"] <= 1.0
        assert 0.0 <= bm["fpr"] <= 1.0
        assert 0.0 <= bm["fnr"] <= 1.0
        assert bm["log_loss"] >= 0.0


def test_session_disjoint_calibration_cv_evaluates_all_candidates_and_flags_identity():
    rng = np.random.default_rng(7)
    n = 150
    y_bin = np.array([0] * 75 + [1] * 75)
    groups = np.array([f"g{i // 10}" for i in range(n)])
    # Overconfident raw probabilities
    p_pos = np.where(y_bin == 1, rng.uniform(0.75, 0.99, n), rng.uniform(0.01, 0.25, n))
    raw_bin = np.column_stack([1.0 - p_pos, p_pos])

    wrapper, rows, rel_bins = evaluate_calibration_candidates_cv(
        raw_bin, y_bin, task="binary", class_names=("Benign", "Attack"), groups=groups, n_splits=5
    )
    methods = {r["method"] for r in rows}
    assert methods == {"identity", "platt", "isotonic"}
    assert sum(1 for r in rows if r["selected_on_val_calib_oof"]) == 1
    assert set(rel_bins.keys()) == {"identity", "platt", "isotonic"}
    assert len(rel_bins["identity"]) == 15
    assert "oof_log_loss" in rows[0]
    assert "decision_agreement_preserving_threshold" in rows[0]

    # Identity explicitly marked as NOT calibrated
    id_wrap = CalibratorWrapper(
        task="binary",
        method="identity",
        params=None,
        uncalibratable_classes=[],
        val_calib_brier_before=0.1,
        val_calib_brier_after=0.1,
    )
    assert id_wrap.is_calibrated is False
    assert id_wrap.calibration_status == "uncalibrated_identity_raw_scores"

    # Multiclass candidates (identity, temperature_scaling, ovr_platt)
    y_mc = np.array([0] * 50 + [1] * 50 + [2] * 50)
    raw_mc = np.full((n, 3), 0.1)
    for i, c in enumerate(y_mc):
        raw_mc[i, c] = 0.8
    mc_wrap, mc_rows, mc_bins = evaluate_calibration_candidates_cv(
        raw_mc, y_mc, task="multiclass", class_names=("Benign", "DoS", "PortScan"), groups=groups, n_splits=5
    )
    assert {r["method"] for r in mc_rows} == {"identity", "temperature_scaling", "ovr_platt"}
    assert sum(1 for r in mc_rows if r["selected_on_val_calib_oof"]) == 1
    assert len(mc_bins["temperature_scaling"]) == 15
    bins = compute_reliability_diagram_bins(y_bin, p_pos, n_bins=10)
    assert sum(int(b["count"]) for b in bins) == n


def test_k2_calibration_forces_identity_and_applies_val_select_transfer_gate():
    rng = np.random.default_rng(11)
    n = 120
    y_vc = np.array([0] * 60 + [1] * 60)
    groups = np.array([f"g{i // 10}" for i in range(n)])
    p_pos = np.where(y_vc == 1, rng.uniform(0.70, 0.99, n), rng.uniform(0.01, 0.30, n))
    raw_vc = np.column_stack([1.0 - p_pos, p_pos])

    # 1. Forced identity (e.g. logistic_regression under D-IP2-8 K2)
    w_forced, rows_f, _ = evaluate_calibration_candidates_cv(
        raw_vc, y_vc, task="binary", class_names=("Benign", "Attack"), groups=groups, force_identity=True
    )
    assert w_forced.method == "identity"
    assert w_forced.is_calibrated is False
    assert "forced_K2" in w_forced.calibration_status
    assert sum(1 for r in rows_f if r["selected_on_val_calib_oof"]) == 1

    # 2. Impossible transfer threshold forces fallback to identity (is_calibrated=False)
    w_gate, rows_g, _ = evaluate_calibration_candidates_cv(
        raw_vc,
        y_vc,
        task="binary",
        class_names=("Benign", "Attack"),
        groups=groups,
        raw_proba_val_select=raw_vc,
        y_val_select=y_vc,
        transfer_max_ece=-0.01,
    )
    assert w_gate.method == "identity"
    assert w_gate.is_calibrated is False
    assert all(
        (r["method"] == "identity" and r["passed_val_select_transfer"])
        or (r["method"] != "identity" and not r["passed_val_select_transfer"])
        for r in rows_g
    )
