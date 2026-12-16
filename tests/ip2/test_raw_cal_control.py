"""Unit tests for three-arm RAW / CAL-DEFAULT / CAL-MAPPED decomposition and tie-break preservation."""

import numpy as np
from sklearn.isotonic import IsotonicRegression

from sezgi.ip2.models.bundle import ModelBundle
from sezgi.ip2.models.calibrate import CalibratorWrapper
from sezgi.ip2.models.preprocess import FlowPreprocessor
from sezgi.ip2.raw_cal_control import (
    compute_three_arm_predictions,
    fast_binary_full_metrics,
    fast_multiclass_full_metrics,
    predict_binary_cal_preserved_tiebreak,
)


def _dummy_bundle(task: str, calibrator: CalibratorWrapper) -> ModelBundle:
    prep = FlowPreprocessor(feature_names=["flow_duration"], scale_numeric=False)
    return ModelBundle(
        model_name="random_forest",
        task=task,
        feature_set="without_ports",
        class_names=("Benign", "Attack") if task == "binary" else ("Benign", "DoS", "PortScan"),
        preprocessor=prep,
        model=None,
        calibrator=calibrator,
        decision_threshold=0.5,
        manifest={"calibration_method": calibrator.method, "is_calibrated": calibrator.is_calibrated},
    )


def test_binary_three_arms_separate_isotonic_threshold_shift_and_count_ties():
    # Construct isotonic calibrator with high Attack prior so p_raw=0.05 maps to >0.5 and 0.50 lies on flat plateau
    x = np.array([0.0, 0.02, 0.05, 0.20, 0.40, 0.50, 0.60, 0.90, 1.0])
    y = np.array([0.0, 0.0, 0.70, 0.90, 0.99, 0.99, 0.99, 1.0, 1.0])
    iso = IsotonicRegression(out_of_bounds="clip").fit(x, y)
    cal = CalibratorWrapper(
        task="binary",
        method="isotonic",
        params=iso,
        uncalibratable_classes=[],
        val_calib_brier_before=0.1,
        val_calib_brier_after=0.01,
    )
    bundle = _dummy_bundle("binary", cal)

    raw_p = np.array(
        [
            [0.99, 0.01],  # RAW=0, CAL-DEF=0, CAL-MAPPED=0
            [0.90, 0.10],  # RAW=0, CAL-DEF=1 (threshold shifted!), CAL-MAPPED=0
            [0.55, 0.45],  # RAW=0, CAL-DEF=1, CAL-MAPPED=1 (isotonic flat plateau tie at t_cal=0.99!)
            [0.20, 0.80],  # RAW=1, CAL-DEF=1, CAL-MAPPED=1
        ]
    )
    arms = compute_three_arm_predictions(raw_p, bundle, raw_threshold=0.5)
    assert list(arms["RAW"][0]) == [0, 0, 0, 1]
    assert list(arms["CAL-DEFAULT"][0]) == [0, 1, 1, 1]
    assert list(arms["CAL-MAPPED"][0]) == [0, 0, 1, 1]
    t_cal = cal.decision_preserving_threshold(0.5)
    assert arms["CAL-MAPPED"][1] == t_cal
    # Row 2 (p_raw=0.45) falls on the same isotonic plateau as p_raw=0.50, so tie_count >= 1
    assert arms["CAL-MAPPED"][2] >= 1

    # Exact tie-break rule resolves plateau tie (row 2 -> 0) and matches RAW identically
    cal_p = cal.transform_proba(raw_p)[:, 1]
    pred_tb = predict_binary_cal_preserved_tiebreak(raw_p[:, 1], cal_p, t_cal, raw_threshold=0.5)
    assert np.array_equal(pred_tb, arms["RAW"][0])


def test_multiclass_temperature_scaling_preserves_argmax_exactly():
    cal = CalibratorWrapper(
        task="multiclass",
        method="temperature_scaling",
        params=2.5,
        uncalibratable_classes=[],
        val_calib_brier_before=0.1,
        val_calib_brier_after=0.08,
    )
    bundle = _dummy_bundle("multiclass", cal)
    raw_p = np.array([[0.7, 0.2, 0.1], [0.1, 0.6, 0.3], [0.05, 0.15, 0.80]])
    arms = compute_three_arm_predictions(raw_p, bundle)
    assert np.array_equal(arms["RAW"][0], arms["CAL-DEFAULT"][0])
    assert np.array_equal(arms["RAW"][0], arms["CAL-MAPPED"][0])


def test_fast_full_metrics_binary_and_multiclass_match_exact_formulas():
    y_t = np.array([0, 0, 1, 1])
    y_p = np.array([0, 1, 1, 0])
    bm = fast_binary_full_metrics(y_t, y_p)
    assert bm["precision"] == 0.5
    assert bm["recall"] == 0.5
    assert bm["fpr"] == 0.5
    assert bm["fnr"] == 0.5
    assert bm["macro_f1"] == 0.5

    y_mc_t = np.array([0, 0, 1, 1])
    y_mc_p = np.array([0, 0, 1, 1])
    mm = fast_multiclass_full_metrics(y_mc_t, y_mc_p, n_classes=3)
    assert mm["macro_f1_supported"] == 1.0
    assert mm["precision"] == 1.0
    assert mm["recall"] == 1.0
    assert np.isclose(mm["macro_f1_all9"], 2.0 / 3.0)
