"""Leakage-free training for Logistic Regression, Random Forest, and XGBoost reference models."""

from __future__ import annotations

import time
from typing import Any, Sequence

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier

from sezgi.ip2.models.bundle import ModelBundle
from sezgi.ip2.models.calibrate import fit_calibrator
from sezgi.ip2.models.metrics import compute_binary_metrics, compute_multiclass_metrics
from sezgi.ip2.models.preprocess import FlowPreprocessor


def _encode_targets(
    df: pd.DataFrame,
    task: str,
    class_names: Sequence[str],
) -> np.ndarray:
    if task == "binary":
        return (df["label_binary"].astype(str) == "Attack").astype(int).to_numpy()
    idx_map = {name: i for i, name in enumerate(class_names)}
    labels = df["label_multiclass"].astype(str)
    unknown = sorted(set(labels.unique()) - set(idx_map))
    if unknown:
        raise ValueError(f"Unknown multiclass target label(s): {unknown}")
    return labels.map(idx_map).astype(int).to_numpy()


def _inverse_freq_sample_weights(y: np.ndarray, n_classes: int) -> np.ndarray:
    counts = np.bincount(y, minlength=n_classes).astype(np.float64)
    total = float(len(y))
    n_present = float(np.sum(counts > 0))
    weights = np.where(counts > 0, total / (n_present * np.maximum(counts, 1.0)), 0.0)
    return weights[y]


def _candidate_grids(model_name: str, fast_smoke: bool) -> list[dict[str, Any]]:
    if model_name == "logistic_regression":
        return [{"C": 1.0}] if fast_smoke else [{"C": 0.1}, {"C": 1.0}, {"C": 10.0}]
    if model_name == "random_forest":
        if fast_smoke:
            return [{"n_estimators": 20, "max_depth": 8, "min_samples_leaf": 2, "max_samples": None}]
        return [
            {"n_estimators": 100, "max_depth": 18, "min_samples_leaf": 5, "max_samples": 0.4},
            {"n_estimators": 150, "max_depth": 24, "min_samples_leaf": 2, "max_samples": 0.4},
        ]
    if model_name == "xgboost":
        if fast_smoke:
            return [{"n_estimators": 20, "max_depth": 4, "learning_rate": 0.1}]
        return [
            {"n_estimators": 200, "max_depth": 6, "learning_rate": 0.1},
            {"n_estimators": 250, "max_depth": 8, "learning_rate": 0.05},
        ]
    raise ValueError(f"Unknown model_name '{model_name}'.")


def _build_estimator(
    model_name: str,
    task: str,
    n_classes: int,
    params: dict[str, Any],
    seed: int,
    y_train: np.ndarray,
    n_jobs: int = -1,
) -> Any:
    if model_name == "logistic_regression":
        return LogisticRegression(
            C=float(params["C"]),
            class_weight="balanced",
            solver="lbfgs",
            max_iter=300,
            random_state=seed,
        )
    if model_name == "random_forest":
        return RandomForestClassifier(
            n_estimators=int(params["n_estimators"]),
            max_depth=params["max_depth"],
            min_samples_leaf=int(params["min_samples_leaf"]),
            max_samples=params.get("max_samples"),
            class_weight="balanced_subsample",
            n_jobs=n_jobs,
            random_state=seed,
        )
    if model_name == "xgboost":
        if task == "binary":
            n_neg = int(np.sum(y_train == 0))
            n_pos = max(int(np.sum(y_train == 1)), 1)
            return XGBClassifier(
                n_estimators=int(params["n_estimators"]),
                max_depth=int(params["max_depth"]),
                learning_rate=float(params["learning_rate"]),
                subsample=0.8,
                colsample_bytree=0.8,
                tree_method="hist",
                objective="binary:logistic",
                eval_metric="logloss",
                scale_pos_weight=float(n_neg / n_pos),
                n_jobs=n_jobs,
                random_state=seed,
            )
        return XGBClassifier(
            n_estimators=int(params["n_estimators"]),
            max_depth=int(params["max_depth"]),
            learning_rate=float(params["learning_rate"]),
            subsample=0.8,
            colsample_bytree=0.8,
            tree_method="hist",
            objective="multi:softprob",
            num_class=n_classes,
            eval_metric="mlogloss",
            n_jobs=n_jobs,
            random_state=seed,
        )
    raise ValueError(f"Unknown model_name '{model_name}'.")


def train_reference_model(
    model_name: str,
    task: str,
    feature_set: str,
    feature_names: list[str],
    class_names: Sequence[str],
    train_df: pd.DataFrame,
    val_select_df: pd.DataFrame,
    val_calib_df: pd.DataFrame,
    seed: int,
    provenance: dict[str, Any],
    label_policy: str = "P1",
    n_jobs: int = -1,
    fast_smoke: bool = False,
    fixed_params: dict[str, Any] | None = None,
    force_identity_calibration: bool = False,
    transfer_max_ece: float = 0.025,
    transfer_max_f1_drop: float = 0.015,
) -> ModelBundle:
    """Train, select hyperparameters on val_select, and calibrate strictly on val_calib (zero test leakage)."""
    t0 = time.perf_counter()
    scale_numeric = model_name == "logistic_regression"
    preprocessor = FlowPreprocessor(feature_names=feature_names, scale_numeric=scale_numeric)

    X_train = preprocessor.fit_transform(train_df)
    y_train = _encode_targets(train_df, task, class_names)
    X_vs = preprocessor.transform(val_select_df)
    y_vs = _encode_targets(val_select_df, task, class_names)
    X_vc = preprocessor.transform(val_calib_df)
    y_vc = _encode_targets(val_calib_df, task, class_names)

    n_classes = len(class_names)
    sample_weight = (
        _inverse_freq_sample_weights(y_train, n_classes)
        if (model_name == "xgboost" and task == "multiclass")
        else None
    )

    best_score = -1.0
    best_model: Any = None
    best_params: dict[str, Any] = {}
    best_vs_metrics: dict[str, Any] = {}

    grid = [fixed_params] if fixed_params is not None else _candidate_grids(model_name, fast_smoke=fast_smoke)
    for cand in grid:
        est = _build_estimator(model_name, task, n_classes, cand, seed, y_train, n_jobs=n_jobs)
        if sample_weight is not None:
            est.fit(X_train, y_train, sample_weight=sample_weight)
        else:
            est.fit(X_train, y_train)

        vs_probs = est.predict_proba(X_vs)
        if task == "binary":
            vs_pred = (vs_probs[:, 1] >= 0.5).astype(int)
            m = compute_binary_metrics(y_vs, vs_pred, vs_probs[:, 1])
            score = m["macro_f1"]
        else:
            vs_pred = np.argmax(vs_probs, axis=1)
            m = compute_multiclass_metrics(y_vs, vs_pred, vs_probs, class_names=class_names)
            score = m["macro_f1_supported"]

        if score > best_score:
            best_score = score
            best_model = est
            best_params = dict(cand)
            best_vs_metrics = m

    # Fit post-hoc probability calibrator strictly on dev splits (D-IP2-8 K2: val_calib OOF + val_select transfer)
    raw_vs_probs = best_model.predict_proba(X_vs)
    raw_vc_probs = best_model.predict_proba(X_vc)
    vc_groups = (
        val_calib_df["weekly_group_id"].to_numpy()
        if "weekly_group_id" in val_calib_df.columns
        else None
    )
    calibrator = fit_calibrator(
        raw_vc_probs,
        y_vc,
        task=task,
        class_names=class_names,
        groups=vc_groups,
        force_identity=force_identity_calibration,
        raw_proba_val_select=raw_vs_probs,
        y_val_select=y_vs,
        transfer_max_ece=transfer_max_ece,
        transfer_max_f1_drop=transfer_max_f1_drop,
    )
    cal_vc_probs = calibrator.transform_proba(raw_vc_probs)
    cal_vs_probs = calibrator.transform_proba(raw_vs_probs)

    if task == "binary":
        vc_metrics = compute_binary_metrics(y_vc, (cal_vc_probs[:, 1] >= 0.5).astype(int), cal_vc_probs[:, 1])
        vs_cal_metrics = compute_binary_metrics(y_vs, (cal_vs_probs[:, 1] >= 0.5).astype(int), cal_vs_probs[:, 1])
        vs_cal_primary = float(vs_cal_metrics["macro_f1"])
    else:
        vc_metrics = compute_multiclass_metrics(
            y_vc, np.argmax(cal_vc_probs, axis=1), cal_vc_probs, class_names=class_names
        )
        vs_cal_metrics = compute_multiclass_metrics(
            y_vs, np.argmax(cal_vs_probs, axis=1), cal_vs_probs, class_names=class_names
        )
        vs_cal_primary = float(vs_cal_metrics["macro_f1_supported"])

    elapsed_s = float(time.perf_counter() - t0)
    manifest: dict[str, Any] = {
        "bundle_version": "1.2.0",
        "model_name": model_name,
        "task": task,
        "label_policy": label_policy,
        "feature_set": feature_set,
        "feature_names": list(feature_names),
        "output_feature_names": list(preprocessor.output_feature_names_),
        "class_names": list(class_names),
        "seed": int(seed),
        "hyperparameters": best_params,
        "calibration_policy": "K2",
        "calibration_method": calibrator.method,
        "is_calibrated": bool(calibrator.is_calibrated),
        "calibration_status": calibrator.calibration_status,
        "calibration_selection_protocol": calibrator.selection_protocol,
        "decision_preserving_threshold": float(calibrator.decision_preserving_threshold(0.5)),
        "uncalibratable_classes": calibrator.uncalibratable_classes,
        "val_calib_brier_before": calibrator.val_calib_brier_before,
        "val_calib_brier_after": calibrator.val_calib_brier_after,
        "val_calib_log_loss": float(vc_metrics["log_loss"]),
        "val_calib_ece": float(vc_metrics["ece"]),
        "val_select_primary_metric": float(best_score),
        "val_select_cal_primary_metric": vs_cal_primary,
        "val_select_cal_ece": float(vs_cal_metrics["ece"]),
        "val_select_cal_log_loss": float(vs_cal_metrics["log_loss"]),
        "train_seconds": elapsed_s,
        "provenance": dict(provenance),
    }

    return ModelBundle(
        model_name=model_name,
        task=task,
        feature_set=feature_set,
        class_names=tuple(class_names),
        preprocessor=preprocessor,
        model=best_model,
        calibrator=calibrator,
        decision_threshold=0.5,
        manifest=manifest,
    )
