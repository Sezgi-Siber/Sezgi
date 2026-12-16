"""Post-hoc probability calibration with session-disjoint cross-fitting strictly on val_calib (D-IP2-3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np
from scipy.optimize import minimize_scalar
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss
from sklearn.model_selection import GroupKFold, StratifiedKFold

from sezgi.ip2.models.metrics import (
    compute_binary_metrics,
    compute_multiclass_metrics,
    compute_reliability_diagram_bins,
)


def _safe_logit(p: np.ndarray) -> np.ndarray:
    p_clip = np.clip(p, 1e-6, 1.0 - 1e-6)
    return np.log(p_clip / (1.0 - p_clip))


def _normalize_rows(probs: np.ndarray) -> np.ndarray:
    p = np.clip(np.asarray(probs, dtype=np.float64), 1e-12, 1.0)
    return p / np.sum(p, axis=1, keepdims=True)


@dataclass
class CalibratorWrapper:
    """Wraps post-hoc probability calibration fit strictly on val_calib."""

    task: str
    method: str
    params: Any
    uncalibratable_classes: list[str]
    val_calib_brier_before: float
    val_calib_brier_after: float
    is_calibrated: bool = True
    calibration_status: str = ""
    selection_protocol: str = "session_disjoint_oof_val_calib"
    candidate_oof_summary: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.method == "identity":
            self.is_calibrated = False
            if not self.calibration_status:
                self.calibration_status = "uncalibrated_identity_raw_scores"
        else:
            self.is_calibrated = True
            if not self.calibration_status:
                self.calibration_status = f"calibrated_{self.method}"

    def transform_proba(self, raw_proba: np.ndarray) -> np.ndarray:
        probs = np.asarray(raw_proba, dtype=np.float64)
        if self.method == "identity":
            return probs
        if self.task == "binary":
            p_pos = probs[:, 1]
            if self.method == "platt":
                logits = _safe_logit(p_pos)[:, None]
                cal_pos = self.params.predict_proba(logits)[:, 1]
            elif self.method == "isotonic":
                cal_pos = self.params.predict(p_pos)
            else:
                cal_pos = p_pos
            cal_pos = np.clip(cal_pos, 0.0, 1.0)
            return np.column_stack([1.0 - cal_pos, cal_pos])

        if self.method == "temperature_scaling":
            temp = float(self.params)
            log_p = np.log(np.clip(probs, 1e-12, 1.0)) / temp
            log_p -= np.max(log_p, axis=1, keepdims=True)
            exp_p = np.exp(log_p)
            return exp_p / np.sum(exp_p, axis=1, keepdims=True)

        if self.method == "ovr_platt":
            n_classes = probs.shape[1]
            out = np.zeros_like(probs, dtype=np.float64)
            models: dict[int, LogisticRegression | None] = self.params
            for c in range(n_classes):
                m = models.get(c)
                if m is None:
                    out[:, c] = probs[:, c]
                else:
                    logits = _safe_logit(probs[:, c])[:, None]
                    out[:, c] = m.predict_proba(logits)[:, 1]
            return _normalize_rows(out)

        return probs

    def decision_preserving_threshold(self, raw_threshold: float = 0.5) -> float:
        """Map a raw binary decision threshold through the monotone calibrator."""
        if self.task != "binary" or self.method == "identity":
            return float(raw_threshold)
        probe = np.array([[1.0 - raw_threshold, raw_threshold]], dtype=np.float64)
        return float(self.transform_proba(probe)[0, 1])


def _fit_single_method(
    raw_proba: np.ndarray,
    y: np.ndarray,
    task: str,
    method: str,
    n_classes: int,
) -> Any:
    """Fit a single calibration method on a training fold."""
    if method == "identity":
        return None if task == "binary" else 1.0

    if task == "binary":
        p_pos = raw_proba[:, 1]
        if len(np.unique(y)) < 2:
            return None
        if method == "platt":
            lr = LogisticRegression(C=1e6, solver="lbfgs", max_iter=300)
            lr.fit(_safe_logit(p_pos)[:, None], y)
            return lr
        if method == "isotonic":
            iso = IsotonicRegression(out_of_bounds="clip")
            iso.fit(p_pos, y)
            return iso
        raise ValueError(f"Unsupported binary calibration method: {method}")

    if method == "temperature_scaling":
        log_p = np.log(np.clip(raw_proba, 1e-12, 1.0))

        def _nll(temp: float) -> float:
            scaled = log_p / temp
            scaled -= np.max(scaled, axis=1, keepdims=True)
            ep = np.exp(scaled)
            p_t = ep / np.sum(ep, axis=1, keepdims=True)
            return float(log_loss(y, p_t, labels=list(range(n_classes))))

        res = minimize_scalar(_nll, bounds=(0.1, 10.0), method="bounded")
        return float(res.x) if res.success else 1.0

    if method == "ovr_platt":
        models: dict[int, LogisticRegression | None] = {}
        for c in range(n_classes):
            y_bin = (y == c).astype(int)
            if y_bin.sum() < 5 or (len(y_bin) - y_bin.sum()) < 5:
                models[c] = None
                continue
            lr = LogisticRegression(C=1e6, solver="lbfgs", max_iter=300)
            lr.fit(_safe_logit(raw_proba[:, c])[:, None], y_bin)
            models[c] = lr
        return models

    raise ValueError(f"Unsupported multiclass calibration method: {method}")


def _build_cv_folds(
    y: np.ndarray,
    groups: np.ndarray | None,
    n_splits: int = 5,
) -> tuple[list[tuple[np.ndarray, np.ndarray]], str]:
    """Build session-disjoint GroupKFold splits when groups are provided; otherwise StratifiedKFold."""
    n = len(y)
    if groups is not None:
        g_arr = np.asarray(groups)
        n_groups = len(np.unique(g_arr))
        if n_groups >= 2:
            k = min(n_splits, n_groups)
            gkf = GroupKFold(n_splits=k)
            return list(gkf.split(np.zeros(n), y, g_arr)), f"session_disjoint_group_kfold_{k}"

    counts = np.bincount(y)
    min_pos = int(counts[counts > 0].min()) if np.any(counts > 0) else 0
    k = min(n_splits, min_pos)
    if k >= 2:
        skf = StratifiedKFold(n_splits=k, shuffle=False)
        return list(skf.split(np.zeros(n), y)), f"stratified_kfold_{k}"

    idx = np.arange(n)
    return [(idx, idx)], "single_split_fallback"


def evaluate_calibration_candidates_cv(
    raw_proba_val_calib: np.ndarray,
    y_val_calib: np.ndarray,
    task: str,
    class_names: Sequence[str],
    groups: np.ndarray | None = None,
    n_splits: int = 5,
    raw_threshold: float = 0.5,
    force_identity: bool = False,
    raw_proba_val_select: np.ndarray | None = None,
    y_val_select: np.ndarray | None = None,
    transfer_max_ece: float = 0.025,
    transfer_max_f1_drop: float = 0.015,
) -> tuple[CalibratorWrapper, list[dict[str, Any]], dict[str, list[dict[str, float | int]]]]:
    """Evaluate all calibration candidates via session-disjoint OOF cross-fitting on val_calib + K2 val_select transfer gate.

    Implements D-IP2-8 (K2):
    - If force_identity=True (e.g. logistic_regression), forces method='identity' with is_calibrated=False.
    - When raw_proba_val_select & y_val_select are provided, fits each candidate on val_calib and checks
      transfer quality on val_select (development decision only; test is NEVER touched).
      Candidates failing transfer (vs_ece > transfer_max_ece or F1 drop > transfer_max_f1_drop) are disqualified;
      if no calibrator passes, falls back to identity (is_calibrated=False).
    """
    probs = np.asarray(raw_proba_val_calib, dtype=np.float64)
    y = np.asarray(y_val_calib, dtype=int)
    n_classes = len(class_names)

    counts = np.bincount(y, minlength=n_classes)
    uncalibratable = [str(class_names[i]) for i, c in enumerate(counts) if int(c) == 0]

    candidates = (
        ["identity", "platt", "isotonic"]
        if task == "binary"
        else ["identity", "temperature_scaling", "ovr_platt"]
    )
    folds, protocol_name = _build_cv_folds(y, groups=groups, n_splits=n_splits)

    if task == "binary":
        raw_pred = (probs[:, 1] >= raw_threshold).astype(int)
        brier_before = float(brier_score_loss(y, np.clip(probs[:, 1], 0.0, 1.0)))
    else:
        raw_pred = np.argmax(probs, axis=1).astype(int)
        y_oh = np.zeros((len(y), n_classes), dtype=np.float64)
        y_oh[np.arange(len(y)), y] = 1.0
        brier_before = float(np.mean(np.sum((_normalize_rows(probs) - y_oh) ** 2, axis=1)))

    candidate_rows: list[dict[str, Any]] = []
    reliability_bins: dict[str, list[dict[str, float | int]]] = {}

    for method in candidates:
        oof_probs = np.zeros_like(probs, dtype=np.float64)
        oof_pred_pres = np.zeros(len(y), dtype=int)
        pres_thresholds: list[float] = []

        for tr_idx, va_idx in folds:
            params = _fit_single_method(probs[tr_idx], y[tr_idx], task=task, method=method, n_classes=n_classes)
            eff_method = "identity" if (task == "binary" and method != "identity" and params is None) else method
            w = CalibratorWrapper(
                task=task,
                method=eff_method,
                params=params,
                uncalibratable_classes=uncalibratable,
                val_calib_brier_before=brier_before,
                val_calib_brier_after=brier_before,
            )
            va_cal = w.transform_proba(probs[va_idx])
            oof_probs[va_idx] = va_cal
            if task == "binary":
                t_pres = w.decision_preserving_threshold(raw_threshold)
                pres_thresholds.append(t_pres)
                oof_pred_pres[va_idx] = (va_cal[:, 1] >= t_pres).astype(int)
            else:
                oof_pred_pres[va_idx] = np.argmax(va_cal, axis=1).astype(int)

        if task == "binary":
            oof_pred_05 = (oof_probs[:, 1] >= raw_threshold).astype(int)
            m05 = compute_binary_metrics(y, oof_pred_05, oof_probs[:, 1])
            mpres = compute_binary_metrics(y, oof_pred_pres, oof_probs[:, 1])
            agree_05 = float(np.mean(oof_pred_05 == raw_pred))
            agree_pres = float(np.mean(oof_pred_pres == raw_pred))
            reliability_bins[method] = compute_reliability_diagram_bins(y, oof_probs[:, 1], n_bins=15)
            candidate_rows.append(
                {
                    "task": task,
                    "method": method,
                    "is_calibrated": method != "identity",
                    "selection_protocol": protocol_name,
                    "oof_brier": m05["brier"],
                    "oof_ece": m05["ece"],
                    "oof_log_loss": m05["log_loss"],
                    "oof_macro_f1_at_05": m05["macro_f1"],
                    "oof_macro_f1_preserving_threshold": mpres["macro_f1"],
                    "oof_auroc": m05["auroc"],
                    "oof_auprc": m05["auprc"],
                    "oof_fpr_at_05": m05["fpr"],
                    "oof_fnr_at_05": m05["fnr"],
                    "oof_fpr_preserving_threshold": mpres["fpr"],
                    "oof_fnr_preserving_threshold": mpres["fnr"],
                    "decision_agreement_at_05": agree_05,
                    "decision_agreement_preserving_threshold": agree_pres,
                    "mean_preserving_threshold": float(np.mean(pres_thresholds)) if pres_thresholds else raw_threshold,
                    "oof_macro_f1_all9": float("nan"),
                    "oof_weighted_f1": m05["weighted_f1"],
                }
            )
        else:
            oof_pred = np.argmax(oof_probs, axis=1).astype(int)
            mc = compute_multiclass_metrics(y, oof_pred, oof_probs, class_names=class_names)
            agree = float(np.mean(oof_pred == raw_pred))
            conf = np.max(_normalize_rows(oof_probs), axis=1)
            correct = (oof_pred == y).astype(int)
            reliability_bins[method] = compute_reliability_diagram_bins(correct, conf, n_bins=15)
            candidate_rows.append(
                {
                    "task": task,
                    "method": method,
                    "is_calibrated": method != "identity",
                    "selection_protocol": protocol_name,
                    "oof_brier": mc["brier_multiclass"],
                    "oof_ece": mc["ece"],
                    "oof_log_loss": mc["log_loss"],
                    "oof_macro_f1_at_05": mc["macro_f1_supported"],
                    "oof_macro_f1_preserving_threshold": mc["macro_f1_supported"],
                    "oof_auroc": float("nan"),
                    "oof_auprc": float("nan"),
                    "oof_fpr_at_05": float("nan"),
                    "oof_fnr_at_05": float("nan"),
                    "oof_fpr_preserving_threshold": float("nan"),
                    "oof_fnr_preserving_threshold": float("nan"),
                    "decision_agreement_at_05": agree,
                    "decision_agreement_preserving_threshold": agree,
                    "mean_preserving_threshold": float("nan"),
                    "oof_macro_f1_all9": mc["macro_f1_all9"],
                    "oof_weighted_f1": mc["weighted_f1"],
                }
            )

    # Select strictly on development data (val_calib OOF + optional K2 val_select transfer gate; NEVER test)
    id_row = next(r for r in candidate_rows if r["method"] == "identity")
    has_transfer = raw_proba_val_select is not None and y_val_select is not None
    raw_vs_f1: float | None = None
    if has_transfer:
        vs_probs_raw = np.asarray(raw_proba_val_select, dtype=np.float64)
        y_vs_arr = np.asarray(y_val_select, dtype=int)
        if task == "binary":
            raw_vs_m = compute_binary_metrics(
                y_vs_arr, (vs_probs_raw[:, 1] >= raw_threshold).astype(int), vs_probs_raw[:, 1]
            )
            raw_vs_f1 = float(raw_vs_m["macro_f1"])
        else:
            raw_vs_m = compute_multiclass_metrics(
                y_vs_arr, np.argmax(vs_probs_raw, axis=1), vs_probs_raw, class_names=class_names
            )
            raw_vs_f1 = float(raw_vs_m["macro_f1_supported"])

    fitted_full_params: dict[str, Any] = {}
    for r in candidate_rows:
        meth = str(r["method"])
        full_p = _fit_single_method(probs, y, task=task, method=meth, n_classes=n_classes)
        fitted_full_params[meth] = full_p
        if has_transfer:
            eff_m = "identity" if (task == "binary" and meth != "identity" and full_p is None) else meth
            w_tmp = CalibratorWrapper(
                task=task,
                method=eff_m,
                params=full_p,
                uncalibratable_classes=uncalibratable,
                val_calib_brier_before=brier_before,
                val_calib_brier_after=float(r["oof_brier"]),
            )
            vs_cal = w_tmp.transform_proba(vs_probs_raw)
            if task == "binary":
                vm = compute_binary_metrics(
                    y_vs_arr, (vs_cal[:, 1] >= raw_threshold).astype(int), vs_cal[:, 1]
                )
                vs_f1 = float(vm["macro_f1"])
                vs_ece = float(vm["ece"])
                vs_ll = float(vm["log_loss"])
            else:
                vm = compute_multiclass_metrics(
                    y_vs_arr, np.argmax(vs_cal, axis=1), vs_cal, class_names=class_names
                )
                vs_f1 = float(vm["macro_f1_supported"])
                vs_ece = float(vm["ece"])
                vs_ll = float(vm["log_loss"])
            r["val_select_transfer_f1"] = vs_f1
            r["val_select_transfer_ece"] = vs_ece
            r["val_select_transfer_log_loss"] = vs_ll
            if meth == "identity":
                r["passed_val_select_transfer"] = True
            else:
                assert raw_vs_f1 is not None
                r["passed_val_select_transfer"] = bool(
                    (vs_ece <= transfer_max_ece) and (vs_f1 >= raw_vs_f1 - transfer_max_f1_drop)
                )
        else:
            r["passed_val_select_transfer"] = True

    if force_identity:
        selected_method = "identity"
        best_row = id_row
        cal_status = "uncalibrated_identity_raw_scores_forced_K2"
    else:
        max_f1_drop = 0.02 if task == "binary" else 0.01
        eligible = [
            r
            for r in candidate_rows
            if (r["oof_macro_f1_at_05"] >= id_row["oof_macro_f1_at_05"] - max_f1_drop)
            and bool(r.get("passed_val_select_transfer", True))
        ]
        if not eligible:
            eligible = [id_row]

        best_row = min(eligible, key=lambda r: (float(r["oof_log_loss"]), float(r["oof_brier"])))
        selected_method = str(best_row["method"])
        cal_status = (
            "uncalibrated_identity_raw_scores"
            if selected_method == "identity"
            else f"calibrated_{selected_method}"
        )

    for r in candidate_rows:
        r["selected_on_val_calib_oof"] = r["method"] == selected_method

    final_params = fitted_full_params[selected_method]
    if task == "binary" and selected_method != "identity" and final_params is None:
        selected_method = "identity"
        cal_status = "uncalibrated_identity_raw_scores"

    final_wrapper = CalibratorWrapper(
        task=task,
        method=selected_method,
        params=final_params,
        uncalibratable_classes=uncalibratable,
        val_calib_brier_before=brier_before,
        val_calib_brier_after=float(best_row["oof_brier"]),
        is_calibrated=(selected_method != "identity"),
        calibration_status=cal_status,
        selection_protocol=(
            f"{protocol_name}+k2_val_select_transfer" if has_transfer else protocol_name
        ),
        candidate_oof_summary=candidate_rows,
    )
    return final_wrapper, candidate_rows, reliability_bins


def fit_calibrator(
    raw_proba_val_calib: np.ndarray,
    y_val_calib: np.ndarray,
    task: str,
    class_names: Sequence[str],
    groups: np.ndarray | None = None,
    force_identity: bool = False,
    raw_proba_val_select: np.ndarray | None = None,
    y_val_select: np.ndarray | None = None,
    transfer_max_ece: float = 0.025,
    transfer_max_f1_drop: float = 0.015,
) -> CalibratorWrapper:
    """Fit and select probability calibrator strictly on dev splits (val_calib OOF + K2 val_select transfer)."""
    wrapper, _, _ = evaluate_calibration_candidates_cv(
        raw_proba_val_calib=raw_proba_val_calib,
        y_val_calib=y_val_calib,
        task=task,
        class_names=class_names,
        groups=groups,
        force_identity=force_identity,
        raw_proba_val_select=raw_proba_val_select,
        y_val_select=y_val_select,
        transfer_max_ece=transfer_max_ece,
        transfer_max_f1_drop=transfer_max_f1_drop,
    )
    return wrapper
