"""Post-hoc probability calibration strictly on val_calib (D-IP2-3)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
from scipy.optimize import minimize_scalar
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss


def _safe_logit(p: np.ndarray) -> np.ndarray:
    p_clip = np.clip(p, 1e-6, 1.0 - 1e-6)
    return np.log(p_clip / (1.0 - p_clip))


@dataclass
class CalibratorWrapper:
    """Wraps post-hoc probability calibration fit strictly on val_calib."""

    task: str
    method: str
    params: Any
    uncalibratable_classes: list[str]
    val_calib_brier_before: float
    val_calib_brier_after: float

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

        # Multiclass temperature scaling
        temp = float(self.params)
        log_p = np.log(np.clip(probs, 1e-12, 1.0)) / temp
        log_p -= np.max(log_p, axis=1, keepdims=True)
        exp_p = np.exp(log_p)
        return exp_p / np.sum(exp_p, axis=1, keepdims=True)


def fit_calibrator(
    raw_proba_val_calib: np.ndarray,
    y_val_calib: np.ndarray,
    task: str,
    class_names: Sequence[str],
) -> CalibratorWrapper:
    """Fit and select probability calibrator strictly on val_calib without touching test."""
    probs = np.asarray(raw_proba_val_calib, dtype=np.float64)
    y = np.asarray(y_val_calib, dtype=int)

    counts = np.bincount(y, minlength=len(class_names))
    uncalibratable = [str(class_names[i]) for i, c in enumerate(counts) if int(c) == 0]

    if task == "binary":
        p_pos = probs[:, 1]
        brier_before = float(brier_score_loss(y, p_pos))
        if len(np.unique(y)) < 2:
            return CalibratorWrapper(
                task="binary",
                method="identity",
                params=None,
                uncalibratable_classes=uncalibratable,
                val_calib_brier_before=brier_before,
                val_calib_brier_after=brier_before,
            )

        best_method = "identity"
        best_params: Any = None
        best_brier = brier_before

        # Candidate 1: Platt sigmoid scaling on logits
        try:
            lr = LogisticRegression(C=1e6, solver="lbfgs", max_iter=200)
            lr.fit(_safe_logit(p_pos)[:, None], y)
            p_platt = lr.predict_proba(_safe_logit(p_pos)[:, None])[:, 1]
            b_platt = float(brier_score_loss(y, p_platt))
            if b_platt < best_brier:
                best_method, best_params, best_brier = "platt", lr, b_platt
        except Exception:
            pass

        # Candidate 2: Isotonic regression
        try:
            iso = IsotonicRegression(out_of_bounds="clip")
            iso.fit(p_pos, y)
            p_iso = np.clip(iso.predict(p_pos), 0.0, 1.0)
            b_iso = float(brier_score_loss(y, p_iso))
            if b_iso < best_brier:
                best_method, best_params, best_brier = "isotonic", iso, b_iso
        except Exception:
            pass

        return CalibratorWrapper(
            task="binary",
            method=best_method,
            params=best_params,
            uncalibratable_classes=uncalibratable,
            val_calib_brier_before=brier_before,
            val_calib_brier_after=best_brier,
        )

    # Multiclass temperature scaling (preserves argmax class ranking while calibrating confidence)
    n_classes = len(class_names)
    y_oh = np.zeros((len(y), n_classes), dtype=np.float64)
    y_oh[np.arange(len(y)), y] = 1.0
    brier_before = float(np.mean(np.sum((probs - y_oh) ** 2, axis=1)))
    log_p = np.log(np.clip(probs, 1e-12, 1.0))

    def _nll(temp: float) -> float:
        scaled = log_p / temp
        scaled -= np.max(scaled, axis=1, keepdims=True)
        ep = np.exp(scaled)
        p_t = ep / np.sum(ep, axis=1, keepdims=True)
        return float(log_loss(y, p_t, labels=list(range(n_classes))))

    res = minimize_scalar(_nll, bounds=(0.1, 10.0), method="bounded")
    best_t = float(res.x) if res.success else 1.0
    scaled = log_p / best_t
    scaled -= np.max(scaled, axis=1, keepdims=True)
    ep = np.exp(scaled)
    p_after = ep / np.sum(ep, axis=1, keepdims=True)
    brier_after = float(np.mean(np.sum((p_after - y_oh) ** 2, axis=1)))

    if brier_after <= brier_before:
        return CalibratorWrapper(
            task="multiclass",
            method="temperature_scaling",
            params=best_t,
            uncalibratable_classes=uncalibratable,
            val_calib_brier_before=brier_before,
            val_calib_brier_after=brier_after,
        )
    return CalibratorWrapper(
        task="multiclass",
        method="identity",
        params=1.0,
        uncalibratable_classes=uncalibratable,
        val_calib_brier_before=brier_before,
        val_calib_brier_after=brier_before,
    )
