"""Logistic Regression feature reliability combiner (2209-A Eqs. 4 & 8) with anti-isotonic post-calibration."""

from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
import pandas as pd
from scipy.optimize import minimize_scalar
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss, roc_auc_score
from sklearn.preprocessing import StandardScaler

from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import ConformalResult, RootCauseResult, RuleEvaluationResult

EVIDENCE_FEATURE_NAMES: tuple[str, ...] = (
    "rule_suspicion",
    "log1p_rule_count",
    "neg_log_p_full",
    "p_full_lt_005",
    "log1p_s_full_clipped",
    "neg_log_p_cross_or_1",
    "dag_root_score",
    "dag_desc_anom_frac",
    "dag_parent_anom_max",
    "is_nonfinite",
)

_S_FULL_CLIP_MAX: float = 1e4
_P_EPS: float = 1e-12


def _safe_logit(p: np.ndarray) -> np.ndarray:
    p_clip = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(p_clip / (1.0 - p_clip))


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_clip = np.clip(np.asarray(z, dtype=np.float64), -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-z_clip))


def _assert_exact_split(splits: np.ndarray | None, expected: str, caller: str) -> None:
    if splits is None:
        return
    seen = {str(s).strip().lower() for s in splits}
    if seen != {expected}:
        raise ValueError(f"{caller} accepts ONLY '{expected}' split rows, got {sorted(seen)}.")


def build_evidence_matrix(
    rule_res: RuleEvaluationResult,
    conf_res: ConformalResult,
    rc_res: RootCauseResult,
    s_full: np.ndarray,
    x_verifiable: np.ndarray | pd.DataFrame,
    cfg: IP3Config,
    *,
    use_cross_group: bool = True,
) -> np.ndarray:
    """Assemble strictly finite (N, 66, 10) cell-level evidence tensor from Rule, Conformal, and DAG layers."""
    n_feat = len(cfg.verifiable_66)
    if rule_res.feature_names != cfg.verifiable_66:
        raise ValueError("rule_res.feature_names must match cfg.verifiable_66 exact canonical order.")

    x_arr = (
        x_verifiable.loc[:, list(cfg.verifiable_66)].to_numpy(dtype=np.float64, copy=False)
        if isinstance(x_verifiable, pd.DataFrame)
        else np.asarray(x_verifiable, dtype=np.float64)
    )
    s_arr = np.asarray(s_full, dtype=np.float64)
    n_rows = x_arr.shape[0]
    if x_arr.shape != (n_rows, n_feat) or s_arr.shape != (n_rows, n_feat):
        raise ValueError(f"Expected (N, {n_feat}) arrays for x_verifiable and s_full.")

    ev = np.zeros((n_rows, n_feat, len(EVIDENCE_FEATURE_NAMES)), dtype=np.float32)

    ev[:, :, 0] = np.clip(rule_res.feature_suspicion, 0.0, 1.0).astype(np.float32)
    ev[:, :, 1] = np.log1p(np.maximum(rule_res.feature_violation_count, 0)).astype(np.float32)

    p_full = np.clip(np.asarray(conf_res.p_values_full, dtype=np.float64), _P_EPS, 1.0)
    ev[:, :, 2] = (-np.log(p_full)).astype(np.float32)
    ev[:, :, 3] = (p_full < 0.05).astype(np.float32)

    s_clean = np.where(np.isfinite(s_arr), np.clip(s_arr, 0.0, _S_FULL_CLIP_MAX), _S_FULL_CLIP_MAX)
    ev[:, :, 4] = np.log1p(s_clean).astype(np.float32)

    if use_cross_group:
        p_cross = np.clip(np.asarray(conf_res.p_values_cross, dtype=np.float64), _P_EPS, 1.0)
        neg_log_cross = (-np.log(p_cross)).astype(np.float32)
        for k, feat in enumerate(cfg.clique_t_27):
            j = cfg.verifiable_66.index(feat)
            ev[:, j, 5] = neg_log_cross[:, k]

    ev[:, :, 6] = np.where(np.isfinite(rc_res.dag_root_score), rc_res.dag_root_score, 0.0).astype(np.float32)
    ev[:, :, 7] = np.where(np.isfinite(rc_res.dag_desc_anom_frac), rc_res.dag_desc_anom_frac, 0.0).astype(
        np.float32
    )
    ev[:, :, 8] = np.where(np.isfinite(rc_res.dag_parent_anom_max), rc_res.dag_parent_anom_max, 0.0).astype(
        np.float32
    )
    ev[:, :, 9] = (~np.isfinite(x_arr)).astype(np.float32)
    return ev


def _flatten_valid_cells(evidence: np.ndarray, y_cells: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Flatten (N, 66, 10) or (M, 10) evidence + binary labels, dropping masked cells (y < 0) or non-finite rows."""
    ev = np.asarray(evidence, dtype=np.float64)
    y = np.asarray(y_cells)
    if ev.ndim == 3:
        x2d = ev.reshape(-1, ev.shape[-1])
        y1d = y.reshape(-1)
    elif ev.ndim == 2:
        x2d = ev
        y1d = y.reshape(-1)
    else:
        raise ValueError(f"evidence must be 2D or 3D, got shape {ev.shape}")

    if x2d.shape[1] != len(EVIDENCE_FEATURE_NAMES):
        raise ValueError(
            f"evidence last dimension must be {len(EVIDENCE_FEATURE_NAMES)}, got {x2d.shape[1]}"
        )
    if x2d.shape[0] != y1d.shape[0]:
        raise ValueError(f"evidence cell count {x2d.shape[0]} != y cell count {y1d.shape[0]}")

    valid = (y1d >= 0) & np.all(np.isfinite(x2d), axis=1)
    return x2d[valid], (y1d[valid] > 0).astype(np.int8)


class ReliabilityCombiner:
    """Logistic Regression combiner implementing 2209-A Eqs. 4 & 8 with strict train-only fit and no Isotonic.

    Theoretical coverage boundary:
    - Combined reliability scores r_j(x_i) and U(x_i) are learned heuristic estimates and carry NO
      finite-sample conformal coverage guarantee (`has_theoretical_coverage_guarantee = False`).
    - C0/C1 finite-sample coverage guarantees apply solely to the unmodified conformal layer outputs
      (`p_values_full`, `conformal_intervals_95`) under exchangeability.
    - When `calibrate_post_hoc` uses `val_calib` for Platt/Temperature accept-reject after
      `ConformalSuite` was fit on `val_calib`, `ConformalSuite` remains immutable, but clean-row
      conformal evidence on `val_calib` is in-sample relative to `ConformalSuite`; therefore final
      unbiased calibration quality (Brier/ECE) is independently verified once on sealed `test` in T2.
    """

    has_theoretical_coverage_guarantee: bool = False
    coverage_guarantee_scope: str = "none_learned_reliability_score_only"

    def __init__(
        self,
        cfg: IP3Config,
        *,
        use_cross_group: bool = True,
        seed: int = 42,
    ) -> None:
        self.cfg = cfg
        self.use_cross_group = bool(use_cross_group)
        self.seed = int(seed)
        self._urg_indices: tuple[int, ...] = tuple(
            cfg.verifiable_66.index(u) for u in cfg.constant_zero_urg_3
        )

        self._scaler: StandardScaler | None = None
        self._lr: LogisticRegression | None = None
        self.selected_c: float | None = None
        self._c_audit_records: list[dict[str, Any]] = []

        # Explicit uncalibrated Identity default — never mislabeled as calibrated
        self.post_calibrator_method: str = "identity"
        self.is_post_calibrated: bool = False
        self.post_calibration_status: str = "uncalibrated_identity_raw_scores"
        self._post_calibrator_params: Any = None
        self._post_cal_audit_records: list[dict[str, Any]] = []
        self._is_fitted: bool = False

    def fit(
        self,
        evidence_train: np.ndarray,
        y_train: np.ndarray,
        *,
        splits: np.ndarray | None = None,
        source_name: str = "synthetic_train",
        evidence_val_select: np.ndarray | None = None,
        y_val_select: np.ndarray | None = None,
        splits_val_select: np.ndarray | None = None,
        max_train_cells: int | None = None,
    ) -> ReliabilityCombiner:
        """Fit standardized LogisticRegression strictly on train synthetic cells; tune C strictly on val_select."""
        _assert_exact_split(splits, "train", "ReliabilityCombiner.fit")
        src_l = str(source_name).strip().lower()
        if "extractor_a" in src_l or "real" in src_l:
            raise ValueError(
                f"ReliabilityCombiner must NEVER train on real extractor_a data (got source_name={source_name!r})."
            )

        x_tr, y_tr = _flatten_valid_cells(evidence_train, y_train)
        if x_tr.shape[0] == 0 or len(np.unique(y_tr)) < 2:
            raise ValueError("ReliabilityCombiner.fit requires both clean (0) and erroneous (1) training cells.")

        if max_train_cells is not None and x_tr.shape[0] > int(max_train_cells):
            rng = np.random.default_rng(self.seed)
            pos_idx = np.flatnonzero(y_tr == 1)
            neg_idx = np.flatnonzero(y_tr == 0)
            n_pos_keep = min(len(pos_idx), max(1, int(max_train_cells) // 2))
            n_neg_keep = min(len(neg_idx), int(max_train_cells) - n_pos_keep)
            chosen = np.sort(
                np.concatenate(
                    [
                        rng.choice(pos_idx, size=n_pos_keep, replace=False),
                        rng.choice(neg_idx, size=n_neg_keep, replace=False),
                    ]
                )
            )
            x_tr, y_tr = x_tr[chosen], y_tr[chosen]

        scaler = StandardScaler()
        x_tr_s = scaler.fit_transform(x_tr)

        self._c_audit_records = []
        if evidence_val_select is not None and y_val_select is not None:
            _assert_exact_split(splits_val_select, "val_select", "ReliabilityCombiner.fit(val_select)")
            x_vs, y_vs = _flatten_valid_cells(evidence_val_select, y_val_select)
            x_vs_s = scaler.transform(x_vs)
            has_both_vs = len(np.unique(y_vs)) >= 2

            best_model: LogisticRegression | None = None
            best_c = float(self.cfg.combiner_c_grid[0])
            best_key = (-2.0, float("-inf"))

            for c_val in self.cfg.combiner_c_grid:
                lr = LogisticRegression(
                    C=float(c_val),
                    class_weight="balanced",
                    solver="lbfgs",
                    max_iter=500,
                    random_state=self.seed,
                )
                lr.fit(x_tr_s, y_tr)
                p_vs = lr.predict_proba(x_vs_s)[:, 1]
                ll = float(log_loss(y_vs, p_vs, labels=[0, 1]))
                auc = float(roc_auc_score(y_vs, p_vs)) if has_both_vs else float("nan")
                brier = float(brier_score_loss(y_vs, p_vs))
                self._c_audit_records.append(
                    {
                        "C": float(c_val),
                        "val_select_auroc": auc,
                        "val_select_logloss": ll,
                        "val_select_brier": brier,
                    }
                )
                key = (auc if math.isfinite(auc) else -1.0, -ll)
                if key > best_key:
                    best_key = key
                    best_model = lr
                    best_c = float(c_val)

            assert best_model is not None
            self._lr = best_model
            self.selected_c = best_c
        else:
            default_c = 1.0 if 1.0 in self.cfg.combiner_c_grid else float(self.cfg.combiner_c_grid[0])
            lr = LogisticRegression(
                C=default_c,
                class_weight="balanced",
                solver="lbfgs",
                max_iter=500,
                random_state=self.seed,
            )
            lr.fit(x_tr_s, y_tr)
            self._lr = lr
            self.selected_c = default_c

        self._scaler = scaler
        # Reset post-calibrator cleanly to uncalibrated Identity on every fresh fit
        self.post_calibrator_method = "identity"
        self.is_post_calibrated = False
        self.post_calibration_status = "uncalibrated_identity_raw_scores"
        self._post_calibrator_params = None
        self._post_cal_audit_records = []
        self._is_fitted = True
        return self

    def _raw_error_proba_2d(self, x2d: np.ndarray) -> np.ndarray:
        if not self._is_fitted or self._scaler is None or self._lr is None:
            raise RuntimeError("ReliabilityCombiner must be fit on train before predicting.")
        x_s = self._scaler.transform(x2d)
        return self._lr.predict_proba(x_s)[:, 1].astype(np.float64)

    @staticmethod
    def _apply_post_cal(raw_p: np.ndarray, method: str, params: Any) -> np.ndarray:
        if method == "identity":
            return np.clip(raw_p, 0.0, 1.0)
        logits = _safe_logit(raw_p)
        if method == "platt":
            return np.clip(params.predict_proba(logits[:, None])[:, 1], 0.0, 1.0)
        if method == "temperature":
            return np.clip(_sigmoid(logits / float(params)), 0.0, 1.0)
        raise ValueError(f"Unsupported post-calibrator method '{method}'.")

    def calibrate_post_hoc(
        self,
        evidence_val_select: np.ndarray,
        y_val_select: np.ndarray,
        evidence_val_calib: np.ndarray,
        y_val_calib: np.ndarray,
        *,
        splits_val_select: np.ndarray,
        splits_val_calib: np.ndarray,
        candidate_methods: Sequence[str] | None = None,
    ) -> pd.DataFrame:
        """Fit Platt/Temperature on val_select and accept ONLY if val_calib transfer improves both Brier & LogLoss."""
        if not self._is_fitted:
            raise RuntimeError("ReliabilityCombiner must be fit before calibrate_post_hoc().")
        _assert_exact_split(splits_val_select, "val_select", "calibrate_post_hoc(val_select)")
        _assert_exact_split(splits_val_calib, "val_calib", "calibrate_post_hoc(val_calib)")

        methods = tuple(
            str(m).strip().lower()
            for m in (candidate_methods if candidate_methods is not None else self.cfg.combiner_allowed_post_calibrators)
        )
        for m in methods:
            if "isotonic" in m and self.cfg.combiner_forbid_isotonic:
                raise ValueError(
                    "Isotonic calibration is strictly forbidden in IP3 ReliabilityCombiner "
                    "(D-IP2-8 / ip3_design.md Section 4.5)."
                )
            if m not in set(self.cfg.combiner_allowed_post_calibrators):
                raise ValueError(
                    f"Post-calibrator '{m}' not allowed; expected subset of {self.cfg.combiner_allowed_post_calibrators}."
                )

        x_vs, y_vs = _flatten_valid_cells(evidence_val_select, y_val_select)
        x_vc, y_vc = _flatten_valid_cells(evidence_val_calib, y_val_calib)
        if x_vs.shape[0] == 0 or x_vc.shape[0] == 0:
            raise ValueError("calibrate_post_hoc requires non-empty valid cells on both val_select and val_calib.")
        raw_vs = self._raw_error_proba_2d(x_vs)
        raw_vc = self._raw_error_proba_2d(x_vc)
        logits_vs = _safe_logit(raw_vs)

        # Baseline Identity metrics on val_calib transfer set
        id_brier = float(brier_score_loss(y_vc, raw_vc))
        id_ll = float(log_loss(y_vc, raw_vc, labels=[0, 1]))

        fitted_candidates: dict[str, Any] = {"identity": None}
        records: list[dict[str, Any]] = []

        for m in methods:
            if m == "identity":
                params = None
                p_vc = raw_vc
            elif m == "platt":
                if len(np.unique(y_vs)) < 2:
                    continue
                platt = LogisticRegression(C=1e6, solver="lbfgs", max_iter=300)
                platt.fit(logits_vs[:, None], y_vs)
                params = platt
                p_vc = self._apply_post_cal(raw_vc, "platt", params)
            elif m == "temperature":
                if len(np.unique(y_vs)) < 2:
                    continue

                def _nll(temp: float) -> float:
                    p_t = _sigmoid(logits_vs / float(temp))
                    return float(log_loss(y_vs, p_t, labels=[0, 1]))

                res = minimize_scalar(_nll, bounds=(0.1, 10.0), method="bounded")
                params = float(res.x) if res.success else 1.0
                p_vc = self._apply_post_cal(raw_vc, "temperature", params)
            else:
                continue

            brier = float(brier_score_loss(y_vc, p_vc))
            ll = float(log_loss(y_vc, p_vc, labels=[0, 1]))
            passes_transfer = (m == "identity") or (brier < id_brier - 1e-6 and ll < id_ll - 1e-6)
            fitted_candidates[m] = params
            records.append(
                {
                    "method": m,
                    "val_calib_brier": brier,
                    "val_calib_logloss": ll,
                    "delta_brier_vs_identity": brier - id_brier,
                    "delta_logloss_vs_identity": ll - id_ll,
                    "passes_transfer_check": bool(passes_transfer),
                    "val_calib_shared_with_conformal_pool": True,
                    "has_theoretical_coverage_guarantee": False,
                }
            )

        audit_df = pd.DataFrame(records)
        self._post_cal_audit_records = records

        eligible = audit_df[(audit_df["method"] != "identity") & (audit_df["passes_transfer_check"])]
        if not eligible.empty:
            best_row = eligible.sort_values(
                by=["val_calib_brier", "val_calib_logloss", "method"], kind="mergesort"
            ).iloc[0]
            chosen_m = str(best_row["method"])
            self.post_calibrator_method = chosen_m
            self.is_post_calibrated = True
            self.post_calibration_status = f"calibrated_{chosen_m}_val_select_to_val_calib_verified"
            self._post_calibrator_params = fitted_candidates[chosen_m]
        else:
            self.post_calibrator_method = "identity"
            self.is_post_calibrated = False
            self.post_calibration_status = "uncalibrated_identity_raw_scores"
            self._post_calibrator_params = None

        return audit_df

    def predict_error_proba(self, evidence: np.ndarray) -> np.ndarray:
        """Predict cell-level error probability P(error | z_ij) preserving input leading shape."""
        ev = np.asarray(evidence, dtype=np.float64)
        orig_shape = ev.shape[:-1]
        if ev.size == 0:
            return np.zeros(orig_shape, dtype=np.float32)
        x2d = ev.reshape(-1, ev.shape[-1])
        raw_p = self._raw_error_proba_2d(x2d)
        cal_p = self._apply_post_cal(raw_p, self.post_calibrator_method, self._post_calibrator_params)
        return cal_p.reshape(orig_shape).astype(np.float32)

    def predict_reliability(
        self,
        evidence: np.ndarray,
        *,
        x_verifiable: np.ndarray | pd.DataFrame | None = None,
    ) -> tuple[np.ndarray, np.ndarray]:
        """Compute Eq. 4 reliability matrix r_j in [0, 1] (with R10 URG override) & Eq. 8 U(x) = max_j(1 - r_j)."""
        if evidence.ndim != 3 or evidence.shape[1] != len(self.cfg.verifiable_66):
            raise ValueError(f"evidence must have shape (N, 66, 10), got {evidence.shape}")
        if evidence.shape[0] == 0:
            return (
                np.zeros((0, len(self.cfg.verifiable_66)), dtype=np.float32),
                np.zeros(0, dtype=np.float32),
            )

        p_err = self.predict_error_proba(evidence)
        r_mat = np.clip(1.0 - p_err, 0.0, 1.0).astype(np.float32)

        # Deterministic R10 URG override (D-IP3-1): any non-zero or non-finite URG feature => r_j = 0.0
        if x_verifiable is not None:
            x_arr = (
                x_verifiable.loc[:, list(self.cfg.verifiable_66)].to_numpy(dtype=np.float64, copy=False)
                if isinstance(x_verifiable, pd.DataFrame)
                else np.asarray(x_verifiable, dtype=np.float64)
            )
            for j_urg in self._urg_indices:
                bad_urg = (~np.isfinite(x_arr[:, j_urg])) | (x_arr[:, j_urg] != 0.0)
                if bad_urg.any():
                    r_mat[bad_urg, j_urg] = 0.0

        u_score = np.max(1.0 - r_mat, axis=1).astype(np.float32)
        return r_mat, u_score

    def c_selection_audit_df(self) -> pd.DataFrame:
        return pd.DataFrame(self._c_audit_records)

    def post_calibration_audit_df(self) -> pd.DataFrame:
        return pd.DataFrame(self._post_cal_audit_records)

    def feature_weights(self) -> dict[str, float]:
        if not self._is_fitted or self._lr is None:
            raise RuntimeError("ReliabilityCombiner is not fitted.")
        coef = self._lr.coef_[0]
        return {name: float(w) for name, w in zip(EVIDENCE_FEATURE_NAMES, coef)}

    def save(self, out_path: Path) -> Path:
        if not self._is_fitted:
            raise RuntimeError("Cannot save unfitted ReliabilityCombiner.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "config_hash": self.cfg.config_hash,
            "use_cross_group": self.use_cross_group,
            "seed": self.seed,
            "scaler": self._scaler,
            "lr": self._lr,
            "selected_c": self.selected_c,
            "c_audit_records": self._c_audit_records,
            "post_calibrator_method": self.post_calibrator_method,
            "is_post_calibrated": self.is_post_calibrated,
            "post_calibration_status": self.post_calibration_status,
            "post_calibrator_params": self._post_calibrator_params,
            "post_cal_audit_records": self._post_cal_audit_records,
        }
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        joblib.dump(payload, tmp, compress=3)
        os.replace(tmp, out_path)
        return out_path

    @classmethod
    def load(cls, path: Path, cfg: IP3Config) -> ReliabilityCombiner:
        payload = joblib.load(path)
        if payload.get("config_hash") != cfg.config_hash:
            raise ValueError(
                f"Config hash mismatch when loading ReliabilityCombiner: "
                f"{payload.get('config_hash')} != {cfg.config_hash}"
            )
        obj = cls(cfg, use_cross_group=payload["use_cross_group"], seed=payload["seed"])
        obj._scaler = payload["scaler"]
        obj._lr = payload["lr"]
        obj.selected_c = payload["selected_c"]
        obj._c_audit_records = payload["c_audit_records"]
        obj.post_calibrator_method = payload["post_calibrator_method"]
        obj.is_post_calibrated = payload["is_post_calibrated"]
        obj.post_calibration_status = payload["post_calibration_status"]
        obj._post_calibrator_params = payload["post_calibrator_params"]
        obj._post_cal_audit_records = payload["post_cal_audit_records"]
        obj._is_fitted = True
        return obj
