"""Two-stage 3-fold session-disjoint OOF conditional GBDT predictors (63 full + 27 Clique-T) with Karar 1 masking & checkpointing."""

from __future__ import annotations

import json
import os
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import mean_absolute_error, r2_score
from sklearn.model_selection import GroupKFold
from xgboost import XGBRegressor

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip3.config import (
    IP3Config,
    get_cross_gbdt_predictors_for,
    get_full_gbdt_predictors_for,
)
from sezgi.ip3.interfaces import (
    ConditionalPrediction,
    extract_schema_and_gbdt_matrices,
)

_MAX_EXPM1_ARG = 700.0


def _stable_seed(base_seed: int, *parts: Any) -> int:
    """Deterministic cross-process 31-bit integer seed (immune to PYTHONHASHSEED)."""
    payload = ":".join([str(base_seed), *(str(p) for p in parts)]).encode("utf-8")
    return int(zlib.crc32(payload) & 0x7FFFFFFF)


def resolve_xgb_device(requested: str = "auto") -> str:
    """Resolve 'auto'/'cuda'/'cpu' cleanly by probing tiny XGBoost CUDA fit when requested."""
    req = requested.strip().lower()
    if req == "cpu":
        return "cpu"
    if req not in {"auto", "cuda"}:
        raise ValueError(f"Unsupported XGBoost device '{requested}'. Expected 'auto', 'cuda', or 'cpu'.")
    try:
        x_probe = np.array([[0.0, 1.0], [1.0, 0.0], [0.5, 0.5], [1.0, 1.0]], dtype=np.float32)
        y_probe = np.array([0.0, 1.0, 0.5, 1.0], dtype=np.float32)
        probe = XGBRegressor(
            tree_method="hist",
            device="cuda",
            n_estimators=2,
            max_depth=2,
            random_state=42,
            verbosity=0,
        )
        probe.fit(x_probe, y_probe)
        return "cuda"
    except Exception:
        if req == "cuda":
            raise
        return "cpu"


class SignedLogTransformer:
    """Heavy-tail signed-log target transform T(y) = sign(y) * log(1 + |y| / lambda) fit strictly on train."""

    def __init__(self, scale_lambda: float = 1.0) -> None:
        self.scale_lambda: float = float(scale_lambda)

    def fit(self, y_train: np.ndarray) -> SignedLogTransformer:
        arr = np.asarray(y_train, dtype=np.float64)
        fin = arr[np.isfinite(arr)]
        nz = np.abs(fin[fin != 0.0])
        med = float(np.median(nz)) if nz.size > 0 else 1.0
        self.scale_lambda = max(1.0, med)
        return self

    def transform(self, y: np.ndarray) -> np.ndarray:
        arr = np.asarray(y, dtype=np.float64)
        out = np.empty_like(arr, dtype=np.float64)
        fin = np.isfinite(arr)
        out[~fin] = arr[~fin]
        out[fin] = np.sign(arr[fin]) * np.log1p(np.abs(arr[fin]) / self.scale_lambda)
        return out

    def inverse_transform(self, z: np.ndarray) -> np.ndarray:
        arr = np.asarray(z, dtype=np.float64)
        out = np.empty_like(arr, dtype=np.float64)
        fin = np.isfinite(arr)
        out[~fin] = arr[~fin]
        clipped = np.clip(np.abs(arr[fin]), 0.0, _MAX_EXPM1_ARG)
        out[fin] = np.sign(arr[fin]) * self.scale_lambda * np.expm1(clipped)
        return out

    def local_scale_to_orig(self, g_hat_z: np.ndarray, sigma_hat_z: np.ndarray) -> np.ndarray:
        """Map transformed residual scale sigma_z back to approximate original feature units."""
        hi = self.inverse_transform(g_hat_z + sigma_hat_z)
        lo = self.inverse_transform(g_hat_z - sigma_hat_z)
        return 0.5 * np.abs(hi - lo)


class DegenerateConstantEstimator:
    """Deterministic zero-variance estimator for the 3 train-constant URG features (D-IP3-1 / R10)."""

    def __init__(self, feature_name: str, epsilon: float = 1.0) -> None:
        self.feature_name = feature_name
        self.epsilon = float(epsilon)

    def score_array(self, x_raw: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        arr = np.asarray(x_raw, dtype=np.float64)
        n = arr.shape[0]
        g_hat = np.zeros(n, dtype=np.float32)
        sigma_hat = np.full(n, self.epsilon, dtype=np.float32)
        s = np.where(np.isfinite(arr), np.abs(arr) / self.epsilon, np.inf).astype(np.float32)
        return g_hat, sigma_hat, s


def build_group_kfold_splits(
    group_ids: np.ndarray,
    n_splits: int = 3,
) -> list[tuple[np.ndarray, np.ndarray]]:
    """Construct session-disjoint GroupKFold splits and verify zero group overlap across every fold."""
    groups = np.asarray(group_ids)
    n_unique = len(np.unique(groups))
    if n_unique < n_splits:
        raise ValueError(
            f"GroupKFold requires at least {n_splits} unique session groups, got {n_unique}."
        )
    gkf = GroupKFold(n_splits=n_splits)
    dummy_x = np.zeros(len(groups), dtype=np.int8)
    folds: list[tuple[np.ndarray, np.ndarray]] = []
    for tr_idx, va_idx in gkf.split(dummy_x, groups=groups):
        if not set(groups[tr_idx]).isdisjoint(set(groups[va_idx])):
            raise ValueError("Session leakage detected across GroupKFold split.")
        folds.append((tr_idx, va_idx))
    return folds


def apply_karar1_training_masks(
    gbdt_df: pd.DataFrame,
    target_col: str,
    predictor_cols: tuple[str, ...],
    pair_ids: np.ndarray | None,
    reliability_masks: FeatureReliabilityMasks | None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, int]]:
    """Enforce Karar 1 cell-level masking: drop bad/non-finite targets; NaN-mask bad/non-finite predictors."""
    n_rows = len(gbdt_df)
    y_raw = gbdt_df[target_col].to_numpy(dtype=np.float64)
    finite_y = np.isfinite(y_raw)
    keep = finite_y.copy()
    n_dropped_nonfinite = int((~finite_y).sum())
    n_dropped_karar1 = 0
    n_masked_pred_cells = 0

    x_mat = gbdt_df.loc[:, list(predictor_cols)].to_numpy(dtype=np.float32, copy=True)
    # Replace +-inf in predictors with NaN so XGBoost uses native missing-value splits
    inf_pred = np.isinf(x_mat)
    if inf_pred.any():
        x_mat[inf_pred] = np.nan

    if pair_ids is not None and reliability_masks is not None and reliability_masks.verified_pair_ids:
        pids_str = np.asarray(pair_ids, dtype=object)
        verified_set = reliability_masks.verified_pair_ids
        pred_to_idx = {col: idx for idx, col in enumerate(predictor_cols)}
        for row_i, pid in enumerate(pids_str):
            pid_s = str(pid)
            if pid_s not in verified_set:
                continue
            if keep[row_i] and reliability_masks.is_known_bad_or_ambiguous(pid_s, target_col):
                keep[row_i] = False
                n_dropped_karar1 += 1
                continue
            if keep[row_i]:
                for pred_col, col_j in pred_to_idx.items():
                    if reliability_masks.is_known_bad_or_ambiguous(pid_s, pred_col):
                        x_mat[row_i, col_j] = np.nan
                        n_masked_pred_cells += 1

    stats = {
        "n_input_rows": n_rows,
        "n_kept_rows": int(keep.sum()),
        "n_dropped_nonfinite": n_dropped_nonfinite,
        "n_dropped_karar1": n_dropped_karar1,
        "n_masked_pred_cells": n_masked_pred_cells,
    }
    return keep, x_mat[keep], y_raw[keep], stats


def subsample_train_by_sessions(
    group_ids: np.ndarray,
    protocol_values: np.ndarray,
    day_values: np.ndarray | None,
    max_rows: int,
    seed: int,
) -> np.ndarray:
    """Deterministic session-preserving stratified subsample keeping entire weekly_group_id sessions intact."""
    n_total = len(group_ids)
    if max_rows <= 0 or n_total <= max_rows:
        return np.arange(n_total, dtype=np.int64)

    rng = np.random.default_rng(_stable_seed(seed, "subsample_sessions"))
    day_arr = (
        np.asarray(day_values, dtype=object)
        if day_values is not None
        else np.full(n_total, "all", dtype=object)
    )
    proto_arr = np.asarray(protocol_values, dtype=np.int64)

    # Map each unique session group to its primary stratum (first occurrence) and row indices
    meta = pd.DataFrame(
        {
            "row_idx": np.arange(n_total, dtype=np.int64),
            "group_id": np.asarray(group_ids, dtype=object),
            "stratum": [f"{d}:{p}" for d, p in zip(day_arr, proto_arr)],
        }
    )
    sess_df = meta.groupby("group_id", sort=True).agg(
        stratum=("stratum", "first"),
        size=("row_idx", "size"),
    )

    selected_groups: list[str] = []
    strata_counts = sess_df.groupby("stratum")["size"].sum()
    for stratum, stratum_rows in strata_counts.items():
        quota = max(1, int(round(max_rows * (stratum_rows / n_total))))
        cand = sess_df.index[sess_df["stratum"] == stratum].to_numpy()
        perm = rng.permutation(len(cand))
        taken = 0
        for p_idx in perm:
            g_id = cand[p_idx]
            selected_groups.append(g_id)
            taken += int(sess_df.loc[g_id, "size"])
            if taken >= quota:
                break

    sel_set = set(selected_groups)
    keep_idx = meta.loc[meta["group_id"].isin(sel_set), "row_idx"].to_numpy(dtype=np.int64)
    keep_idx.sort()
    return keep_idx


@dataclass
class TargetConditionalModel:
    """Fitted 3-fold OOF mean ensemble + OOF residual scale estimator for one target feature."""

    target: str
    model_kind: str
    predictor_names: tuple[str, ...]
    transformer: SignedLogTransformer
    mean_models: tuple[XGBRegressor, ...]
    scale_model: XGBRegressor
    epsilon: float
    oof_r2: float
    oof_mae: float
    n_train_used: int
    n_dropped_karar1: int
    n_dropped_nonfinite: int
    n_masked_pred_cells: int
    fit_seconds: float
    config_hash: str
    seed: int
    oof_folds: int
    max_train_rows: int

    def booster_feature_names(self) -> tuple[tuple[str, ...], ...]:
        """Return exact feature names stored inside every fitted XGBoost booster (for leakage audits)."""
        names: list[tuple[str, ...]] = []
        for m in (*self.mean_models, self.scale_model):
            fnames = m.get_booster().feature_names
            names.append(tuple(fnames) if fnames is not None else ())
        return tuple(names)

    def predict_transformed(self, gbdt_df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Predict transformed conditional center g_hat_z and floored scale sigma_hat_z."""
        x_df = gbdt_df.loc[:, list(self.predictor_names)].astype(np.float32, copy=True)
        arr = x_df.to_numpy(dtype=np.float32, copy=False)
        inf_mask = np.isinf(arr)
        if inf_mask.any():
            arr = arr.copy()
            arr[inf_mask] = np.nan
            x_df = pd.DataFrame(arr, columns=list(self.predictor_names), index=x_df.index)

        mean_preds = np.mean(
            [m.predict(x_df).astype(np.float64) for m in self.mean_models],
            axis=0,
        )
        raw_sigma = self.scale_model.predict(x_df).astype(np.float64)
        sigma_hat = np.maximum(raw_sigma, self.epsilon)
        return mean_preds.astype(np.float32), sigma_hat.astype(np.float32)


def _atomic_joblib_dump(obj: Any, target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    joblib.dump(obj, tmp_path, compress=3)
    os.replace(tmp_path, target_path)


def _atomic_json_dump(payload: dict[str, Any], target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp_path, target_path)


class ConditionalRegressorSuite:
    """Manages all 63 full-(x_-j) + 27 Clique-T cross-group OOF GBDTs + 3 URG degenerate stubs."""

    def __init__(
        self,
        cfg: IP3Config,
        *,
        device: str = "auto",
        seed: int = 42,
    ) -> None:
        self.cfg = cfg
        self.device = resolve_xgb_device(device)
        self.seed = int(seed)
        self.full_models: dict[str, TargetConditionalModel] = {}
        self.cross_models: dict[str, TargetConditionalModel] = {}
        self.urg_estimators: dict[str, DegenerateConstantEstimator] = {
            col: DegenerateConstantEstimator(col, epsilon=1.0)
            for col in cfg.constant_zero_urg_3
        }
        self.resumed_full_targets: set[str] = set()
        self.resumed_cross_targets: set[str] = set()
        self.train_subsample_rows: int = 0
        self.fitted_max_train_rows: int = cfg.max_train_rows

    def _is_valid_checkpoint(
        self,
        model: TargetConditionalModel,
        target: str,
        model_kind: str,
        predictor_names: tuple[str, ...],
        max_rows: int,
    ) -> bool:
        return (
            isinstance(model, TargetConditionalModel)
            and model.target == target
            and model.model_kind == model_kind
            and model.predictor_names == predictor_names
            and model.config_hash == self.cfg.config_hash
            and model.seed == self.seed
            and model.oof_folds == self.cfg.oof_folds
            and model.max_train_rows == max_rows
        )

    def _fit_single_target(
        self,
        gbdt_df: pd.DataFrame,
        group_ids: np.ndarray,
        pair_ids: np.ndarray | None,
        reliability_masks: FeatureReliabilityMasks | None,
        *,
        target: str,
        model_kind: str,
        predictor_names: tuple[str, ...],
        max_rows: int,
        n_estimators_override: int | None,
    ) -> TargetConditionalModel:
        t0 = time.perf_counter()
        keep, x_arr, y_raw, mask_stats = apply_karar1_training_masks(
            gbdt_df=gbdt_df,
            target_col=target,
            predictor_cols=predictor_names,
            pair_ids=pair_ids,
            reliability_masks=reliability_masks,
        )
        kept_groups = group_ids[keep]
        if len(y_raw) < self.cfg.oof_folds * 2:
            raise ValueError(
                f"Insufficient clean rows ({len(y_raw)}) for target '{target}' ({model_kind})."
            )

        transformer = SignedLogTransformer().fit(y_raw)
        y_z = transformer.transform(y_raw).astype(np.float32)

        q75, q25 = np.percentile(y_z, [75.0, 25.0])
        iqr_z = float(q75 - q25)
        epsilon = max(self.cfg.min_sigma_floor, self.cfg.min_sigma_iqr_fraction * iqr_z)

        x_df = pd.DataFrame(x_arr, columns=list(predictor_names))
        folds = build_group_kfold_splits(kept_groups, n_splits=self.cfg.oof_folds)

        n_est_mean = int(n_estimators_override) if n_estimators_override else self.cfg.mean_n_estimators
        n_est_scale = int(n_estimators_override) if n_estimators_override else self.cfg.scale_n_estimators
        n_jobs = 1 if self.device == "cuda" else -1

        oof_pred = np.empty(len(y_z), dtype=np.float32)
        mean_models: list[XGBRegressor] = []
        for fold_i, (tr_idx, va_idx) in enumerate(folds):
            model = XGBRegressor(
                tree_method="hist",
                device=self.device,
                objective="reg:absoluteerror",
                n_estimators=n_est_mean,
                max_depth=self.cfg.mean_max_depth,
                learning_rate=self.cfg.mean_learning_rate,
                subsample=0.8,
                colsample_bytree=0.8,
                random_state=_stable_seed(self.seed, model_kind, target, "mean", fold_i),
                n_jobs=n_jobs,
                verbosity=0,
            )
            model.fit(x_df.iloc[tr_idx], y_z[tr_idx])
            oof_pred[va_idx] = model.predict(x_df.iloc[va_idx]).astype(np.float32)
            mean_models.append(model)

        oof_abs_resid = np.abs(y_z - oof_pred).astype(np.float32)
        oof_mae = float(mean_absolute_error(y_z, oof_pred))
        oof_r2 = float(r2_score(y_z, oof_pred)) if float(np.std(y_z)) > 1e-12 else 1.0

        # Stage 2: Fit scale model strictly on unbiased OOF absolute residuals
        scale_model = XGBRegressor(
            tree_method="hist",
            device=self.device,
            objective="reg:pseudohubererror",
            n_estimators=n_est_scale,
            max_depth=self.cfg.scale_max_depth,
            learning_rate=self.cfg.scale_learning_rate,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=_stable_seed(self.seed, model_kind, target, "scale"),
            n_jobs=n_jobs,
            verbosity=0,
        )
        scale_model.fit(x_df, oof_abs_resid)

        fit_sec = float(time.perf_counter() - t0)
        return TargetConditionalModel(
            target=target,
            model_kind=model_kind,
            predictor_names=predictor_names,
            transformer=transformer,
            mean_models=tuple(mean_models),
            scale_model=scale_model,
            epsilon=float(epsilon),
            oof_r2=oof_r2,
            oof_mae=oof_mae,
            n_train_used=mask_stats["n_kept_rows"],
            n_dropped_karar1=mask_stats["n_dropped_karar1"],
            n_dropped_nonfinite=mask_stats["n_dropped_nonfinite"],
            n_masked_pred_cells=mask_stats["n_masked_pred_cells"],
            fit_seconds=fit_sec,
            config_hash=self.cfg.config_hash,
            seed=self.seed,
            oof_folds=self.cfg.oof_folds,
            max_train_rows=max_rows,
        )

    def fit(
        self,
        train_df: pd.DataFrame,
        group_ids: np.ndarray,
        *,
        pair_ids: np.ndarray | None = None,
        reliability_masks: FeatureReliabilityMasks | None = None,
        splits: np.ndarray | None = None,
        day_series: np.ndarray | None = None,
        max_rows: int | None = None,
        target_subset_full: tuple[str, ...] | None = None,
        target_subset_cross: tuple[str, ...] | None = None,
        checkpoint_dir: Path | None = None,
        resume: bool = True,
        n_estimators_override: int | None = None,
        progress_callback: Callable[[str, str, int, int, float, bool], None] | None = None,
    ) -> ConditionalRegressorSuite:
        """Fit full-(x_-j) and Clique-T cross-group OOF GBDT models strictly on train split with checkpoint/resume."""
        # Hard split guard: conditional regressors must train ONLY on 'train'
        if splits is not None:
            unique_splits = {str(s).strip().lower() for s in splits}
            if unique_splits != {"train"}:
                raise ValueError(
                    f"ConditionalRegressorSuite.fit accepts ONLY 'train' split rows, got {sorted(unique_splits)}."
                )

        prepared = extract_schema_and_gbdt_matrices(train_df, self.cfg, allow_extra_metadata=True)
        gbdt_full_df = prepared.gbdt_df
        eff_max_rows = int(max_rows) if max_rows is not None else self.cfg.max_train_rows
        self.fitted_max_train_rows = eff_max_rows

        sub_idx = subsample_train_by_sessions(
            group_ids=np.asarray(group_ids),
            protocol_values=gbdt_full_df[self.cfg.protocol_column].to_numpy(),
            day_values=day_series,
            max_rows=eff_max_rows,
            seed=self.seed,
        )
        gbdt_sub = gbdt_full_df.iloc[sub_idx].reset_index(drop=True)
        groups_sub = np.asarray(group_ids)[sub_idx]
        pairs_sub = np.asarray(pair_ids)[sub_idx] if pair_ids is not None else None
        self.train_subsample_rows = len(gbdt_sub)

        full_targets = target_subset_full if target_subset_full is not None else self.cfg.active_targets_63
        cross_targets = target_subset_cross if target_subset_cross is not None else self.cfg.clique_t_27

        total_jobs = len(full_targets) + len(cross_targets)
        done_jobs = 0

        for model_kind, targets in (("full", full_targets), ("cross", cross_targets)):
            store = self.full_models if model_kind == "full" else self.cross_models
            resumed_set = self.resumed_full_targets if model_kind == "full" else self.resumed_cross_targets

            for target in targets:
                predictor_names = (
                    get_full_gbdt_predictors_for(target, self.cfg)
                    if model_kind == "full"
                    else get_cross_gbdt_predictors_for(target, self.cfg)
                )
                ckpt_path = (checkpoint_dir / model_kind / f"{target}.joblib") if checkpoint_dir else None
                resumed = False

                if ckpt_path is not None and resume and ckpt_path.exists():
                    loaded = joblib.load(ckpt_path)
                    if self._is_valid_checkpoint(loaded, target, model_kind, predictor_names, eff_max_rows):
                        store[target] = loaded
                        resumed_set.add(target)
                        resumed = True

                if not resumed:
                    fitted = self._fit_single_target(
                        gbdt_df=gbdt_sub,
                        group_ids=groups_sub,
                        pair_ids=pairs_sub,
                        reliability_masks=reliability_masks,
                        target=target,
                        model_kind=model_kind,
                        predictor_names=predictor_names,
                        max_rows=eff_max_rows,
                        n_estimators_override=n_estimators_override,
                    )
                    store[target] = fitted
                    if ckpt_path is not None:
                        _atomic_joblib_dump(fitted, ckpt_path)
                        self._write_checkpoint_manifest(checkpoint_dir, eff_max_rows)

                done_jobs += 1
                if progress_callback is not None:
                    progress_callback(model_kind, target, done_jobs, total_jobs, store[target].fit_seconds, resumed)

        if checkpoint_dir is not None:
            self._write_checkpoint_manifest(checkpoint_dir, eff_max_rows)

        return self

    def _write_checkpoint_manifest(self, checkpoint_dir: Path, max_rows: int) -> None:
        manifest = {
            "config_hash": self.cfg.config_hash,
            "seed": self.seed,
            "device": self.device,
            "oof_folds": self.cfg.oof_folds,
            "max_train_rows": max_rows,
            "train_subsample_rows": self.train_subsample_rows,
            "completed_full_targets": sorted(self.full_models.keys()),
            "completed_cross_targets": sorted(self.cross_models.keys()),
            "n_completed_full": len(self.full_models),
            "n_completed_cross": len(self.cross_models),
        }
        _atomic_json_dump(manifest, checkpoint_dir / "checkpoint_manifest.json")

    def assert_complete(self) -> None:
        """Verify all 63 full-(x_-j) and all 27 Clique-T cross-group models are fitted."""
        missing_full = sorted(set(self.cfg.active_targets_63) - set(self.full_models.keys()))
        missing_cross = sorted(set(self.cfg.clique_t_27) - set(self.cross_models.keys()))
        if missing_full or missing_cross:
            raise ValueError(
                f"Incomplete ConditionalRegressorSuite: missing {len(missing_full)} full and "
                f"{len(missing_cross)} cross targets."
            )

    def predict(self, df: pd.DataFrame) -> ConditionalPrediction:
        """Predict full-(x_-j) (N, 66) and Clique-T cross-group (N, 27) centers, scales, and normalized residuals."""
        prepared = extract_schema_and_gbdt_matrices(df, self.cfg, allow_extra_metadata=False)
        schema_df = prepared.schema_df
        gbdt_df = prepared.gbdt_df
        n_rows = len(gbdt_df)

        g_hat_full_z = np.full((n_rows, 66), np.nan, dtype=np.float32)
        sigma_hat_full_z = np.full((n_rows, 66), np.nan, dtype=np.float32)
        s_full = np.full((n_rows, 66), np.nan, dtype=np.float32)
        g_hat_full_orig = np.full((n_rows, 66), np.nan, dtype=np.float32)
        sigma_hat_full_orig = np.full((n_rows, 66), np.nan, dtype=np.float32)

        for j_idx, col in enumerate(self.cfg.verifiable_66):
            x_raw = schema_df[col].to_numpy(dtype=np.float64)
            if col in self.urg_estimators:
                g_u, sig_u, s_u = self.urg_estimators[col].score_array(x_raw)
                g_hat_full_z[:, j_idx] = g_u
                sigma_hat_full_z[:, j_idx] = sig_u
                s_full[:, j_idx] = s_u
                g_hat_full_orig[:, j_idx] = g_u
                sigma_hat_full_orig[:, j_idx] = sig_u
                continue

            model = self.full_models.get(col)
            if model is None:
                continue

            g_z, sig_z = model.predict_transformed(gbdt_df)
            y_z = model.transformer.transform(x_raw)
            fin = np.isfinite(x_raw)
            s_col = np.full(n_rows, np.inf, dtype=np.float32)
            s_col[fin] = (np.abs(y_z[fin] - g_z[fin]) / (sig_z[fin] + model.epsilon)).astype(np.float32)

            g_hat_full_z[:, j_idx] = g_z
            sigma_hat_full_z[:, j_idx] = sig_z
            s_full[:, j_idx] = s_col
            g_hat_full_orig[:, j_idx] = model.transformer.inverse_transform(g_z).astype(np.float32)
            sigma_hat_full_orig[:, j_idx] = model.transformer.local_scale_to_orig(g_z, sig_z).astype(np.float32)

        g_hat_cross_z = np.full((n_rows, 27), np.nan, dtype=np.float32)
        sigma_hat_cross_z = np.full((n_rows, 27), np.nan, dtype=np.float32)
        s_cross = np.full((n_rows, 27), np.nan, dtype=np.float32)

        for c_idx, col in enumerate(self.cfg.clique_t_27):
            model = self.cross_models.get(col)
            if model is None:
                continue
            x_raw = schema_df[col].to_numpy(dtype=np.float64)
            g_z, sig_z = model.predict_transformed(gbdt_df)
            y_z = model.transformer.transform(x_raw)
            fin = np.isfinite(x_raw)
            s_col = np.full(n_rows, np.inf, dtype=np.float32)
            s_col[fin] = (np.abs(y_z[fin] - g_z[fin]) / (sig_z[fin] + model.epsilon)).astype(np.float32)

            g_hat_cross_z[:, c_idx] = g_z
            sigma_hat_cross_z[:, c_idx] = sig_z
            s_cross[:, c_idx] = s_col

        return ConditionalPrediction(
            feature_names_66=self.cfg.verifiable_66,
            clique_t_names_27=self.cfg.clique_t_27,
            g_hat_full_transformed=g_hat_full_z,
            sigma_hat_full_transformed=sigma_hat_full_z,
            s_full=s_full,
            g_hat_full_orig=g_hat_full_orig,
            sigma_hat_full_orig=sigma_hat_full_orig,
            g_hat_cross_transformed=g_hat_cross_z,
            sigma_hat_cross_transformed=sigma_hat_cross_z,
            s_cross=s_cross,
        )

    def oof_summary_df(self) -> pd.DataFrame:
        """Return per-(model_kind, target) OOF performance, scale, and masking summary."""
        rows: list[dict[str, Any]] = []
        for kind, store in (("full", self.full_models), ("cross", self.cross_models)):
            for target, m in store.items():
                rows.append(
                    {
                        "model_kind": kind,
                        "target": target,
                        "n_predictors": len(m.predictor_names),
                        "scale_lambda": m.transformer.scale_lambda,
                        "epsilon": m.epsilon,
                        "oof_r2": m.oof_r2,
                        "oof_mae": m.oof_mae,
                        "n_train_used": m.n_train_used,
                        "n_dropped_karar1": m.n_dropped_karar1,
                        "n_dropped_nonfinite": m.n_dropped_nonfinite,
                        "n_masked_pred_cells": m.n_masked_pred_cells,
                        "fit_seconds": m.fit_seconds,
                    }
                )
        return pd.DataFrame(rows)

    def save(self, out_dir: Path) -> Path:
        """Save full suite atomically into per-target joblib files + manifest."""
        out_dir.mkdir(parents=True, exist_ok=True)
        for target, m in self.full_models.items():
            _atomic_joblib_dump(m, out_dir / "full" / f"{target}.joblib")
        for target, m in self.cross_models.items():
            _atomic_joblib_dump(m, out_dir / "cross" / f"{target}.joblib")
        self._write_checkpoint_manifest(out_dir, self.fitted_max_train_rows)
        return out_dir

    @classmethod
    def load(cls, out_dir: Path, cfg: IP3Config, *, device: str = "auto") -> ConditionalRegressorSuite:
        """Reload a saved ConditionalRegressorSuite, verify config_hash, and bind boosters to target device."""
        manifest_path = out_dir / "checkpoint_manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"Conditional suite manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["config_hash"] != cfg.config_hash:
            raise ValueError(
                f"Config hash mismatch when loading ConditionalRegressorSuite: "
                f"{manifest['config_hash']} != {cfg.config_hash}"
            )
        suite = cls(cfg, device=device, seed=int(manifest["seed"]))
        suite.train_subsample_rows = int(manifest.get("train_subsample_rows", 0))
        suite.fitted_max_train_rows = int(manifest.get("max_train_rows", cfg.max_train_rows))
        for target in manifest["completed_full_targets"]:
            tm: TargetConditionalModel = joblib.load(out_dir / "full" / f"{target}.joblib")
            for est in (*tm.mean_models, tm.scale_model):
                est.set_params(device=suite.device)
                est.get_booster().set_param({"device": suite.device})
            suite.full_models[target] = tm
        for target in manifest["completed_cross_targets"]:
            tm = joblib.load(out_dir / "cross" / f"{target}.joblib")
            for est in (*tm.mean_models, tm.scale_model):
                est.set_params(device=suite.device)
                est.get_booster().set_param({"device": suite.device})
            suite.cross_models[target] = tm
        return suite
