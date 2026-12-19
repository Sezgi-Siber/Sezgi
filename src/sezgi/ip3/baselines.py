"""Clean-train unsupervised anomaly baselines for IP3 benchmarking (Z-Score, Isolation Forest, Mahalanobis)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip3.conditional import SignedLogTransformer, subsample_train_by_sessions
from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import extract_schema_and_gbdt_matrices


def _assert_train_only_splits(splits: np.ndarray | None, cls_name: str) -> None:
    if splits is None:
        return
    unique_splits = {str(s).strip().lower() for s in splits}
    if unique_splits != {"train"}:
        raise ValueError(
            f"{cls_name}.fit accepts ONLY 'train' split rows, got {sorted(unique_splits)}."
        )


def _extract_verifiable_array(
    df: pd.DataFrame,
    cfg: IP3Config,
    *,
    allow_extra_metadata: bool = True,
) -> np.ndarray:
    prepared = extract_schema_and_gbdt_matrices(df, cfg, allow_extra_metadata=allow_extra_metadata)
    return prepared.schema_df.loc[:, list(cfg.verifiable_66)].to_numpy(dtype=np.float64, copy=True)


def _apply_karar1_cell_nan_mask(
    x_mat: np.ndarray,
    cfg: IP3Config,
    pair_ids: np.ndarray | None,
    reliability_masks: FeatureReliabilityMasks | None,
) -> np.ndarray:
    """Mask non-finite entries and Karar 1 natural_b_error / needs_review cells as NaN for clean training."""
    out = x_mat.copy()
    out[~np.isfinite(out)] = np.nan
    if pair_ids is None or reliability_masks is None or not reliability_masks.verified_pair_ids:
        return out

    pids = np.asarray(pair_ids, dtype=object)
    verified = reliability_masks.verified_pair_ids
    for i, pid in enumerate(pids):
        pid_s = str(pid)
        if pid_s not in verified:
            continue
        for j, feat in enumerate(cfg.verifiable_66):
            if np.isfinite(out[i, j]) and reliability_masks.is_known_bad_or_ambiguous(pid_s, feat):
                out[i, j] = np.nan
    return out


def _atomic_joblib_save(payload: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    joblib.dump(payload, tmp, compress=3)
    os.replace(tmp, out_path)
    return out_path


def _load_verified_payload(path: Path, cfg: IP3Config, expected_kind: str) -> dict[str, Any]:
    payload = joblib.load(path)
    if payload.get("config_hash") != cfg.config_hash:
        raise ValueError(
            f"Config hash mismatch when loading {expected_kind}: "
            f"{payload.get('config_hash')} != {cfg.config_hash}"
        )
    if payload.get("baseline_kind") != expected_kind:
        raise ValueError(
            f"Baseline kind mismatch: expected '{expected_kind}', got '{payload.get('baseline_kind')}'."
        )
    return payload


class FeatureZScoreBaseline:
    """Feature-wise signed-log Z-score baseline (fit strictly on Karar 1 clean train; emits cell & flow scores)."""

    def __init__(self, cfg: IP3Config, *, min_std: float = 1e-6, nonfinite_penalty: float = 1000.0) -> None:
        self.cfg = cfg
        self.min_std = float(min_std)
        self.nonfinite_penalty = float(nonfinite_penalty)
        self._transformers: list[SignedLogTransformer] = []
        self._means: np.ndarray | None = None
        self._stds: np.ndarray | None = None
        self._urg_indices: tuple[int, ...] = tuple(
            cfg.verifiable_66.index(u) for u in cfg.constant_zero_urg_3
        )
        self._is_fitted: bool = False

    def fit(
        self,
        train_df: pd.DataFrame,
        *,
        splits: np.ndarray | None = None,
        pair_ids: np.ndarray | None = None,
        reliability_masks: FeatureReliabilityMasks | None = None,
    ) -> FeatureZScoreBaseline:
        if len(train_df) == 0:
            raise ValueError("FeatureZScoreBaseline.fit requires at least 1 training row.")
        _assert_train_only_splits(splits, "FeatureZScoreBaseline")
        x_raw = _extract_verifiable_array(train_df, self.cfg)
        x_clean = _apply_karar1_cell_nan_mask(x_raw, self.cfg, pair_ids, reliability_masks)

        n_feat = x_clean.shape[1]
        transformers: list[SignedLogTransformer] = []
        means = np.zeros(n_feat, dtype=np.float64)
        stds = np.ones(n_feat, dtype=np.float64)

        for j in range(n_feat):
            col = x_clean[:, j]
            fin = col[np.isfinite(col)]
            tf = SignedLogTransformer().fit(fin if fin.size > 0 else np.zeros(1, dtype=np.float64))
            transformers.append(tf)
            if fin.size > 0:
                z = tf.transform(fin)
                means[j] = float(np.mean(z))
                std_j = float(np.std(z))
                stds[j] = max(std_j, self.min_std)

        self._transformers = transformers
        self._means = means
        self._stds = stds
        self._is_fitted = True
        return self

    def score_cells(self, df: pd.DataFrame, *, allow_extra_metadata: bool = False) -> np.ndarray:
        """Return finite cell-level anomaly scores (N, 66); higher means more anomalous."""
        if not self._is_fitted or self._means is None or self._stds is None:
            raise RuntimeError("FeatureZScoreBaseline must be fit on train before scoring.")
        x_raw = _extract_verifiable_array(df, self.cfg, allow_extra_metadata=allow_extra_metadata)
        n_rows, n_feat = x_raw.shape
        if n_rows == 0:
            return np.zeros((0, n_feat), dtype=np.float64)
        out = np.empty((n_rows, n_feat), dtype=np.float64)
        urg_set = set(self._urg_indices)

        for j in range(n_feat):
            col = x_raw[:, j]
            fin = np.isfinite(col)
            scores_j = np.full(n_rows, self.nonfinite_penalty, dtype=np.float64)
            if j in urg_set:
                scores_j[fin] = np.where(col[fin] == 0.0, 0.0, 100.0 + np.abs(col[fin]))
            elif fin.any():
                z = self._transformers[j].transform(col[fin])
                scores_j[fin] = np.abs(z - self._means[j]) / self._stds[j]
            out[:, j] = scores_j
        return out

    def score_flows(self, df: pd.DataFrame, *, allow_extra_metadata: bool = False) -> np.ndarray:
        """Return flow-level anomaly score max_j z_ij (N,)."""
        cells = self.score_cells(df, allow_extra_metadata=allow_extra_metadata)
        if cells.shape[0] == 0:
            return np.zeros(0, dtype=np.float64)
        return np.max(cells, axis=1)

    def save(self, out_path: Path) -> Path:
        if not self._is_fitted:
            raise RuntimeError("Cannot save unfitted FeatureZScoreBaseline.")
        payload = {
            "baseline_kind": "feature_zscore",
            "config_hash": self.cfg.config_hash,
            "min_std": self.min_std,
            "nonfinite_penalty": self.nonfinite_penalty,
            "lambdas": [tf.scale_lambda for tf in self._transformers],
            "means": self._means,
            "stds": self._stds,
        }
        return _atomic_joblib_save(payload, out_path)

    @classmethod
    def load(cls, path: Path, cfg: IP3Config) -> FeatureZScoreBaseline:
        payload = _load_verified_payload(path, cfg, "feature_zscore")
        obj = cls(cfg, min_std=payload["min_std"], nonfinite_penalty=payload["nonfinite_penalty"])
        obj._transformers = [SignedLogTransformer(scale_lambda=float(lam)) for lam in payload["lambdas"]]
        obj._means = np.asarray(payload["means"], dtype=np.float64)
        obj._stds = np.asarray(payload["stds"], dtype=np.float64)
        obj._is_fitted = True
        return obj


class _MultivariateFlowBaseline:
    """Shared train-only preprocessing (SignedLog + median imputation + StandardScaler) for flow baselines."""

    baseline_kind: str = "base"

    def __init__(self, cfg: IP3Config, *, seed: int = 42, max_rows: int = 250_000) -> None:
        self.cfg = cfg
        self.seed = int(seed)
        self.max_rows = int(max_rows)
        self._active_indices: tuple[int, ...] = tuple(
            cfg.verifiable_66.index(f) for f in cfg.active_targets_63
        )
        self._urg_indices: tuple[int, ...] = tuple(
            cfg.verifiable_66.index(u) for u in cfg.constant_zero_urg_3
        )
        self._transformers: list[SignedLogTransformer] = []
        self._medians: np.ndarray | None = None
        self._scaler: StandardScaler | None = None
        self._kept_col_mask: np.ndarray | None = None
        self._is_fitted: bool = False

    def _fit_preprocessor(
        self,
        train_df: pd.DataFrame,
        *,
        splits: np.ndarray | None,
        pair_ids: np.ndarray | None,
        reliability_masks: FeatureReliabilityMasks | None,
        group_ids: np.ndarray | None,
        day_series: np.ndarray | None,
    ) -> np.ndarray:
        if len(train_df) == 0:
            raise ValueError(f"{type(self).__name__}.fit requires at least 1 training row.")
        _assert_train_only_splits(splits, type(self).__name__)
        if group_ids is not None and len(train_df) > self.max_rows:
            sub_idx = subsample_train_by_sessions(
                group_ids=np.asarray(group_ids),
                protocol_values=train_df[self.cfg.protocol_column].to_numpy(),
                day_values=day_series,
                max_rows=self.max_rows,
                seed=self.seed,
            )
            df_sub = train_df.iloc[sub_idx].reset_index(drop=True)
            p_sub = np.asarray(pair_ids)[sub_idx] if pair_ids is not None else None
        elif len(train_df) > self.max_rows:
            rng = np.random.default_rng(self.seed)
            sub_idx = np.sort(rng.choice(len(train_df), size=self.max_rows, replace=False))
            df_sub = train_df.iloc[sub_idx].reset_index(drop=True)
            p_sub = np.asarray(pair_ids)[sub_idx] if pair_ids is not None else None
        else:
            df_sub = train_df
            p_sub = pair_ids

        x_raw = _extract_verifiable_array(df_sub, self.cfg)
        x_clean = _apply_karar1_cell_nan_mask(x_raw, self.cfg, p_sub, reliability_masks)
        x_act = x_clean[:, list(self._active_indices)]

        n_rows, n_act = x_act.shape
        z_mat = np.empty((n_rows, n_act), dtype=np.float64)
        transformers: list[SignedLogTransformer] = []
        medians = np.zeros(n_act, dtype=np.float64)

        for j in range(n_act):
            col = x_act[:, j]
            fin = np.isfinite(col)
            tf = SignedLogTransformer().fit(col[fin] if fin.any() else np.zeros(1, dtype=np.float64))
            transformers.append(tf)
            z_col = np.empty(n_rows, dtype=np.float64)
            if fin.any():
                z_fin = tf.transform(col[fin])
                med = float(np.median(z_fin))
                medians[j] = med
                z_col[fin] = z_fin
                z_col[~fin] = med
            else:
                z_col[:] = 0.0
            z_mat[:, j] = z_col

        # Drop strictly constant columns before scaling/covariance estimation
        col_std = np.std(z_mat, axis=0)
        kept_mask = col_std > 1e-12
        if not kept_mask.any():
            kept_mask[0] = True

        scaler = StandardScaler()
        x_scaled = scaler.fit_transform(z_mat[:, kept_mask])

        self._transformers = transformers
        self._medians = medians
        self._kept_col_mask = kept_mask
        self._scaler = scaler
        return x_scaled

    def _transform_with_penalties(
        self, df: pd.DataFrame, *, allow_extra_metadata: bool = False
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        if (
            not self._is_fitted
            or self._medians is None
            or self._scaler is None
            or self._kept_col_mask is None
        ):
            raise RuntimeError(f"{type(self).__name__} must be fit on train before scoring.")
        x_raw = _extract_verifiable_array(df, self.cfg, allow_extra_metadata=allow_extra_metadata)
        n_rows = x_raw.shape[0]
        if n_rows == 0:
            n_kept = int(np.sum(self._kept_col_mask))
            return (
                np.zeros((0, n_kept), dtype=np.float64),
                np.zeros(0, dtype=np.float64),
                np.zeros(0, dtype=np.float64),
            )
        n_nonfinite = np.sum(~np.isfinite(x_raw), axis=1).astype(np.float64)
        x_urg = x_raw[:, list(self._urg_indices)]
        n_nonzero_urg = np.sum(np.isfinite(x_urg) & (x_urg != 0.0), axis=1).astype(np.float64)

        x_act = x_raw[:, list(self._active_indices)]
        n_act = x_act.shape[1]
        z_mat = np.empty((n_rows, n_act), dtype=np.float64)
        for j in range(n_act):
            col = x_act[:, j]
            fin = np.isfinite(col)
            z_col = np.full(n_rows, self._medians[j], dtype=np.float64)
            if fin.any():
                z_col[fin] = self._transformers[j].transform(col[fin])
            z_mat[:, j] = z_col

        x_scaled = self._scaler.transform(z_mat[:, self._kept_col_mask])
        return x_scaled, n_nonfinite, n_nonzero_urg


class IsolationForestBaseline(_MultivariateFlowBaseline):
    """Clean-train Isolation Forest flow anomaly baseline (non-finite & URG anomalies deterministically penalized)."""

    baseline_kind = "isolation_forest"

    def __init__(
        self,
        cfg: IP3Config,
        *,
        n_estimators: int = 200,
        max_samples: int | str = "auto",
        seed: int = 42,
        max_rows: int = 250_000,
    ) -> None:
        super().__init__(cfg, seed=seed, max_rows=max_rows)
        self.n_estimators = int(n_estimators)
        self.max_samples = max_samples
        self._model: IsolationForest | None = None

    def fit(
        self,
        train_df: pd.DataFrame,
        *,
        splits: np.ndarray | None = None,
        pair_ids: np.ndarray | None = None,
        reliability_masks: FeatureReliabilityMasks | None = None,
        group_ids: np.ndarray | None = None,
        day_series: np.ndarray | None = None,
    ) -> IsolationForestBaseline:
        if len(train_df) < 2:
            raise ValueError("MahalanobisBaseline.fit requires at least 2 training rows for covariance estimation.")
        x_scaled = self._fit_preprocessor(
            train_df,
            splits=splits,
            pair_ids=pair_ids,
            reliability_masks=reliability_masks,
            group_ids=group_ids,
            day_series=day_series,
        )
        model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=self.max_samples,
            random_state=self.seed,
            n_jobs=-1,
        )
        model.fit(x_scaled)
        self._model = model
        self._is_fitted = True
        return self

    def score_flows(self, df: pd.DataFrame, *, allow_extra_metadata: bool = False) -> np.ndarray:
        """Return finite flow anomaly scores (N,); higher = more anomalous."""
        x_scaled, n_nonfinite, n_nonzero_urg = self._transform_with_penalties(
            df, allow_extra_metadata=allow_extra_metadata
        )
        if x_scaled.shape[0] == 0:
            return np.zeros(0, dtype=np.float64)
        assert self._model is not None
        # Negate decision_function so higher score consistently indicates greater anomaly
        raw_anom = -self._model.decision_function(x_scaled).astype(np.float64)
        return raw_anom + 50.0 * n_nonfinite + 25.0 * n_nonzero_urg

    def save(self, out_path: Path) -> Path:
        if not self._is_fitted:
            raise RuntimeError("Cannot save unfitted IsolationForestBaseline.")
        payload = {
            "baseline_kind": self.baseline_kind,
            "config_hash": self.cfg.config_hash,
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "seed": self.seed,
            "max_rows": self.max_rows,
            "lambdas": [tf.scale_lambda for tf in self._transformers],
            "medians": self._medians,
            "kept_col_mask": self._kept_col_mask,
            "scaler": self._scaler,
            "model": self._model,
        }
        return _atomic_joblib_save(payload, out_path)

    @classmethod
    def load(cls, path: Path, cfg: IP3Config) -> IsolationForestBaseline:
        payload = _load_verified_payload(path, cfg, cls.baseline_kind)
        obj = cls(
            cfg,
            n_estimators=payload["n_estimators"],
            max_samples=payload["max_samples"],
            seed=payload["seed"],
            max_rows=payload["max_rows"],
        )
        obj._transformers = [SignedLogTransformer(scale_lambda=float(lam)) for lam in payload["lambdas"]]
        obj._medians = payload["medians"]
        obj._kept_col_mask = payload["kept_col_mask"]
        obj._scaler = payload["scaler"]
        obj._model = payload["model"]
        obj._is_fitted = True
        return obj


class MahalanobisBaseline(_MultivariateFlowBaseline):
    """Clean-train Ledoit-Wolf shrinkage Mahalanobis distance flow anomaly baseline."""

    baseline_kind = "mahalanobis_ledoit_wolf"

    def __init__(self, cfg: IP3Config, *, seed: int = 42, max_rows: int = 250_000) -> None:
        super().__init__(cfg, seed=seed, max_rows=max_rows)
        self._cov: LedoitWolf | None = None

    def fit(
        self,
        train_df: pd.DataFrame,
        *,
        splits: np.ndarray | None = None,
        pair_ids: np.ndarray | None = None,
        reliability_masks: FeatureReliabilityMasks | None = None,
        group_ids: np.ndarray | None = None,
        day_series: np.ndarray | None = None,
    ) -> MahalanobisBaseline:
        if len(train_df) < 2:
            raise ValueError("MahalanobisBaseline.fit requires at least 2 training rows for covariance estimation.")
        x_scaled = self._fit_preprocessor(
            train_df,
            splits=splits,
            pair_ids=pair_ids,
            reliability_masks=reliability_masks,
            group_ids=group_ids,
            day_series=day_series,
        )
        cov = LedoitWolf(assume_centered=False)
        cov.fit(x_scaled)
        self._cov = cov
        self._is_fitted = True
        return self

    def score_flows(self, df: pd.DataFrame, *, allow_extra_metadata: bool = False) -> np.ndarray:
        """Return finite Mahalanobis anomaly distances (N,); higher = more anomalous."""
        x_scaled, n_nonfinite, n_nonzero_urg = self._transform_with_penalties(
            df, allow_extra_metadata=allow_extra_metadata
        )
        if x_scaled.shape[0] == 0:
            return np.zeros(0, dtype=np.float64)
        assert self._cov is not None
        sq_dist = np.maximum(0.0, self._cov.mahalanobis(x_scaled).astype(np.float64))
        return np.sqrt(sq_dist) + 100.0 * n_nonfinite + 50.0 * n_nonzero_urg

    def save(self, out_path: Path) -> Path:
        if not self._is_fitted:
            raise RuntimeError("Cannot save unfitted MahalanobisBaseline.")
        payload = {
            "baseline_kind": self.baseline_kind,
            "config_hash": self.cfg.config_hash,
            "seed": self.seed,
            "max_rows": self.max_rows,
            "lambdas": [tf.scale_lambda for tf in self._transformers],
            "medians": self._medians,
            "kept_col_mask": self._kept_col_mask,
            "scaler": self._scaler,
            "cov": self._cov,
        }
        return _atomic_joblib_save(payload, out_path)

    @classmethod
    def load(cls, path: Path, cfg: IP3Config) -> MahalanobisBaseline:
        payload = _load_verified_payload(path, cfg, cls.baseline_kind)
        obj = cls(cfg, seed=payload["seed"], max_rows=payload["max_rows"])
        obj._transformers = [SignedLogTransformer(scale_lambda=float(lam)) for lam in payload["lambdas"]]
        obj._medians = payload["medians"]
        obj._kept_col_mask = payload["kept_col_mask"]
        obj._scaler = payload["scaler"]
        obj._cov = payload["cov"]
        obj._is_fitted = True
        return obj
