"""Train-only leakage-free preprocessor for CICFlowMeter flow features."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from sezgi.ip2.features import assert_no_forbidden_columns


@dataclass
class FlowPreprocessor:
    """Fits strictly on training data: +/-inf -> NaN, train-median imputation, protocol one-hot, optional scaling."""

    feature_names: list[str]
    scale_numeric: bool = False
    numeric_cols_: list[str] = field(default_factory=list, init=False)
    has_protocol_: bool = field(default=False, init=False)
    medians_: np.ndarray | None = field(default=None, init=False)
    means_: np.ndarray | None = field(default=None, init=False)
    stds_: np.ndarray | None = field(default=None, init=False)
    clip_low_: np.ndarray | None = field(default=None, init=False)
    clip_high_: np.ndarray | None = field(default=None, init=False)
    output_feature_names_: list[str] = field(default_factory=list, init=False)

    def fit(self, df: pd.DataFrame) -> "FlowPreprocessor":
        assert_no_forbidden_columns(self.feature_names)
        missing = [c for c in self.feature_names if c not in df.columns]
        if missing:
            raise ValueError(f"Missing required feature columns: {missing}")

        self.has_protocol_ = "protocol" in self.feature_names
        self.numeric_cols_ = [c for c in self.feature_names if c != "protocol"]

        X_num = df[self.numeric_cols_].to_numpy(dtype=np.float64, copy=True)
        X_num[~np.isfinite(X_num)] = np.nan

        # Compute train-only medians (fallback 0.0 if an entire column is NaN)
        with np.errstate(all="ignore"):
            medians = np.nanmedian(X_num, axis=0)
        medians = np.where(np.isfinite(medians), medians, 0.0)
        self.medians_ = medians

        nan_mask = np.isnan(X_num)
        if nan_mask.any():
            X_num[nan_mask] = np.take(medians, np.where(nan_mask)[1])

        # Record finite train min/max bounds for extreme overflow protection during E3/E4 scaling
        self.clip_low_ = np.min(X_num, axis=0)
        self.clip_high_ = np.max(X_num, axis=0)

        if self.scale_numeric:
            means = np.mean(X_num, axis=0)
            stds = np.std(X_num, axis=0)
            stds = np.where(stds > 1e-12, stds, 1.0)
            self.means_ = means
            self.stds_ = stds
        else:
            self.means_ = None
            self.stds_ = None

        self.output_feature_names_ = list(self.numeric_cols_)
        if self.has_protocol_:
            self.output_feature_names_.extend(["protocol_tcp", "protocol_udp", "protocol_other"])
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if self.medians_ is None:
            raise RuntimeError("FlowPreprocessor must be fit on train data before transform.")
        assert_no_forbidden_columns(self.feature_names)

        X_num = df[self.numeric_cols_].to_numpy(dtype=np.float64, copy=True)
        X_num[~np.isfinite(X_num)] = np.nan
        nan_mask = np.isnan(X_num)
        if nan_mask.any():
            X_num[nan_mask] = np.take(self.medians_, np.where(nan_mask)[1])

        if self.scale_numeric and self.means_ is not None and self.stds_ is not None:
            # Guard float32 overflow for extreme synthetic unit shifts in LR
            X_num = (X_num - self.means_) / self.stds_
            X_num = np.clip(X_num, -1e6, 1e6)
        else:
            X_num = np.clip(X_num, -3.4e38, 3.4e38)

        if self.has_protocol_:
            proto = df["protocol"].to_numpy(dtype=np.float64, copy=False)
            p_tcp = (proto == 6).astype(np.float32)[:, None]
            p_udp = (proto == 17).astype(np.float32)[:, None]
            p_oth = ((proto != 6) & (proto != 17)).astype(np.float32)[:, None]
            return np.hstack([X_num.astype(np.float32), p_tcp, p_udp, p_oth])

        return X_num.astype(np.float32)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)
