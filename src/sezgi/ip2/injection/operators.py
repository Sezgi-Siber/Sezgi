"""Concrete E1, E3, E4, and E5 controlled error injection operators (2209-A Section 2.4)."""

from __future__ import annotations

import numpy as np
import pandas as pd

from sezgi.ip2.injection.base import BaseInjectionOperator

# Directional (forward, backward) feature pairs for E1
E1_DIRECTION_PAIRS: list[tuple[str, str]] = [
    ("tot_fwd_pkts", "tot_bwd_pkts"),
    ("totlen_fwd_pkts", "totlen_bwd_pkts"),
    ("fwd_pkt_len_max", "bwd_pkt_len_max"),
    ("fwd_pkt_len_min", "bwd_pkt_len_min"),
    ("fwd_pkt_len_mean", "bwd_pkt_len_mean"),
    ("fwd_pkt_len_std", "bwd_pkt_len_std"),
    ("fwd_iat_tot", "bwd_iat_tot"),
    ("fwd_iat_mean", "bwd_iat_mean"),
    ("fwd_iat_std", "bwd_iat_std"),
    ("fwd_iat_max", "bwd_iat_max"),
    ("fwd_iat_min", "bwd_iat_min"),
    ("fwd_psh_flags", "bwd_psh_flags"),
    ("fwd_urg_flags", "bwd_urg_flags"),
    ("fwd_header_len", "bwd_header_len"),
    ("fwd_seg_size_avg", "bwd_seg_size_avg"),
    ("init_fwd_win_byts", "init_bwd_win_byts"),
]

E4_TIME_FEATURES: list[str] = [
    "flow_duration",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "fwd_iat_tot",
    "fwd_iat_mean",
    "fwd_iat_std",
    "fwd_iat_max",
    "fwd_iat_min",
    "bwd_iat_tot",
    "bwd_iat_mean",
    "bwd_iat_std",
    "bwd_iat_max",
    "bwd_iat_min",
    "active_mean",
    "active_std",
    "active_max",
    "active_min",
    "idle_mean",
    "idle_std",
    "idle_max",
    "idle_min",
]

E5_PAIR_CONFIG: dict[str, list[tuple[str, str]]] = {
    # low: within-group adjacent column swap
    "low": [
        ("fwd_pkt_len_mean", "fwd_pkt_len_std"),
        ("flow_iat_mean", "fwd_iat_mean"),
        ("bwd_pkt_len_mean", "bwd_pkt_len_std"),
    ],
    # medium: duplicate-column overwrite (x'_j <- x_k)
    "medium": [
        ("fwd_header_len", "bwd_header_len"),
        ("fwd_pkt_len_max", "bwd_pkt_len_max"),
        ("flow_iat_max", "fwd_iat_max"),
    ],
    # high: cross-group incompatible swap
    "high": [
        ("flow_duration", "totlen_fwd_pkts"),
        ("tot_fwd_pkts", "flow_iat_mean"),
        ("totlen_bwd_pkts", "fwd_header_len"),
    ],
}


class E1DirectionSwapOperator(BaseInjectionOperator):
    """E1 — Direction assignment error: alpha-mixing (0.25 / 0.50 / 1.00) across fwd/bwd pairs."""

    error_type = "E1"
    ALPHA_MAP = {"low": 0.25, "medium": 0.50, "high": 1.0}

    def _active_pairs(self, df: pd.DataFrame, arity: str) -> list[tuple[str, str]]:
        avail = [(f, b) for f, b in E1_DIRECTION_PAIRS if f in df.columns and b in df.columns]
        if arity == "single":
            # Core count & byte direction swap
            return avail[:2]
        # multi: swap all available directional pairs (counts, bytes, lengths, IAT, headers)
        return avail

    def target_root_features(self, df: pd.DataFrame, severity: str, arity: str) -> list[str]:
        roots: list[str] = []
        for f, b in self._active_pairs(df, arity):
            roots.extend([f, b])
        return roots

    def non_noop_mask(self, df: pd.DataFrame, severity: str, arity: str) -> np.ndarray:
        mask = np.zeros(len(df), dtype=bool)
        for f, b in self._active_pairs(df, arity):
            xf = df[f].to_numpy(dtype=np.float64)
            xb = df[b].to_numpy(dtype=np.float64)
            mask |= np.isfinite(xf) & np.isfinite(xb) & (xf != xb)
        return mask

    def apply(
        self,
        df: pd.DataFrame,
        row_mask: np.ndarray,
        severity: str,
        arity: str,
        rng: np.random.Generator,
    ) -> tuple[pd.DataFrame, list[str]]:
        out = df.copy()
        alpha = self.ALPHA_MAP[severity]
        idx = np.where(row_mask)[0]
        pairs = self._active_pairs(out, arity)
        roots: list[str] = []
        for f, b in pairs:
            xf = out[f].iloc[idx].to_numpy(dtype=np.float64)
            xb = out[b].iloc[idx].to_numpy(dtype=np.float64)
            new_f = (1.0 - alpha) * xf + alpha * xb
            new_b = alpha * xf + (1.0 - alpha) * xb
            if f in {"tot_fwd_pkts", "fwd_psh_flags", "fwd_urg_flags"}:
                new_f = np.round(new_f)
                new_b = np.round((xf + xb) - new_f)
            out.iloc[idx, out.columns.get_loc(f)] = new_f
            out.iloc[idx, out.columns.get_loc(b)] = new_b
            roots.extend([f, b])
        return out, roots


class E3NumericalArtifactOperator(BaseInjectionOperator):
    """E3 — Derived ratio / numerical artifacts (sentinel -1, negative/NaN, zero-duration/Inf)."""

    error_type = "E3"

    def target_root_features(self, df: pd.DataFrame, severity: str, arity: str) -> list[str]:
        if severity == "low":
            cands = ["init_fwd_win_byts", "init_bwd_win_byts"] if arity == "multi" else ["init_fwd_win_byts"]
        elif severity == "medium":
            cands = ["flow_duration", "flow_iat_min", "flow_byts_s"] if arity == "multi" else ["flow_iat_min"]
        else:  # high
            cands = ["flow_duration", "flow_byts_s", "flow_pkts_s"] if arity == "multi" else ["flow_duration"]
        return [c for c in cands if c in df.columns]

    def non_noop_mask(self, df: pd.DataFrame, severity: str, arity: str) -> np.ndarray:
        roots = self.target_root_features(df, severity, arity)
        if not roots:
            return np.zeros(len(df), dtype=bool)
        if severity == "low":
            return df[roots[0]].to_numpy(dtype=np.float64) != -1.0
        if severity == "medium":
            return ~df[roots[0]].isna().to_numpy()
        # high: flow_duration != 0
        return df[roots[0]].to_numpy(dtype=np.float64) != 0.0

    def apply(
        self,
        df: pd.DataFrame,
        row_mask: np.ndarray,
        severity: str,
        arity: str,
        rng: np.random.Generator,
    ) -> tuple[pd.DataFrame, list[str]]:
        out = df.copy()
        idx = np.where(row_mask)[0]
        roots = self.target_root_features(out, severity, arity)
        if severity == "low":
            for col in roots:
                out.iloc[idx, out.columns.get_loc(col)] = -1.0
        elif severity == "medium":
            for i, col in enumerate(roots):
                if i % 2 == 0:
                    vals = out[col].iloc[idx].to_numpy(dtype=np.float64)
                    out.iloc[idx, out.columns.get_loc(col)] = -np.abs(vals) - 1.0
                else:
                    out.iloc[idx, out.columns.get_loc(col)] = np.nan
        else:  # high
            for col in roots:
                if col == "flow_duration":
                    out.iloc[idx, out.columns.get_loc(col)] = 0.0
                else:
                    out.iloc[idx, out.columns.get_loc(col)] = np.inf
        return out, roots


class E4UnitScaleOperator(BaseInjectionOperator):
    """E4 — Unit/scale mismatch (10^-1, 10^-3 us->ms, 10^-6 us->s) on time features."""

    error_type = "E4"
    SCALE_MAP = {"low": 1e-1, "medium": 1e-3, "high": 1e-6}

    def target_root_features(self, df: pd.DataFrame, severity: str, arity: str) -> list[str]:
        avail = [c for c in E4_TIME_FEATURES if c in df.columns]
        if arity == "single":
            return avail[:1]  # flow_duration
        return avail

    def non_noop_mask(self, df: pd.DataFrame, severity: str, arity: str) -> np.ndarray:
        mask = np.zeros(len(df), dtype=bool)
        for col in self.target_root_features(df, severity, arity):
            v = df[col].to_numpy(dtype=np.float64)
            mask |= np.isfinite(v) & (v != 0.0)
        return mask

    def apply(
        self,
        df: pd.DataFrame,
        row_mask: np.ndarray,
        severity: str,
        arity: str,
        rng: np.random.Generator,
    ) -> tuple[pd.DataFrame, list[str]]:
        out = df.copy()
        idx = np.where(row_mask)[0]
        c = self.SCALE_MAP[severity]
        roots = self.target_root_features(out, severity, arity)
        for col in roots:
            out.iloc[idx, out.columns.get_loc(col)] = out[col].iloc[idx].to_numpy(dtype=np.float64) * c
        return out, roots


class E5SchemaMappingOperator(BaseInjectionOperator):
    """E5 — Schema mapping error (within-group swap, duplicate-column overwrite, cross-group swap)."""

    error_type = "E5"

    def _active_pairs(self, df: pd.DataFrame, severity: str, arity: str) -> list[tuple[str, str]]:
        avail = [(a, b) for a, b in E5_PAIR_CONFIG[severity] if a in df.columns and b in df.columns]
        return avail[:1] if arity == "single" else avail

    def target_root_features(self, df: pd.DataFrame, severity: str, arity: str) -> list[str]:
        roots: list[str] = []
        for a, b in self._active_pairs(df, severity, arity):
            roots.append(a)
            if severity != "medium":
                roots.append(b)
        return roots

    def non_noop_mask(self, df: pd.DataFrame, severity: str, arity: str) -> np.ndarray:
        mask = np.zeros(len(df), dtype=bool)
        for a, b in self._active_pairs(df, severity, arity):
            xa = df[a].to_numpy(dtype=np.float64)
            xb = df[b].to_numpy(dtype=np.float64)
            mask |= np.isfinite(xa) & np.isfinite(xb) & (xa != xb)
        return mask

    def apply(
        self,
        df: pd.DataFrame,
        row_mask: np.ndarray,
        severity: str,
        arity: str,
        rng: np.random.Generator,
    ) -> tuple[pd.DataFrame, list[str]]:
        out = df.copy()
        idx = np.where(row_mask)[0]
        pairs = self._active_pairs(out, severity, arity)
        roots: list[str] = []
        for a, b in pairs:
            xa = out[a].iloc[idx].to_numpy(dtype=np.float64).copy()
            xb = out[b].iloc[idx].to_numpy(dtype=np.float64).copy()
            if severity == "medium":
                # Duplicate-column overwrite: a <- b
                out.iloc[idx, out.columns.get_loc(a)] = xb
                roots.append(a)
            else:
                out.iloc[idx, out.columns.get_loc(a)] = xb
                out.iloc[idx, out.columns.get_loc(b)] = xa
                roots.extend([a, b])
        return out, roots


OPERATOR_REGISTRY: dict[str, BaseInjectionOperator] = {
    "E1": E1DirectionSwapOperator(),
    "E3": E3NumericalArtifactOperator(),
    "E4": E4UnitScaleOperator(),
    "E5": E5SchemaMappingOperator(),
}
