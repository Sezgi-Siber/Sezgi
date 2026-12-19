"""Split conformal calibrators (C0 reference, C1 Protocol-Mondrian, exploratory C2 capped inverse-day weighting).

Coverage scope & theoretical boundaries:
- C0 (marginal) and C1 (Protocol-Mondrian) finite-sample coverage guarantees (>= 1 - alpha) hold
  ONLY under exchangeability (marginal for C0, within-protocol for C1), ONLY on calibration-
  eligible feature cells under Karar 1 (the 66 verifiable features excluding known natural_b_error,
  needs_review, and non-finite cells), and ONLY for the unmodified conformal outputs
  (p_values_full, conformal_intervals_95) — NEVER for downstream combined reliability scores (r_j, U).
- C2 (capped inverse-day weighting) is strictly an exploratory drift-mitigation heuristic with NO
  finite-sample theoretical guarantee (D-IP3-3: theoretical_status='exploratory_heuristic',
  is_theoretically_guaranteed=False). Its w_test = w_max_group substitution is conservative ONLY
  under the unverified condition w*(X_test) <= w_max_group, which is NOT established under
  unknown P_test (e.g., zero Friday UDP support in val_calib).
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip3.conditional import SignedLogTransformer
from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import ConformalMethodMeta, ConformalResult


def compute_effective_sample_size(weights: np.ndarray) -> float:
    """Compute Kish Effective Sample Size ESS = (sum w_i)^2 / sum(w_i^2)."""
    w = np.asarray(weights, dtype=np.float64)
    w = w[np.isfinite(w) & (w > 0.0)]
    if w.size == 0:
        return 0.0
    s1 = float(w.sum())
    s2 = float(np.square(w).sum())
    return (s1 * s1) / s2 if s2 > 0.0 else 0.0


def compute_capped_day_weights(day_values: np.ndarray, w_cap: float) -> np.ndarray:
    """Compute capped inverse-day weights w_i = min(n_max_day / n_day(i), w_cap) strictly at calibration time."""
    if math.isnan(w_cap) or w_cap <= 0.0:
        raise ValueError(f"w_cap must be positive or +inf, got {w_cap!r}.")
    days = np.asarray(day_values, dtype=object)
    if days.size == 0:
        return np.zeros(0, dtype=np.float64)
    uniq, counts = np.unique(days, return_counts=True)
    count_map = {d: float(c) for d, c in zip(uniq, counts)}
    n_max = float(np.max(counts))
    raw_w = np.array([n_max / count_map[d] for d in days], dtype=np.float64)
    if math.isinf(w_cap):
        return raw_w
    return np.minimum(raw_w, float(w_cap))


@dataclass(frozen=True)
class _SortedCalibrationPool:
    """Compact sorted score + reverse cumulative weight table for O(log n) conformal p-values and quantiles."""

    scores: np.ndarray
    suffix_weight_sum: np.ndarray
    total_weight: float
    w_max: float
    quantiles: dict[float, float]

    @classmethod
    def from_scores(
        cls,
        scores: np.ndarray,
        weights: np.ndarray | None,
        alphas: tuple[float, ...],
    ) -> _SortedCalibrationPool:
        s_f64 = np.asarray(scores, dtype=np.float64)
        fin = np.isfinite(s_f64)
        s_f32 = s_f64[fin].astype(np.float32)
        fin32 = np.isfinite(s_f32)
        s = s_f32[fin32]
        if s.size == 0:
            # Degenerate empty fallback: p=1.0 for finite, quantile=+inf (unconstrained interval)
            return cls(
                scores=np.zeros(0, dtype=np.float32),
                suffix_weight_sum=np.zeros(1, dtype=np.float64),
                total_weight=0.0,
                w_max=1.0,
                quantiles={float(a): float("inf") for a in alphas},
            )

        w = (
            np.ones(s.size, dtype=np.float64)
            if weights is None
            else np.asarray(weights, dtype=np.float64)[fin][fin32]
        )
        order = np.argsort(s, kind="mergesort")
        s_sorted = s[order]
        w_sorted = w[order]

        total_w = float(w_sorted.sum())
        # Test-point weight: w_test = 1.0 for unweighted C0/C1 (+1 finite-sample correction).
        # For day-free exploratory C2 (capped inverse-day weighting), w_test = w_max_group forms a
        # conservative upper envelope ONLY under the UNVERIFIED condition w*(X_test) <= w_max_group;
        # because true P_test is unknown, this assumption is not verified and C2 remains exploratory.
        w_max = float(np.max(w_sorted))
        # suffix_weight_sum[i] = sum_{m=i}^{n-1} w_sorted[m], suffix_weight_sum[n] = 0.0
        suffix = np.empty(s_sorted.size + 1, dtype=np.float64)
        suffix[:-1] = np.cumsum(w_sorted[::-1])[::-1]
        suffix[-1] = 0.0

        cum_w = np.cumsum(w_sorted)
        denom = total_w + w_max
        quantiles: dict[float, float] = {}
        for alpha in alphas:
            target = (1.0 - float(alpha)) * denom - 1e-12
            idx = int(np.searchsorted(cum_w, target, side="left"))
            # Exact finite-sample split conformal quantile: +inf when (1 - alpha) * (W + w_test) > W
            quantiles[float(alpha)] = float("inf") if idx >= s_sorted.size else float(s_sorted[idx])

        return cls(
            scores=s_sorted,
            suffix_weight_sum=suffix,
            total_weight=total_w,
            w_max=w_max,
            quantiles=quantiles,
        )

    def p_values(self, query_scores: np.ndarray) -> np.ndarray:
        """Compute exact float64 conformal p-values via O(log n) searchsorted (non-finite -> w_max / (total_w + w_max))."""
        q = np.asarray(query_scores, dtype=np.float32)
        denom = self.total_weight + self.w_max
        if self.scores.size == 0 or denom <= 0.0:
            return np.ones(q.shape, dtype=np.float64)

        min_p = float(self.w_max / denom)
        out = np.full(q.shape, min_p, dtype=np.float64)
        fin = np.isfinite(q)
        if fin.any():
            idx = np.searchsorted(self.scores, q[fin], side="left")
            p_fin = (self.w_max + self.suffix_weight_sum[idx]) / denom
            out[fin] = np.clip(p_fin, 0.0, 1.0)
        return out

    def quantile(self, alpha: float = 0.05) -> float:
        return float(self.quantiles[float(alpha)])


def _w_cap_key(w_cap: float) -> str:
    return "inf" if math.isinf(w_cap) else f"{float(w_cap):g}"


def _build_karar1_clean_mask(
    n_rows: int,
    feature_names: tuple[str, ...],
    s_matrix: np.ndarray,
    pair_ids: np.ndarray | None,
    reliability_masks: FeatureReliabilityMasks | None,
) -> np.ndarray:
    """Boolean (N, F) mask keeping only finite cells not flagged natural_b_error or needs_review."""
    keep = np.isfinite(s_matrix)
    if pair_ids is None or reliability_masks is None or not reliability_masks.verified_pair_ids:
        return keep

    pids = np.asarray(pair_ids, dtype=object)
    verified = reliability_masks.verified_pair_ids
    for i, pid in enumerate(pids):
        pid_s = str(pid)
        if pid_s not in verified:
            continue
        for j, feat in enumerate(feature_names):
            if keep[i, j] and reliability_masks.is_known_bad_or_ambiguous(pid_s, feat):
                keep[i, j] = False
    return keep


class ConformalSuite:
    """Implements C0 (Marginal Reference), C1 (Protocol-Mondrian), and C2 (Exploratory Capped Inverse-Day Weighting)."""

    def __init__(self, cfg: IP3Config) -> None:
        self.cfg = cfg
        self.alphas: tuple[float, ...] = cfg.conformal_alphas
        self.c1_n_min_group: int = cfg.c1_n_min_group
        self.c2_w_cap_grid: tuple[float, ...] = cfg.c2_w_cap_grid
        self.c2_default_w_cap: float = cfg.c2_default_w_cap
        self.c2_ess_min_group: float = cfg.c2_ess_min_group

        # Stored pools keyed by kind ("full" | "cross") -> feature_idx -> pool(s)
        self._c0_pools: dict[str, list[_SortedCalibrationPool]] = {}
        self._c1_pools: dict[str, list[dict[int, _SortedCalibrationPool]]] = {}
        self._c2_global_pools: dict[str, dict[str, list[_SortedCalibrationPool]]] = {}
        self._c2_proto_pools: dict[str, dict[str, list[dict[int, _SortedCalibrationPool]]]] = {}
        self._audit_records: list[dict[str, Any]] = []
        self._is_fitted: bool = False

    def fit(
        self,
        s_full_cal: np.ndarray,
        s_cross_cal: np.ndarray,
        protocol_cal: np.ndarray,
        day_cal: np.ndarray,
        *,
        pair_ids_cal: np.ndarray | None = None,
        reliability_masks: FeatureReliabilityMasks | None = None,
        splits: np.ndarray | None = None,
    ) -> ConformalSuite:
        """Fit C0, C1, and exploratory C2 (all w_cap grid values) strictly on val_calib."""
        if splits is not None:
            unique_splits = {str(s).strip().lower() for s in splits}
            if unique_splits != {"val_calib"}:
                raise ValueError(
                    f"ConformalSuite.fit accepts ONLY 'val_calib' rows, got {sorted(unique_splits)}."
                )

        s_full = np.asarray(s_full_cal, dtype=np.float64)
        s_cross = np.asarray(s_cross_cal, dtype=np.float64)
        proto = np.asarray(protocol_cal, dtype=np.int64)
        days = np.asarray(day_cal, dtype=object)

        n_rows = s_full.shape[0]
        if n_rows == 0:
            raise ValueError("ConformalSuite.fit requires at least 1 calibration row.")
        if s_full.shape != (n_rows, len(self.cfg.verifiable_66)):
            raise ValueError(f"s_full_cal shape {s_full.shape} != ({n_rows}, 66)")
        if s_cross.shape != (n_rows, len(self.cfg.clique_t_27)):
            raise ValueError(f"s_cross_cal shape {s_cross.shape} != ({n_rows}, 27)")
        if proto.shape != (n_rows,) or days.shape != (n_rows,):
            raise ValueError("protocol_cal and day_cal must have length matching s_full_cal rows.")

        self._c0_pools = {"full": [], "cross": []}
        self._c1_pools = {"full": [], "cross": []}
        self._c2_global_pools = {"full": {}, "cross": {}}
        self._c2_proto_pools = {"full": {}, "cross": {}}
        self._audit_records = []

        for kind, s_mat, feat_names in (
            ("full", s_full, self.cfg.verifiable_66),
            ("cross", s_cross, self.cfg.clique_t_27),
        ):
            clean_mask = _build_karar1_clean_mask(
                n_rows=n_rows,
                feature_names=feat_names,
                s_matrix=s_mat,
                pair_ids=pair_ids_cal,
                reliability_masks=reliability_masks,
            )
            unique_protos = sorted(int(p) for p in np.unique(proto))

            for w_cap in self.c2_w_cap_grid:
                wk = _w_cap_key(w_cap)
                self._c2_global_pools[kind][wk] = []
                self._c2_proto_pools[kind][wk] = []

            for j, feat in enumerate(feat_names):
                m_j = clean_mask[:, j]
                s_j = s_mat[m_j, j]
                p_j = proto[m_j]
                d_j = days[m_j]
                n_j = int(s_j.size)

                # --- C0: Marginal Split Conformal Reference ---
                c0_pool = _SortedCalibrationPool.from_scores(s_j, weights=None, alphas=self.alphas)
                self._c0_pools[kind].append(c0_pool)
                self._audit_records.append(
                    {
                        "kind": kind,
                        "method": "C0",
                        "weighting_scheme": "unweighted",
                        "test_weight_policy": "unit_plus_one",
                        "theoretical_status": "theoretical_marginal_reference",
                        "is_theoretically_guaranteed": True,
                        "w_cap": float("nan"),
                        "feature": feat,
                        "protocol": -1,
                        "n_raw": n_j,
                        "ess": float(n_j),
                        "ess_ratio": 1.0 if n_j > 0 else 0.0,
                        "w_min": 1.0,
                        "w_median": 1.0,
                        "w_p95": 1.0,
                        "w_max": 1.0,
                        "fallback_to_global": False,
                        "fallback_reason": "none",
                        "q_95": c0_pool.quantile(0.05),
                    }
                )

                # --- C1: Protocol-Mondrian Reference (n_min_group = 500) ---
                c1_map: dict[int, _SortedCalibrationPool] = {}
                for gp in unique_protos:
                    mg = p_j == gp
                    n_g = int(mg.sum())
                    if n_g >= self.c1_n_min_group:
                        gp_pool = _SortedCalibrationPool.from_scores(s_j[mg], weights=None, alphas=self.alphas)
                        c1_map[gp] = gp_pool
                        fb = False
                        fb_reason = "none"
                    else:
                        gp_pool = c0_pool
                        c1_map[gp] = c0_pool
                        fb = True
                        fb_reason = "n_group_below_min"

                    self._audit_records.append(
                        {
                            "kind": kind,
                            "method": "C1",
                            "weighting_scheme": "unweighted",
                            "test_weight_policy": "unit_plus_one",
                            "theoretical_status": "protocol_mondrian_reference",
                            "is_theoretically_guaranteed": True,
                            "w_cap": float("nan"),
                            "feature": feat,
                            "protocol": gp,
                            "n_raw": n_g,
                            "ess": float(n_g),
                            "ess_ratio": 1.0 if n_g > 0 else 0.0,
                            "w_min": 1.0,
                            "w_median": 1.0,
                            "w_p95": 1.0,
                            "w_max": 1.0,
                            "fallback_to_global": fb,
                            "fallback_reason": fb_reason,
                            "q_95": gp_pool.quantile(0.05),
                        }
                    )
                self._c1_pools[kind].append(c1_map)

                # --- C2: Exploratory Capped Inverse-Day Weighting (w_cap sensitivity grid) ---
                for w_cap in self.c2_w_cap_grid:
                    wk = _w_cap_key(w_cap)
                    w_all = compute_capped_day_weights(d_j, w_cap=w_cap)
                    ess_all = compute_effective_sample_size(w_all)
                    if ess_all >= self.c2_ess_min_group:
                        c2_glob = _SortedCalibrationPool.from_scores(s_j, weights=w_all, alphas=self.alphas)
                        glob_fb = False
                        glob_fb_reason = "none"
                    else:
                        c2_glob = c0_pool
                        glob_fb = True
                        glob_fb_reason = "ess_global_below_min_fallback_c0"
                    self._c2_global_pools[kind][wk].append(c2_glob)

                    c2_pmap: dict[int, _SortedCalibrationPool] = {}
                    for gp in unique_protos:
                        mg = p_j == gp
                        n_g = int(mg.sum())
                        wg = w_all[mg]
                        ess_g = compute_effective_sample_size(wg)
                        if n_g > 0:
                            w_min, w_med, w_p95, w_max = (
                                float(np.min(wg)),
                                float(np.median(wg)),
                                float(np.percentile(wg, 95.0)),
                                float(np.max(wg)),
                            )
                        else:
                            w_min = w_med = w_p95 = w_max = 0.0

                        if ess_g >= self.c2_ess_min_group:
                            gp_pool = _SortedCalibrationPool.from_scores(s_j[mg], weights=wg, alphas=self.alphas)
                            c2_pmap[gp] = gp_pool
                            fb = False
                            fb_reason = "none"
                        else:
                            gp_pool = c2_glob
                            c2_pmap[gp] = c2_glob
                            fb = True
                            fb_reason = (
                                "ess_group_below_min_fallback_c0"
                                if glob_fb
                                else "ess_group_below_min_fallback_global_c2"
                            )

                        self._audit_records.append(
                            {
                                "kind": kind,
                                "method": "C2",
                                "weighting_scheme": "capped_inverse_day_weighting",
                                "test_weight_policy": "conservative_w_max_group",
                                "theoretical_status": "exploratory_heuristic",
                                "is_theoretically_guaranteed": False,
                                "w_cap": float(w_cap),
                                "feature": feat,
                                "protocol": gp,
                                "n_raw": n_g,
                                "ess": ess_g,
                                "ess_ratio": (ess_g / n_g) if n_g > 0 else 0.0,
                                "w_min": w_min,
                                "w_median": w_med,
                                "w_p95": w_p95,
                                "w_max": w_max,
                                "fallback_to_global": fb,
                                "fallback_reason": fb_reason,
                                "q_95": gp_pool.quantile(0.05),
                            }
                        )
                    self._c2_proto_pools[kind][wk].append(c2_pmap)

        self._is_fitted = True
        return self

    def calibration_audit_df(self) -> pd.DataFrame:
        """Return full calibration provenance audit (n_raw, ESS, weight quantiles, fallbacks, q_95)."""
        return pd.DataFrame(self._audit_records)

    def _method_meta(self, method: str, w_cap: float | None) -> tuple[ConformalMethodMeta, str | None]:
        m = method.strip().upper()
        if m == "C0":
            return (
                ConformalMethodMeta(
                    method_id="C0",
                    theoretical_status="theoretical_marginal_reference",
                    is_theoretically_guaranteed=True,
                    w_cap=None,
                ),
                None,
            )
        if m == "C1":
            return (
                ConformalMethodMeta(
                    method_id="C1",
                    theoretical_status="protocol_mondrian_reference",
                    is_theoretically_guaranteed=True,
                    w_cap=None,
                ),
                None,
            )
        if m == "C2":
            eff_cap = self.c2_default_w_cap if w_cap is None else float(w_cap)
            wk = _w_cap_key(eff_cap)
            if wk not in self._c2_global_pools["full"]:
                raise ValueError(
                    f"w_cap={eff_cap} not fitted in c2_w_cap_grid {self.c2_w_cap_grid}."
                )
            return (
                ConformalMethodMeta(
                    method_id="C2",
                    theoretical_status="exploratory_heuristic",
                    is_theoretically_guaranteed=False,
                    w_cap=eff_cap,
                ),
                wk,
            )
        raise ValueError(f"Unknown conformal method '{method}'. Expected 'C0', 'C1', or 'C2'.")

    def _score_matrix(
        self,
        kind: str,
        s_mat: np.ndarray,
        proto: np.ndarray,
        method: str,
        wk: str | None,
    ) -> tuple[np.ndarray, np.ndarray]:
        """Return (p_values float64 (N, F), q_95 float32 (N, F)) strictly label-free and day-free."""
        n_rows, n_feat = s_mat.shape
        p_out = np.empty((n_rows, n_feat), dtype=np.float64)
        q95_out = np.empty((n_rows, n_feat), dtype=np.float32)

        if method == "C0":
            for j in range(n_feat):
                pool = self._c0_pools[kind][j]
                p_out[:, j] = pool.p_values(s_mat[:, j])
                q95_out[:, j] = pool.quantile(0.05)
            return p_out, q95_out

        unique_protos = [int(p) for p in np.unique(proto)]
        proto_masks = {gp: (proto == gp) for gp in unique_protos}

        for j in range(n_feat):
            if method == "C1":
                pmap = self._c1_pools[kind][j]
                fallback_pool = self._c0_pools[kind][j]
            else:
                assert wk is not None
                pmap = self._c2_proto_pools[kind][wk][j]
                fallback_pool = self._c2_global_pools[kind][wk][j]

            for gp, mask in proto_masks.items():
                pool = pmap.get(gp, fallback_pool)
                p_out[mask, j] = pool.p_values(s_mat[mask, j])
                q95_out[mask, j] = pool.quantile(0.05)

        return p_out, q95_out

    def score(
        self,
        s_full: np.ndarray,
        s_cross: np.ndarray,
        protocol: np.ndarray,
        *,
        method: str = "C0",
        w_cap: float | None = None,
        g_hat_full_transformed: np.ndarray | None = None,
        sigma_hat_full_transformed: np.ndarray | None = None,
        epsilon_full: np.ndarray | None = None,
        transformers: dict[str, SignedLogTransformer] | None = None,
    ) -> ConformalResult:
        """Score normalized residuals using C0/C1/C2 without requiring test day or labels."""
        if not self._is_fitted:
            raise RuntimeError("ConformalSuite must be fit on val_calib before calling score().")

        meta, wk = self._method_meta(method, w_cap)
        sf = np.asarray(s_full, dtype=np.float32)
        sc = np.asarray(s_cross, dtype=np.float32)
        pr = np.asarray(protocol, dtype=np.int64)
        n_rows = sf.shape[0]
        if sf.shape != (n_rows, len(self.cfg.verifiable_66)):
            raise ValueError(f"s_full shape {sf.shape} != ({n_rows}, 66)")
        if sc.shape != (n_rows, len(self.cfg.clique_t_27)):
            raise ValueError(f"s_cross shape {sc.shape} != ({n_rows}, 27)")
        if pr.shape != (n_rows,):
            raise ValueError(f"protocol shape {pr.shape} != ({n_rows},)")
        if (g_hat_full_transformed is None) != (sigma_hat_full_transformed is None):
            raise ValueError(
                "g_hat_full_transformed and sigma_hat_full_transformed must both be provided or both be None."
            )

        p_full, q95_full = self._score_matrix("full", sf, pr, meta.method_id, wk)
        p_cross, _ = self._score_matrix("cross", sc, pr, meta.method_id, wk)

        # Build (N, 66, 2) 95% conformal repair intervals for IP4 counterfactual KKS
        n_feat = sf.shape[1]
        intervals = np.empty((n_rows, n_feat, 2), dtype=np.float32)
        if g_hat_full_transformed is not None and sigma_hat_full_transformed is not None:
            g_z = np.asarray(g_hat_full_transformed, dtype=np.float64)
            sig_z = np.asarray(sigma_hat_full_transformed, dtype=np.float64)
            eps = (
                np.zeros(n_feat, dtype=np.float64)
                if epsilon_full is None
                else np.asarray(epsilon_full, dtype=np.float64)
            )
            half_w_z = q95_full.astype(np.float64) * (sig_z + eps[None, :])
            lo_z = g_z - half_w_z
            hi_z = g_z + half_w_z
            if transformers is not None:
                for j, col in enumerate(self.cfg.verifiable_66):
                    tf = transformers.get(col)
                    if tf is not None:
                        lo_col = tf.inverse_transform(lo_z[:, j])
                        hi_col = tf.inverse_transform(hi_z[:, j])
                    else:
                        lo_col = lo_z[:, j]
                        hi_col = hi_z[:, j]
                    intervals[:, j, 0] = np.minimum(lo_col, hi_col).astype(np.float32)
                    intervals[:, j, 1] = np.maximum(lo_col, hi_col).astype(np.float32)
            else:
                intervals[:, :, 0] = np.minimum(lo_z, hi_z).astype(np.float32)
                intervals[:, :, 1] = np.maximum(lo_z, hi_z).astype(np.float32)
        else:
            # Normalized residual-space symmetric intervals [-q95, +q95]
            intervals[:, :, 0] = -q95_full
            intervals[:, :, 1] = q95_full

        return ConformalResult(
            method_meta=meta,
            p_values_full=p_full,
            p_values_cross=p_cross,
            conformal_intervals_95=intervals,
        )

    def save(self, out_path: Path) -> Path:
        """Persist fitted ConformalSuite atomically (.tmp -> os.replace)."""
        if not self._is_fitted:
            raise RuntimeError("Cannot save unfitted ConformalSuite.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "config_hash": self.cfg.config_hash,
            "alphas": self.alphas,
            "c1_n_min_group": self.c1_n_min_group,
            "c2_w_cap_grid": self.c2_w_cap_grid,
            "c2_default_w_cap": self.c2_default_w_cap,
            "c2_ess_min_group": self.c2_ess_min_group,
            "c0_pools": self._c0_pools,
            "c1_pools": self._c1_pools,
            "c2_global_pools": self._c2_global_pools,
            "c2_proto_pools": self._c2_proto_pools,
            "audit_records": self._audit_records,
        }
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        joblib.dump(payload, tmp, compress=3)
        os.replace(tmp, out_path)
        return out_path

    @classmethod
    def load(cls, path: Path, cfg: IP3Config) -> ConformalSuite:
        """Reload ConformalSuite and verify config_hash provenance."""
        payload = joblib.load(path)
        if payload["config_hash"] != cfg.config_hash:
            raise ValueError(
                f"Config hash mismatch when loading ConformalSuite: "
                f"{payload['config_hash']} != {cfg.config_hash}"
            )
        suite = cls(cfg)
        suite._c0_pools = payload["c0_pools"]
        suite._c1_pools = payload["c1_pools"]
        suite._c2_global_pools = payload["c2_global_pools"]
        suite._c2_proto_pools = payload["c2_proto_pools"]
        suite._audit_records = payload["audit_records"]
        suite._is_fitted = True
        return suite


def audit_conformal_coverage(
    result: ConformalResult,
    protocol: np.ndarray,
    day: np.ndarray,
    *,
    attack_family: np.ndarray | None = None,
    alphas: tuple[float, ...] = (0.01, 0.05, 0.10),
) -> pd.DataFrame:
    """Audit coverage & interval widths across scopes strictly for Karar 1 calibration-eligible verifiable cells.

    Note: Reported coverage pertains exclusively to the 66 verifiable features under Karar 1 cell
    eligibility (excluding non_verifiable features, natural_b_error, and needs_review), not
    unconditionally to all network traffic.
    """
    p_vals = np.asarray(result.p_values_full, dtype=np.float64)
    widths = np.asarray(
        result.conformal_intervals_95[:, :, 1] - result.conformal_intervals_95[:, :, 0],
        dtype=np.float64,
    )
    proto_arr = np.asarray(protocol, dtype=np.int64)
    day_arr = np.asarray(day, dtype=object)

    scopes: list[tuple[str, dict[str, np.ndarray]]] = [
        ("marginal", {"ALL": np.ones(len(proto_arr), dtype=bool)}),
        ("protocol", {str(p): (proto_arr == p) for p in sorted(np.unique(proto_arr))}),
        ("day", {str(d): (day_arr == d) for d in sorted(np.unique(day_arr))}),
        (
            "day_protocol",
            {
                f"{d}:{p}": (day_arr == d) & (proto_arr == p)
                for d in sorted(np.unique(day_arr))
                for p in sorted(np.unique(proto_arr))
                if np.any((day_arr == d) & (proto_arr == p))
            },
        ),
    ]
    if attack_family is not None:
        af = np.asarray(attack_family, dtype=object)
        scopes.append(("attack_family", {str(a): (af == a) for a in sorted(np.unique(af))}))

    rows: list[dict[str, Any]] = []
    meta = result.method_meta
    for scope_name, group_masks in scopes:
        for grp_label, row_mask in group_masks.items():
            n_grp_rows = int(row_mask.sum())
            if n_grp_rows == 0:
                continue
            p_sub = p_vals[row_mask]
            w_sub = widths[row_mask]
            fin_w = w_sub[np.isfinite(w_sub)]
            med_w = float(np.median(fin_w)) if fin_w.size > 0 else float("nan")
            mean_w = float(np.mean(fin_w)) if fin_w.size > 0 else float("nan")
            p95_w = float(np.percentile(fin_w, 95.0)) if fin_w.size > 0 else float("nan")

            for alpha in alphas:
                nominal = 1.0 - float(alpha)
                emp_cov = float(np.mean(p_sub > float(alpha)))
                rows.append(
                    {
                        "method": meta.method_id,
                        "theoretical_status": meta.theoretical_status,
                        "is_theoretically_guaranteed": meta.is_theoretically_guaranteed,
                        "w_cap": meta.w_cap if meta.w_cap is not None else float("nan"),
                        "scope": scope_name,
                        "group": grp_label,
                        "n_flows": n_grp_rows,
                        "alpha": float(alpha),
                        "nominal_coverage": nominal,
                        "empirical_coverage": emp_cov,
                        "coverage_gap": emp_cov - nominal,
                        "median_width_95": med_w,
                        "mean_width_95": mean_w,
                        "p95_width_95": p95_w,
                    }
                )
    return pd.DataFrame(rows)


def select_conformal_method_on_val_select(
    suite: ConformalSuite,
    s_full_vs: np.ndarray,
    s_cross_vs: np.ndarray,
    protocol_vs: np.ndarray,
    day_vs: np.ndarray,
    *,
    splits: np.ndarray,
    g_hat_full_transformed: np.ndarray | None = None,
    sigma_hat_full_transformed: np.ndarray | None = None,
    epsilon_full: np.ndarray | None = None,
    transformers: dict[str, SignedLogTransformer] | None = None,
    alpha_select: float = 0.05,
    coverage_tolerance: float = 0.02,
) -> dict[str, Any]:
    """Pre-specified deterministic method selection comparing C0, C1, and exploratory C2 strictly on val_select."""
    unique_splits = {str(s).strip().lower() for s in splits}
    if unique_splits != {"val_select"}:
        raise ValueError(
            f"select_conformal_method_on_val_select accepts ONLY 'val_select', got {sorted(unique_splits)}."
        )

    candidates: list[tuple[str, float | None]] = [("C0", None), ("C1", None)]
    for w_cap in suite.c2_w_cap_grid:
        candidates.append(("C2", float(w_cap)))

    nominal = 1.0 - float(alpha_select)
    summary_rows: list[dict[str, Any]] = []
    coverage_tables: list[pd.DataFrame] = []

    for method_id, w_cap in candidates:
        res = suite.score(
            s_full_vs,
            s_cross_vs,
            protocol_vs,
            method=method_id,
            w_cap=w_cap,
            g_hat_full_transformed=g_hat_full_transformed,
            sigma_hat_full_transformed=sigma_hat_full_transformed,
            epsilon_full=epsilon_full,
            transformers=transformers,
        )
        cov_df = audit_conformal_coverage(res, protocol_vs, day_vs, alphas=suite.alphas)
        coverage_tables.append(cov_df)

        c95 = cov_df[cov_df["alpha"] == float(alpha_select)]
        marg = c95[c95["scope"] == "marginal"].iloc[0]
        worst_proto = float(c95[c95["scope"] == "protocol"]["empirical_coverage"].min())
        worst_day = float(c95[c95["scope"] == "day"]["empirical_coverage"].min())
        worst_dp = float(c95[c95["scope"] == "day_protocol"]["empirical_coverage"].min())

        # Deterministic selection score: penalize under-coverage below nominal - tolerance heavily,
        # then prefer smaller worst-group shortfall and sharper median interval width
        marg_cov = float(marg["empirical_coverage"])
        under_marg = max(0.0, (nominal - coverage_tolerance) - marg_cov)
        under_proto = max(0.0, (nominal - coverage_tolerance) - worst_proto)
        under_day = max(0.0, (nominal - coverage_tolerance) - worst_day)
        med_w = float(marg["median_width_95"])
        # Small bonus (0.005) for theoretically grounded methods on near-ties
        theory_tie_bonus = 0.0 if res.method_meta.is_theoretically_guaranteed else 0.005
        penalty = (
            10.0 * under_marg
            + 5.0 * under_proto
            + 5.0 * under_day
            + abs(marg_cov - nominal)
            + theory_tie_bonus
            + 1e-4 * math.log1p(max(0.0, med_w))
        )

        summary_rows.append(
            {
                "method": method_id,
                "w_cap": w_cap if w_cap is not None else float("nan"),
                "theoretical_status": res.method_meta.theoretical_status,
                "is_theoretically_guaranteed": res.method_meta.is_theoretically_guaranteed,
                "marginal_cov_95": marg_cov,
                "worst_protocol_cov_95": worst_proto,
                "worst_day_cov_95": worst_day,
                "worst_day_protocol_cov_95": worst_dp,
                "median_width_95": med_w,
                "mean_width_95": float(marg["mean_width_95"]),
                "selection_penalty": float(penalty),
            }
        )

    comp_df = pd.DataFrame(summary_rows).sort_values(
        by=["selection_penalty", "method"], kind="mergesort"
    ).reset_index(drop=True)
    best = comp_df.iloc[0]
    best_cap = None if pd.isna(best["w_cap"]) else float(best["w_cap"])

    return {
        "selected_method": str(best["method"]),
        "selected_w_cap": best_cap,
        "selected_theoretical_status": str(best["theoretical_status"]),
        "selected_is_theoretically_guaranteed": bool(best["is_theoretically_guaranteed"]),
        "comparison_table": comp_df,
        "detailed_coverage_table": pd.concat(coverage_tables, ignore_index=True),
    }
