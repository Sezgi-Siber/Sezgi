"""Deterministic physical dependency graph for 'physically_consistent' error injection."""

from __future__ import annotations

import numpy as np
import pandas as pd

# Directed dependency map: root feature -> derived features that must be recomputed
PHYSICAL_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "flow_duration": ("flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"),
    "tot_fwd_pkts": ("down_up_ratio", "flow_pkts_s", "fwd_pkts_s", "fwd_pkt_len_mean", "pkt_len_mean", "pkt_size_avg"),
    "tot_bwd_pkts": ("down_up_ratio", "flow_pkts_s", "bwd_pkts_s", "bwd_pkt_len_mean", "pkt_len_mean", "pkt_size_avg"),
    "totlen_fwd_pkts": ("flow_byts_s", "fwd_pkt_len_mean", "pkt_len_mean", "pkt_size_avg"),
    "totlen_bwd_pkts": ("flow_byts_s", "bwd_pkt_len_mean", "pkt_len_mean", "pkt_size_avg"),
}


def dependent_features_for(root_features: list[str]) -> list[str]:
    """Return sorted unique derived features affected by the given root-cause features."""
    deps: set[str] = set()
    for r in root_features:
        deps.update(PHYSICAL_DEPENDENCIES.get(r, ()))
    return sorted(deps - set(root_features))


def _safe_ieee_div(num: np.ndarray, den: np.ndarray) -> np.ndarray:
    """IEEE-754 division preserving inf (nonzero/0) and NaN (0/0) without RuntimeWarning."""
    with np.errstate(divide="ignore", invalid="ignore"):
        return num / den


def propagate_physical_dependencies(
    df: pd.DataFrame,
    mutated_roots: set[str],
    row_mask: np.ndarray,
    scale_factor_for_time: float | None = None,
) -> tuple[pd.DataFrame, list[str], list[str]]:
    """Recompute derived features consistently on df[row_mask] after root mutations.

    Returns (updated_df, propagated_features, unrecomputable_features).
    """
    out = df.copy()
    propagated: list[str] = []
    unrecomputable: list[str] = []
    idx = np.where(row_mask)[0]
    if len(idx) == 0:
        return out, propagated, unrecomputable

    cols = set(out.columns)

    # Special case: E4 unit/scale shift on time features scales rates inversely by 1/c
    if scale_factor_for_time is not None and scale_factor_for_time != 0.0:
        for rate_col in ("flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"):
            if rate_col in cols and rate_col not in mutated_roots:
                out.iloc[idx, out.columns.get_loc(rate_col)] = (
                    out[rate_col].iloc[idx].to_numpy(dtype=np.float64) / scale_factor_for_time
                )
                propagated.append(rate_col)
        return out, sorted(set(propagated)), unrecomputable

    # General physical recomputation from counts, byte totals, and duration
    needs_rates = bool(mutated_roots & {"flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts"})
    needs_ratio = bool(mutated_roots & {"tot_fwd_pkts", "tot_bwd_pkts"})
    needs_means = bool(mutated_roots & {"tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts"})

    if needs_ratio and {"tot_fwd_pkts", "tot_bwd_pkts", "down_up_ratio"} <= cols:
        fwd_p = out["tot_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
        bwd_p = out["tot_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
        with np.errstate(divide="ignore", invalid="ignore"):
            ratio = np.where(fwd_p > 0.0, np.floor(bwd_p / fwd_p), 0.0)
        out.iloc[idx, out.columns.get_loc("down_up_ratio")] = ratio
        propagated.append("down_up_ratio")

    if needs_rates and "flow_duration" in cols:
        dur_s = out["flow_duration"].iloc[idx].to_numpy(dtype=np.float64) / 1_000_000.0
        if {"totlen_fwd_pkts", "totlen_bwd_pkts", "flow_byts_s"} <= cols:
            tot_b = (
                out["totlen_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
                + out["totlen_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            )
            out.iloc[idx, out.columns.get_loc("flow_byts_s")] = _safe_ieee_div(tot_b, dur_s)
            propagated.append("flow_byts_s")
        if {"tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s"} <= cols:
            tot_p = (
                out["tot_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
                + out["tot_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            )
            out.iloc[idx, out.columns.get_loc("flow_pkts_s")] = _safe_ieee_div(tot_p, dur_s)
            propagated.append("flow_pkts_s")
        if {"tot_fwd_pkts", "fwd_pkts_s"} <= cols:
            fwd_p = out["tot_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            out.iloc[idx, out.columns.get_loc("fwd_pkts_s")] = _safe_ieee_div(fwd_p, dur_s)
            propagated.append("fwd_pkts_s")
        if {"tot_bwd_pkts", "bwd_pkts_s"} <= cols:
            bwd_p = out["tot_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            out.iloc[idx, out.columns.get_loc("bwd_pkts_s")] = _safe_ieee_div(bwd_p, dur_s)
            propagated.append("bwd_pkts_s")

    if needs_means:
        if {"totlen_fwd_pkts", "tot_fwd_pkts", "fwd_pkt_len_mean"} <= cols:
            fwd_p = out["tot_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            fwd_b = out["totlen_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            with np.errstate(divide="ignore", invalid="ignore"):
                mean_f = np.where(fwd_p > 0.0, fwd_b / fwd_p, 0.0)
            out.iloc[idx, out.columns.get_loc("fwd_pkt_len_mean")] = mean_f
            propagated.append("fwd_pkt_len_mean")
        if {"totlen_bwd_pkts", "tot_bwd_pkts", "bwd_pkt_len_mean"} <= cols:
            bwd_p = out["tot_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            bwd_b = out["totlen_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            with np.errstate(divide="ignore", invalid="ignore"):
                mean_b = np.where(bwd_p > 0.0, bwd_b / bwd_p, 0.0)
            out.iloc[idx, out.columns.get_loc("bwd_pkt_len_mean")] = mean_b
            propagated.append("bwd_pkt_len_mean")
        if {"totlen_fwd_pkts", "totlen_bwd_pkts", "tot_fwd_pkts", "tot_bwd_pkts"} <= cols:
            tot_p = (
                out["tot_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
                + out["tot_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            )
            tot_b = (
                out["totlen_fwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
                + out["totlen_bwd_pkts"].iloc[idx].to_numpy(dtype=np.float64)
            )
            with np.errstate(divide="ignore", invalid="ignore"):
                avg_sz = np.where(tot_p > 0.0, tot_b / tot_p, 0.0)
            for col in ("pkt_size_avg", "pkt_len_mean"):
                if col in cols and col not in mutated_roots:
                    out.iloc[idx, out.columns.get_loc(col)] = avg_sz
                    propagated.append(col)

    # Check if any declared dependent feature was absent from df (explicit unrecomputable tracking, D-IP2-2)
    expected_deps = set(dependent_features_for(sorted(mutated_roots)))
    missing_deps = sorted(expected_deps - cols)
    unrecomputable.extend(missing_deps)

    return out, sorted(set(propagated) - mutated_roots), sorted(set(unrecomputable))
