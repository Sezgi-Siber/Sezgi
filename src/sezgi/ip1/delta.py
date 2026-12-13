"""Equation (1) relative discrepancy (delta_j) calculator and E3 non-finite tracking."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from sezgi.ip1.contract import FeatureContract, FeatureSpec


@dataclass(frozen=True)
class DeltaOutput:
    """Outputs of paired feature discrepancy calculation."""

    deltas_long: pd.DataFrame
    pair_flags: pd.DataFrame
    feature_summary: pd.DataFrame


def _compute_feature_deltas(
    pair_ids: np.ndarray,
    x_a: np.ndarray,
    x_b: np.ndarray,
    spec: FeatureSpec,
) -> tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray]:
    """Vectorized Equation (1) delta_j, tolerance flag, and E3/sentinel status for one feature."""
    n = len(pair_ids)
    nan_a = np.isnan(x_a)
    nan_b = np.isnan(x_b)
    inf_a = np.isinf(x_a)
    inf_b = np.isinf(x_b)
    nonfin_a = nan_a | inf_a
    nonfin_b = nan_b | inf_b
    both_nonfin = nonfin_a & nonfin_b
    both_finite = (~nonfin_a) & (~nonfin_b)

    status = np.full(n, "ok", dtype=object)
    status[nan_a & (~nonfin_b)] = "nan_a"
    status[nan_b & (~nonfin_a)] = "nan_b"
    status[inf_a & (~nonfin_b)] = "inf_a"
    status[inf_b & (~nonfin_a)] = "inf_b"
    status[both_nonfin] = "both_nonfinite"

    delta = np.full(n, np.nan, dtype=np.float64)
    exceeds = np.zeros(n, dtype=bool)

    # Single-side non-finite always exceeds tolerance; both-nonfinite exceeds if kinds differ (e.g. inf vs nan or +inf vs -inf).
    exceeds[nonfin_a ^ nonfin_b] = True
    both_nonfin_diff = both_nonfin & ~(
        (nan_a & nan_b)
        | (np.isposinf(x_a) & np.isposinf(x_b))
        | (np.isneginf(x_a) & np.isneginf(x_b))
    )
    exceeds[both_nonfin_diff] = True

    if spec.sentinel_values:
        sent_a = both_finite & np.isin(x_a, spec.sentinel_values)
        sent_b = both_finite & np.isin(x_b, spec.sentinel_values)
        sent_same = sent_a & sent_b & (x_a == x_b)
        sent_mismatch = (sent_a ^ sent_b) | (sent_a & sent_b & (x_a != x_b))
        status[sent_mismatch] = "sentinel_mismatch"
        exceeds[sent_mismatch] = True
        delta[sent_same] = 0.0
        regular = both_finite & (~sent_a) & (~sent_b)
    else:
        regular = both_finite

    if bool(np.any(regular)):
        a_reg = x_a[regular]
        b_reg = x_b[regular]
        diff = np.abs(a_reg - b_reg)
        # Equation (1): delta_j = |x_j^A - x_j^B| / (|x_j^B| + epsilon_j)
        delta[regular] = diff / (np.abs(b_reg) + spec.epsilon)
        scale = np.maximum(np.abs(a_reg), np.abs(b_reg))
        tol = np.maximum(spec.tolerance_abs, spec.tolerance_rel * scale)
        exceeds[regular] = diff > tol

    frame = pd.DataFrame(
        {
            "pair_id": pair_ids,
            "feature": spec.name,
            "x_a": x_a,
            "x_b": x_b,
            "delta": delta,
            "exceeds_tolerance": exceeds,
            "status": status,
        }
    )
    has_nonfinite = nonfin_a | nonfin_b
    return frame, exceeds, delta, has_nonfinite


def compute_deltas(
    matched_pairs: pd.DataFrame,
    df_a: pd.DataFrame,
    df_b: pd.DataFrame,
    contract: FeatureContract,
    features: list[str] | None = None,
) -> DeltaOutput:
    """Compute Equation (1) relative discrepancies for all matched pairs across contract features."""
    target_features = (
        features
        if features is not None
        else [f for f in contract.feature_names() if f in df_a.columns and f in df_b.columns]
    )
    spec_map = contract.by_name()

    if len(matched_pairs) == 0:
        empty_long = pd.DataFrame(
            columns=["pair_id", "feature", "x_a", "x_b", "delta", "exceeds_tolerance", "status"]
        )
        empty_flags = pd.DataFrame(
            columns=["pair_id", "has_delta_exceed", "n_features_exceed", "max_delta", "has_e3_nonfinite"]
        )
        empty_summary = pd.DataFrame(
            columns=["feature", "group", "n_pairs", "n_exceed", "exceed_rate", "n_nonfinite", "median_delta", "p95_delta"]
        )
        return DeltaOutput(empty_long, empty_flags, empty_summary)

    aligned_a = df_a.set_index("flow_uid").reindex(matched_pairs["flow_uid_a"])
    aligned_b = df_b.set_index("flow_uid").reindex(matched_pairs["flow_uid_b"])
    pair_ids = matched_pairs["pair_id"].to_numpy()

    n_pairs = len(pair_ids)
    n_exceed_per_pair = np.zeros(n_pairs, dtype=np.int64)
    max_delta_per_pair = np.full(n_pairs, np.nan, dtype=np.float64)
    has_e3_per_pair = np.zeros(n_pairs, dtype=bool)

    long_parts: list[pd.DataFrame] = []
    summary_rows: list[dict[str, object]] = []

    for feat in target_features:
        spec = spec_map[feat]
        x_a = aligned_a[feat].to_numpy(dtype=np.float64, copy=False)
        x_b = aligned_b[feat].to_numpy(dtype=np.float64, copy=False)
        part, exceeds, delta, has_nonfinite = _compute_feature_deltas(pair_ids, x_a, x_b, spec)
        long_parts.append(part)

        n_exceed_per_pair += exceeds.astype(np.int64)
        has_e3_per_pair |= has_nonfinite
        finite_delta = np.isfinite(delta)
        if bool(np.any(finite_delta)):
            cur = max_delta_per_pair[finite_delta]
            cand = delta[finite_delta]
            max_delta_per_pair[finite_delta] = np.where(np.isnan(cur), cand, np.maximum(cur, cand))

        finite_vals = delta[finite_delta]
        summary_rows.append(
            {
                "feature": feat,
                "group": spec.group,
                "n_pairs": int(n_pairs),
                "n_exceed": int(np.sum(exceeds)),
                "exceed_rate": float(np.mean(exceeds)),
                "n_nonfinite": int(np.sum(has_nonfinite)),
                "median_delta": float(np.median(finite_vals)) if len(finite_vals) else np.nan,
                "p95_delta": float(np.percentile(finite_vals, 95)) if len(finite_vals) else np.nan,
            }
        )

    deltas_long = pd.concat(long_parts, ignore_index=True)
    pair_flags = pd.DataFrame(
        {
            "pair_id": pair_ids,
            "has_delta_exceed": n_exceed_per_pair > 0,
            "n_features_exceed": n_exceed_per_pair,
            "max_delta": max_delta_per_pair,
            "has_e3_nonfinite": has_e3_per_pair,
        }
    )
    feature_summary = pd.DataFrame(summary_rows)
    return DeltaOutput(
        deltas_long=deltas_long,
        pair_flags=pair_flags,
        feature_summary=feature_summary,
    )


def write_deltas_parquet(
    matched_pairs: pd.DataFrame,
    df_a: pd.DataFrame,
    df_b: pd.DataFrame,
    contract: FeatureContract,
    parquet_path: Path,
    features: list[str] | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Stream Equation (1) deltas directly to Parquet one feature at a time to bound peak RAM."""
    target_features = (
        features
        if features is not None
        else [f for f in contract.feature_names() if f in df_a.columns and f in df_b.columns]
    )
    spec_map = contract.by_name()
    parquet_path.parent.mkdir(parents=True, exist_ok=True)

    schema = pa.schema(
        [
            ("pair_id", pa.string()),
            ("feature", pa.string()),
            ("x_a", pa.float64()),
            ("x_b", pa.float64()),
            ("delta", pa.float64()),
            ("exceeds_tolerance", pa.bool_()),
            ("status", pa.string()),
        ]
    )

    if len(matched_pairs) == 0:
        empty_table = pa.Table.from_pylist([], schema=schema)
        pq.write_table(empty_table, parquet_path)
        empty_flags = pd.DataFrame(
            columns=["pair_id", "has_delta_exceed", "n_features_exceed", "max_delta", "has_e3_nonfinite"]
        )
        empty_summary = pd.DataFrame(
            columns=["feature", "group", "n_pairs", "n_exceed", "exceed_rate", "n_nonfinite", "median_delta", "p95_delta"]
        )
        return empty_flags, empty_summary

    aligned_a = df_a.set_index("flow_uid").reindex(matched_pairs["flow_uid_a"])
    aligned_b = df_b.set_index("flow_uid").reindex(matched_pairs["flow_uid_b"])
    pair_ids = matched_pairs["pair_id"].to_numpy()
    n_pairs = len(pair_ids)

    n_exceed_per_pair = np.zeros(n_pairs, dtype=np.int64)
    max_delta_per_pair = np.full(n_pairs, np.nan, dtype=np.float64)
    has_e3_per_pair = np.zeros(n_pairs, dtype=bool)
    summary_rows: list[dict[str, object]] = []

    with pq.ParquetWriter(parquet_path, schema, compression="snappy") as writer:
        for feat in target_features:
            spec = spec_map[feat]
            x_a = aligned_a[feat].to_numpy(dtype=np.float64, copy=False)
            x_b = aligned_b[feat].to_numpy(dtype=np.float64, copy=False)
            part, exceeds, delta, has_nonfinite = _compute_feature_deltas(pair_ids, x_a, x_b, spec)
            table = pa.Table.from_pandas(part, schema=schema, preserve_index=False)
            writer.write_table(table)

            n_exceed_per_pair += exceeds.astype(np.int64)
            has_e3_per_pair |= has_nonfinite
            finite_delta = np.isfinite(delta)
            if bool(np.any(finite_delta)):
                cur = max_delta_per_pair[finite_delta]
                cand = delta[finite_delta]
                max_delta_per_pair[finite_delta] = np.where(
                    np.isnan(cur), cand, np.maximum(cur, cand)
                )

            finite_vals = delta[finite_delta]
            summary_rows.append(
                {
                    "feature": feat,
                    "group": spec.group,
                    "n_pairs": int(n_pairs),
                    "n_exceed": int(np.sum(exceeds)),
                    "exceed_rate": float(np.mean(exceeds)),
                    "n_nonfinite": int(np.sum(has_nonfinite)),
                    "median_delta": float(np.median(finite_vals)) if len(finite_vals) else np.nan,
                    "p95_delta": float(np.percentile(finite_vals, 95)) if len(finite_vals) else np.nan,
                }
            )

    pair_flags = pd.DataFrame(
        {
            "pair_id": pair_ids,
            "has_delta_exceed": n_exceed_per_pair > 0,
            "n_features_exceed": n_exceed_per_pair,
            "max_delta": max_delta_per_pair,
            "has_e3_nonfinite": has_e3_per_pair,
        }
    )
    feature_summary = pd.DataFrame(summary_rows)
    return pair_flags, feature_summary
