"""Session-clustered bootstrap, Holm-Bonferroni correction, and EXP-2E n=105 test-only audit."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import pandas as pd


def holm_bonferroni(p_values: Sequence[float]) -> np.ndarray:
    """Apply exact step-down Holm-Bonferroni multiple-testing correction."""
    p = np.asarray(p_values, dtype=np.float64)
    m = len(p)
    if m == 0:
        return np.array([], dtype=np.float64)
    order = np.argsort(p)
    sorted_p = p[order]
    adj_sorted = np.empty(m, dtype=np.float64)
    running_max = 0.0
    for i in range(m):
        val = (m - i) * sorted_p[i]
        running_max = max(running_max, val)
        adj_sorted[i] = min(1.0, running_max)
    adj = np.empty(m, dtype=np.float64)
    adj[order] = adj_sorted
    return adj


def _binary_macro_f1_from_counts(tn: float, fp: float, fn: float, tp: float) -> float:
    d0 = 2.0 * tn + fp + fn
    d1 = 2.0 * tp + fp + fn
    f1_0 = (2.0 * tn / d0) if d0 > 0.0 else 0.0
    f1_1 = (2.0 * tp / d1) if d1 > 0.0 else 0.0
    return 0.5 * (f1_0 + f1_1)


def _multiclass_supported_f1_from_cm(cm: np.ndarray) -> float:
    tp = np.diag(cm).astype(np.float64)
    sup = cm.sum(axis=1).astype(np.float64)
    pred = cm.sum(axis=0).astype(np.float64)
    denom = sup + pred
    f1s = np.where(denom > 0.0, (2.0 * tp) / np.maximum(denom, 1.0), 0.0)
    mask = sup > 0.0
    return float(f1s[mask].mean()) if np.any(mask) else 0.0


def session_clustered_bootstrap_paired_f1(
    y_true: np.ndarray,
    pred_a: np.ndarray,
    pred_b: np.ndarray,
    group_ids: np.ndarray,
    task: str,
    n_classes: int = 2,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict[str, Any]:
    """Exact session-clustered bootstrap for paired metric difference (Metric(A) - Metric(B)).

    Resamples unique session clusters (weekly_group_id) with replacement B times, computing
    exact weighted confusion matrices in O(N) per bootstrap replicate without row-level
    pseudo-replication.
    """
    y_t = np.asarray(y_true, dtype=np.int64)
    pa = np.asarray(pred_a, dtype=np.int64)
    pb = np.asarray(pred_b, dtype=np.int64)

    _, inv = np.unique(np.asarray(group_ids), return_inverse=True)
    n_groups = int(inv.max()) + 1 if len(inv) > 0 else 0
    if n_groups == 0:
        raise ValueError("Empty group_ids passed to session_clustered_bootstrap_paired_f1.")

    if task == "binary":
        idx_a = (y_t << 1) | pa
        idx_b = (y_t << 1) | pb
        ca = np.bincount(idx_a, minlength=4).astype(np.float64)
        cb = np.bincount(idx_b, minlength=4).astype(np.float64)
        metric_a = _binary_macro_f1_from_counts(ca[0], ca[1], ca[2], ca[3])
        metric_b = _binary_macro_f1_from_counts(cb[0], cb[1], cb[2], cb[3])
        point_diff = metric_a - metric_b

        # Pre-aggregate per session cluster (G x 4) for fast exact cluster resampling
        ga = np.zeros((n_groups, 4), dtype=np.float64)
        gb = np.zeros((n_groups, 4), dtype=np.float64)
        np.add.at(ga, (inv, idx_a), 1.0)
        np.add.at(gb, (inv, idx_b), 1.0)

        rng = np.random.default_rng(seed)
        diffs = np.empty(n_boot, dtype=np.float64)
        for b in range(n_boot):
            w = np.bincount(rng.integers(0, n_groups, size=n_groups), minlength=n_groups).astype(np.float64)
            ba = w @ ga
            bb = w @ gb
            diffs[b] = _binary_macro_f1_from_counts(ba[0], ba[1], ba[2], ba[3]) - _binary_macro_f1_from_counts(
                bb[0], bb[1], bb[2], bb[3]
            )
    else:
        idx_a = y_t * n_classes + pa
        idx_b = y_t * n_classes + pb
        n_cells = n_classes * n_classes
        cm_a = np.bincount(idx_a, minlength=n_cells).reshape(n_classes, n_classes)
        cm_b = np.bincount(idx_b, minlength=n_cells).reshape(n_classes, n_classes)
        metric_a = _multiclass_supported_f1_from_cm(cm_a)
        metric_b = _multiclass_supported_f1_from_cm(cm_b)
        point_diff = metric_a - metric_b

        rng = np.random.default_rng(seed)
        diffs = np.empty(n_boot, dtype=np.float64)
        for b in range(n_boot):
            w_grp = np.bincount(rng.integers(0, n_groups, size=n_groups), minlength=n_groups).astype(np.float64)
            w_row = w_grp[inv]
            ba = np.bincount(idx_a, weights=w_row, minlength=n_cells).reshape(n_classes, n_classes)
            bb = np.bincount(idx_b, weights=w_row, minlength=n_cells).reshape(n_classes, n_classes)
            diffs[b] = _multiclass_supported_f1_from_cm(ba) - _multiclass_supported_f1_from_cm(bb)

    ci_lo, ci_hi = np.percentile(diffs, [2.5, 97.5])
    se = float(np.std(diffs, ddof=1))
    # Two-sided bootstrap p-value with +1 continuity correction (never reports literal 0)
    p_le = (int(np.sum(diffs <= 0.0)) + 1) / (n_boot + 1)
    p_ge = (int(np.sum(diffs >= 0.0)) + 1) / (n_boot + 1)
    p_two = float(min(1.0, 2.0 * min(p_le, p_ge)))

    return {
        "n_flows": int(len(y_t)),
        "n_sessions": int(n_groups),
        "n_boot": int(n_boot),
        "metric_a": float(metric_a),
        "metric_b": float(metric_b),
        "point_diff": float(point_diff),
        "boot_se": se,
        "ci95_low": float(ci_lo),
        "ci95_high": float(ci_hi),
        "p_value_two_sided": p_two,
    }


def session_clustered_bootstrap_paired_flip(
    flipped_a: np.ndarray,
    flipped_b: np.ndarray,
    group_ids: np.ndarray,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict[str, Any]:
    """Exact session-clustered bootstrap for paired decision flip rate difference (Flip(A) - Flip(B))."""
    fa = np.asarray(flipped_a, dtype=np.float64)
    fb = np.asarray(flipped_b, dtype=np.float64)
    _, inv = np.unique(np.asarray(group_ids), return_inverse=True)
    n_groups = int(inv.max()) + 1 if len(inv) > 0 else 0
    if n_groups == 0:
        raise ValueError("Empty group_ids passed to session_clustered_bootstrap_paired_flip.")

    rate_a = float(fa.mean())
    rate_b = float(fb.mean())
    point_diff = rate_a - rate_b

    # Pre-aggregate per cluster: (sum_fa, sum_fb, count)
    g_fa = np.bincount(inv, weights=fa, minlength=n_groups)
    g_fb = np.bincount(inv, weights=fb, minlength=n_groups)
    g_cnt = np.bincount(inv, minlength=n_groups).astype(np.float64)

    rng = np.random.default_rng(seed)
    diffs = np.empty(n_boot, dtype=np.float64)
    for b in range(n_boot):
        w = np.bincount(rng.integers(0, n_groups, size=n_groups), minlength=n_groups).astype(np.float64)
        denom = float(w @ g_cnt)
        diffs[b] = float((w @ g_fa - w @ g_fb) / max(denom, 1.0))

    ci_lo, ci_hi = np.percentile(diffs, [2.5, 97.5])
    se = float(np.std(diffs, ddof=1))
    p_le = (int(np.sum(diffs <= 0.0)) + 1) / (n_boot + 1)
    p_ge = (int(np.sum(diffs >= 0.0)) + 1) / (n_boot + 1)
    p_two = float(min(1.0, 2.0 * min(p_le, p_ge)))

    return {
        "n_injected_flows": int(len(fa)),
        "n_injected_sessions": int(n_groups),
        "n_boot": int(n_boot),
        "flip_rate_a": rate_a,
        "flip_rate_b": rate_b,
        "point_diff": float(point_diff),
        "boot_se": se,
        "ci95_low": float(ci_lo),
        "ci95_high": float(ci_hi),
        "p_value_two_sided": p_two,
    }
