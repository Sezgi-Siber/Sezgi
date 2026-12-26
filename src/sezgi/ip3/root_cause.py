"""Vectorized weighted Greedy Set Cover root-cause attribution and Hit Rate@k evaluation for IP3."""

from __future__ import annotations

from typing import Iterable, Sequence

import numpy as np

from sezgi.ip3.config import IP3Config
from sezgi.ip3.dag import FeatureDependencyDAG
from sezgi.ip3.interfaces import RootCauseResult


def combine_effective_p_values(
    p_full: np.ndarray,
    p_cross: np.ndarray,
    cfg: IP3Config,
) -> np.ndarray:
    """Merge full-(x_-j) (N, 66) and Clique-T cross-group (N, 27) conformal p-values via elementwise min on Clique T."""
    if p_full.ndim != 2 or p_full.shape[1] != len(cfg.verifiable_66):
        raise ValueError(
            f"p_full must have shape (N, {len(cfg.verifiable_66)}), got {p_full.shape}"
        )
    if p_cross.ndim != 2 or p_cross.shape != (p_full.shape[0], len(cfg.clique_t_27)):
        raise ValueError(
            f"p_cross must have shape ({p_full.shape[0]}, {len(cfg.clique_t_27)}), got {p_cross.shape}"
        )

    p_eff = np.array(p_full, dtype=np.float32, copy=True)
    name_to_idx = {name: i for i, name in enumerate(cfg.verifiable_66)}
    clique_indices = np.array([name_to_idx[c] for c in cfg.clique_t_27], dtype=np.int64)
    p_eff[:, clique_indices] = np.minimum(
        p_eff[:, clique_indices],
        np.asarray(p_cross, dtype=np.float32),
    )
    return p_eff


def compute_anomaly_weights(
    q_rule: np.ndarray,
    p_eff: np.ndarray,
    alpha_rc: float = 0.05,
) -> np.ndarray:
    """Compute pre-combiner feature anomaly weights a_j(x) = max(q_rule_j, I(p_eff_j < alpha_rc) * (1 - p_eff_j))."""
    q = np.asarray(q_rule, dtype=np.float32)
    p = np.asarray(p_eff, dtype=np.float32)
    if q.shape != p.shape or q.ndim != 2:
        raise ValueError(f"q_rule {q.shape} and p_eff {p.shape} must be matching 2D arrays.")
    conformal_term = np.where(p < alpha_rc, 1.0 - p, 0.0).astype(np.float32)
    return np.maximum(q, conformal_term)


class RootCauseAttributor:
    """Weighted Greedy Set Cover over the 66-node dependency DAG producing Top-3 feature/group root causes."""

    def __init__(
        self,
        dag: FeatureDependencyDAG,
        *,
        alpha_rc: float = 0.05,
        tau_rc: float = 0.20,
        beta: float = 0.50,
        gamma: float = 0.20,
        k_max: int = 5,
    ) -> None:
        if not (0.0 < alpha_rc < 1.0):
            raise ValueError(f"alpha_rc must be in (0, 1), got {alpha_rc}")
        if tau_rc < 0.0 or beta < 0.0 or gamma < 0.0 or k_max < 1:
            raise ValueError("tau_rc, beta, gamma must be >= 0 and k_max >= 1.")
        self.dag = dag
        self.alpha_rc = float(alpha_rc)
        self.tau_rc = float(tau_rc)
        self.beta = float(beta)
        self.gamma = float(gamma)
        self.k_max = int(k_max)

    def attribute_batch(
        self,
        q_rule: np.ndarray,
        p_eff: np.ndarray,
    ) -> RootCauseResult:
        """Run vectorized greedy set cover and ancestor/descendant aggregation over a batch of N flows."""
        weights = compute_anomaly_weights(q_rule, p_eff, alpha_rc=self.alpha_rc)
        n_rows, n_feat = weights.shape
        if n_feat != len(self.dag.nodes):
            raise ValueError(f"Expected {len(self.dag.nodes)} features, got {n_feat}.")

        a_mask = weights > self.tau_rc  # Active anomaly set A(x)
        reach_f = self.dag.reach_matrix.astype(np.float32)  # (66, 66)
        desc_f = self.dag.desc_matrix.astype(np.float32)  # (66, 66)

        # 1. Descendant anomaly fraction: |Descendants(j) ∩ A(x)| / max(1, |Descendants(j)|)
        has_desc = self.dag.desc_matrix.any(axis=1)
        desc_denom = np.maximum(desc_f.sum(axis=1), 1.0).astype(np.float32)
        dag_desc_anom_frac = (a_mask.astype(np.float32) @ desc_f.T) / desc_denom[None, :]
        dag_desc_anom_frac[:, ~has_desc] = 0.0

        # 2. Ancestor anomaly maximum: max_{u in Ancestors(j)} a_u(x)
        dag_parent_anom_max = np.zeros((n_rows, n_feat), dtype=np.float32)
        for j in range(n_feat):
            anc_idx = np.where(self.dag.anc_matrix[j])[0]
            if anc_idx.size > 0:
                dag_parent_anom_max[:, j] = weights[:, anc_idx].max(axis=1)

        # 3. Vectorized Weighted Greedy Set Cover on rows with non-empty A(x)
        dag_root_score = np.zeros((n_rows, n_feat), dtype=np.float32)
        active_rows = np.where(a_mask.any(axis=1))[0]

        if active_rows.size > 0:
            w_act = weights[active_rows]
            m_act = a_mask[active_rows]
            m_count = active_rows.size
            row_ar = np.arange(m_count)

            # Static denominator: (1 + beta * |R_det(u) \ A(x)|) * (1 + gamma * in_deg(u))
            clean_in_reach = (~m_act).astype(np.float32) @ reach_f.T
            in_deg_factor = (1.0 + self.gamma * self.dag.in_degrees.astype(np.float32))[None, :]
            denom = (1.0 + self.beta * clean_in_reach) * in_deg_factor

            uncovered = m_act.copy()
            selected = np.zeros((m_count, n_feat), dtype=bool)
            act_scores = np.zeros((m_count, n_feat), dtype=np.float32)

            for _ in range(self.k_max):
                if not uncovered.any():
                    break
                unc_weights = np.where(uncovered, w_act, 0.0).astype(np.float32)
                num = unc_weights @ reach_f.T
                gain = np.where(selected, -1.0, num / denom)

                best_u = np.argmax(gain, axis=1)
                best_gain = gain[row_ar, best_u]
                valid = best_gain > 0.0
                if not valid.any():
                    break

                v_rows = row_ar[valid]
                v_u = best_u[valid]
                act_scores[v_rows, v_u] = best_gain[valid]
                selected[v_rows, v_u] = True
                uncovered[v_rows] &= ~self.dag.reach_matrix[v_u]

            # Normalize per-row root scores into [0, 1] by max gain so combiner scale stays bounded
            row_max = act_scores.max(axis=1, keepdims=True)
            norm_scores = np.where(row_max > 0.0, act_scores / np.maximum(row_max, 1e-8), 0.0)
            dag_root_score[active_rows] = norm_scores.astype(np.float32)

        # 4. Deterministic Top-3 features and Top-3 verifiable groups
        # Primary rank by dag_root_score (greedy cover), secondary tie-break by raw anomaly weight a_j(x)
        composite_feat = dag_root_score * 10.0 + weights
        top3_feat_idx = np.argsort(-composite_feat, axis=1, kind="stable")[:, :3]
        nodes = self.dag.nodes
        top3_features: list[tuple[str, str, str]] = [
            (nodes[i0], nodes[i1], nodes[i2]) for i0, i1, i2 in top3_feat_idx
        ]

        # Group score = max composite score across features in each of the 7 verifiable groups
        n_groups = len(self.dag.group_names_7)
        group_scores = np.zeros((n_rows, n_groups), dtype=np.float32)
        for g_idx in range(n_groups):
            cols = np.where(self.dag.group_indicator[g_idx])[0]
            group_scores[:, g_idx] = composite_feat[:, cols].max(axis=1)

        top3_grp_idx = np.argsort(-group_scores, axis=1, kind="stable")[:, :3]
        groups = self.dag.group_names_7
        top3_groups: list[tuple[str, str, str]] = [
            (groups[g0], groups[g1], groups[g2]) for g0, g1, g2 in top3_grp_idx
        ]

        return RootCauseResult(
            dag_root_score=dag_root_score,
            dag_desc_anom_frac=dag_desc_anom_frac.astype(np.float32),
            dag_parent_anom_max=dag_parent_anom_max,
            top3_features=top3_features,
            top3_groups=top3_groups,
        )


def rank_top3_reliability_consistent(
    dag: FeatureDependencyDAG,
    dag_root_score: np.ndarray,
    r_matrix: np.ndarray,
    s_full: np.ndarray,
    *,
    dag_weight: float = 1.5,
    residual_weight: float = 0.35,
    s_cap: float = 1e4,
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """V2 reliability-consistent Top-3 ranking fusing DAG root score, (1 - r_j), and normalized log1p(s_full).

    Breaks symmetric-clique ties (e.g., E5 length_stats) in favor of the node with lowest reliability
    and largest standardized conditional residual without degrading ancestor priority on E1/E3/E4.
    """
    dag_s = np.asarray(dag_root_score, dtype=np.float32)
    r_m = np.asarray(r_matrix, dtype=np.float32)
    s_m = np.asarray(s_full, dtype=np.float32)
    n_rows, n_feat = dag_s.shape
    if n_feat != len(dag.nodes) or r_m.shape != dag_s.shape or s_m.shape != dag_s.shape:
        raise ValueError("dag_root_score, r_matrix, and s_full must have identical (N, 66) shape.")
    if n_rows == 0:
        return [], []

    s_fin = np.where(np.isfinite(s_m), np.clip(s_m, 0.0, s_cap), s_cap).astype(np.float32)
    s_norm = (np.log1p(s_fin) / float(np.log1p(s_cap))).astype(np.float32)
    composite = (dag_weight * dag_s + (1.0 - r_m) + residual_weight * s_norm).astype(np.float32)

    top3_feat_idx = np.argsort(-composite, axis=1, kind="stable")[:, :3]
    nodes = dag.nodes
    top3_features: list[tuple[str, str, str]] = [
        (nodes[i0], nodes[i1], nodes[i2]) for i0, i1, i2 in top3_feat_idx
    ]

    n_groups = len(dag.group_names_7)
    group_scores = np.zeros((n_rows, n_groups), dtype=np.float32)
    for g_idx in range(n_groups):
        cols = np.where(dag.group_indicator[g_idx])[0]
        group_scores[:, g_idx] = composite[:, cols].max(axis=1)

    top3_grp_idx = np.argsort(-group_scores, axis=1, kind="stable")[:, :3]
    groups = dag.group_names_7
    top3_groups: list[tuple[str, str, str]] = [
        (groups[g0], groups[g1], groups[g2]) for g0, g1, g2 in top3_grp_idx
    ]
    return top3_features, top3_groups


def compute_hit_rate_at_k(
    pred_top_k: Sequence[Sequence[str]],
    true_sets: Sequence[Iterable[str]],
    *,
    k: int = 3,
) -> dict[str, float | int]:
    """Compute Hit Rate@k for single-root and multi-root scenarios.

    Returns:
      - `any_root_hit_at_k`: fraction of flows where at least one true root is in top-k predictions (primary Hit@3).
      - `all_root_recall_at_k`: mean per-flow fraction |pred_top_k ∩ true_set| / |true_set|.
      - `exact_all_roots_hit_at_k`: fraction of flows where ALL true roots appear in top-k predictions.
    """
    if len(pred_top_k) != len(true_sets):
        raise ValueError(
            f"pred_top_k length ({len(pred_top_k)}) != true_sets length ({len(true_sets)})."
        )

    any_hits: list[float] = []
    recalls: list[float] = []
    exact_hits: list[float] = []

    for preds, truths in zip(pred_top_k, true_sets):
        truth_set = set(truths)
        if not truth_set:
            continue
        top_set = set(preds[:k])
        overlap = len(top_set & truth_set)
        any_hits.append(1.0 if overlap > 0 else 0.0)
        recalls.append(overlap / len(truth_set))
        exact_hits.append(1.0 if overlap == len(truth_set) else 0.0)

    n_eval = len(any_hits)
    if n_eval == 0:
        return {
            "n_evaluated": 0,
            "any_root_hit_at_k": float("nan"),
            "all_root_recall_at_k": float("nan"),
            "exact_all_roots_hit_at_k": float("nan"),
        }

    return {
        "n_evaluated": n_eval,
        "any_root_hit_at_k": float(np.mean(any_hits)),
        "all_root_recall_at_k": float(np.mean(recalls)),
        "exact_all_roots_hit_at_k": float(np.mean(exact_hits)),
    }
