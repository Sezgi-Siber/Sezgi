"""TDD unit tests for IP3 66-node Feature Dependency DAG and Weighted Greedy Set Cover root-cause attribution."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from sezgi.ip2.injection.propagation import PHYSICAL_DEPENDENCIES
from sezgi.ip3.config import IP3Config, load_ip3_config
from sezgi.ip3.dag import FeatureDependencyDAG, build_feature_dependency_dag
from sezgi.ip3.interfaces import RootCauseResult
from sezgi.ip3.root_cause import (
    RootCauseAttributor,
    combine_effective_p_values,
    compute_anomaly_weights,
    compute_hit_rate_at_k,
)

CONFIG_PATH = Path("configs/ip3.yaml")


@pytest.fixture(scope="module")
def ip3_cfg() -> IP3Config:
    return load_ip3_config(CONFIG_PATH)


@pytest.fixture(scope="module")
def dag(ip3_cfg: IP3Config) -> FeatureDependencyDAG:
    return build_feature_dependency_dag(ip3_cfg)


def test_dag_has_66_verifiable_nodes_is_acyclic_and_superset_of_ip2_physical_dependencies(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    assert len(dag.nodes) == 66
    assert dag.nodes == ip3_cfg.verifiable_66
    assert len(dag.topological_order) == 66
    assert set(dag.topological_order) == set(ip3_cfg.verifiable_66)
    assert len(dag.group_names_7) == 7

    # Every edge in IP2 PHYSICAL_DEPENDENCIES must exist in IP3 DAG
    for root, deps in PHYSICAL_DEPENDENCIES.items():
        for dep in deps:
            assert dep in dag.descendants(root), f"Missing IP2 dependency {root} -> {dep}"

    # Reject cyclic edge injection
    bad_edges = dict(dag.edges)
    bad_edges["flow_byts_s"] = ("flow_duration",)
    with pytest.raises(ValueError, match="[Cc]ycle"):
        FeatureDependencyDAG(
            nodes=ip3_cfg.verifiable_66,
            edges=bad_edges,
            verifiable_groups=ip3_cfg.verifiable_groups,
        )

    # Reject unknown node outside verifiable_66
    bad_unknown = dict(dag.edges)
    bad_unknown["flow_duration"] = ("subflow_fwd_pkts",)
    with pytest.raises(ValueError, match="Unknown"):
        FeatureDependencyDAG(
            nodes=ip3_cfg.verifiable_66,
            edges=bad_unknown,
            verifiable_groups=ip3_cfg.verifiable_groups,
        )


def test_combine_effective_p_values_takes_min_for_clique_t_only(ip3_cfg: IP3Config) -> None:
    n = 3
    p_full = np.full((n, 66), 0.50, dtype=np.float32)
    p_cross = np.full((n, 27), 0.01, dtype=np.float32)

    p_eff = combine_effective_p_values(p_full, p_cross, ip3_cfg)
    assert p_eff.shape == (n, 66)
    idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
    idx_pkts = ip3_cfg.verifiable_66.index("tot_fwd_pkts")
    assert np.allclose(p_eff[:, idx_dur], 0.01)
    assert np.allclose(p_eff[:, idx_pkts], 0.50)


def test_greedy_set_cover_recovers_flow_duration_on_rate_cascade(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    n = 2
    q_rule = np.zeros((n, 66), dtype=np.float32)
    p_eff = np.full((n, 66), 0.80, dtype=np.float32)

    # Row 0: clean flow -> zero root scores
    # Row 1: flow_duration corrupted -> cascades to all 4 rates
    for col in ("flow_duration", "flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"):
        idx = ip3_cfg.verifiable_66.index(col)
        q_rule[1, idx] = 0.90
        p_eff[1, idx] = 0.001

    attributor = RootCauseAttributor(dag, alpha_rc=0.05, tau_rc=0.20, beta=0.50, gamma=0.20, k_max=5)
    res = attributor.attribute_batch(q_rule, p_eff)
    assert isinstance(res, RootCauseResult)
    assert res.dag_root_score.shape == (n, 66)
    assert np.allclose(res.dag_root_score[0], 0.0)
    assert res.top3_features[1][0] == "flow_duration"
    assert res.top3_groups[1][0] == "duration_iat"

    # Descendant anomaly fraction for flow_duration should be 1.0 (all 4 rates anomalous)
    idx_dur = ip3_cfg.verifiable_66.index("flow_duration")
    idx_byts = ip3_cfg.verifiable_66.index("flow_byts_s")
    assert res.dag_desc_anom_frac[1, idx_dur] == pytest.approx(1.0)
    # Ancestor anomaly max for flow_byts_s should reflect flow_duration's high anomaly weight
    assert res.dag_parent_anom_max[1, idx_byts] >= 0.90


def test_greedy_set_cover_selects_leaf_rate_when_only_flow_byts_s_is_anomalous(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    q_rule = np.zeros((1, 66), dtype=np.float32)
    p_eff = np.full((1, 66), 0.90, dtype=np.float32)

    # Only leaf flow_byts_s is corrupted; flow_duration and other 3 rates are clean
    idx_byts = ip3_cfg.verifiable_66.index("flow_byts_s")
    q_rule[0, idx_byts] = 0.95
    p_eff[0, idx_byts] = 0.001

    attributor = RootCauseAttributor(dag, alpha_rc=0.05, tau_rc=0.20, beta=0.50, gamma=0.20, k_max=5)
    res = attributor.attribute_batch(q_rule, p_eff)

    # Beta penalty prevents selecting clean ancestor flow_duration over the anomalous leaf
    assert res.top3_features[0][0] == "flow_byts_s"
    assert res.top3_groups[0][0] == "rates"


def test_greedy_set_cover_recovers_tot_fwd_pkts_on_count_cascade(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    q_rule = np.zeros((1, 66), dtype=np.float32)
    p_eff = np.full((1, 66), 0.80, dtype=np.float32)

    for col in (
        "tot_fwd_pkts",
        "down_up_ratio",
        "flow_pkts_s",
        "fwd_pkts_s",
        "fwd_pkt_len_mean",
        "fwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
        "fwd_header_len",
    ):
        idx = ip3_cfg.verifiable_66.index(col)
        p_eff[0, idx] = 0.002

    attributor = RootCauseAttributor(dag, alpha_rc=0.05, tau_rc=0.20, beta=0.50, gamma=0.20, k_max=5)
    res = attributor.attribute_batch(q_rule, p_eff)
    assert res.top3_features[0][0] == "tot_fwd_pkts"
    assert res.top3_groups[0][0] == "fwd_bwd_counts"


def test_group_hit_rate_at_3_single_and_multi_root_cross_group_swaps() -> None:
    pred_top3 = [
        ("duration_iat", "rates", "fwd_bwd_counts"),  # hits both {duration_iat} and {duration_iat, fwd_bwd_counts}
        ("length_stats", "flags", "header_window"),   # partial hit on {length_stats, duration_iat}
        ("flags", "active_idle", "header_window"),    # complete miss on {rates}
    ]
    true_groups = [
        {"duration_iat", "fwd_bwd_counts"},  # both in top3 -> any=1, recall=1.0
        {"length_stats", "duration_iat"},    # 1/2 in top3 -> any=1, recall=0.5
        {"rates"},                           # 0/1 in top3 -> any=0, recall=0.0
    ]
    metrics = compute_hit_rate_at_k(pred_top3, true_groups, k=3)
    assert metrics["n_evaluated"] == 3
    assert metrics["any_root_hit_at_k"] == pytest.approx(2.0 / 3.0)
    assert metrics["all_root_recall_at_k"] == pytest.approx(0.5)
    assert metrics["exact_all_roots_hit_at_k"] == pytest.approx(1.0 / 3.0)


def test_compute_anomaly_weights_uses_alpha_gate_for_conformal_p() -> None:
    q_rule = np.array([[0.0, 0.4]], dtype=np.float32)
    p_eff = np.array([[0.01, 0.20]], dtype=np.float32)
    weights = compute_anomaly_weights(q_rule, p_eff, alpha_rc=0.05)
    # Col 0: p=0.01 < 0.05 -> 1 - 0.01 = 0.99
    # Col 1: p=0.20 >= 0.05 -> gated to 0, so max(0.4, 0.0) = 0.4
    assert weights[0, 0] == pytest.approx(0.99, abs=1e-5)
    assert weights[0, 1] == pytest.approx(0.40, abs=1e-5)


def test_greedy_set_cover_recovers_two_simultaneous_cross_group_roots_and_handles_empty_batch(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    q_rule = np.zeros((1, 66), dtype=np.float32)
    p_eff = np.full((1, 66), 0.90, dtype=np.float32)

    # E5 high cross-group swap: flow_duration (duration_iat) + totlen_fwd_pkts (fwd_bwd_counts) + cascades
    for col in (
        "flow_duration",
        "flow_byts_s",
        "flow_pkts_s",
        "fwd_pkts_s",
        "bwd_pkts_s",
        "totlen_fwd_pkts",
        "fwd_pkt_len_mean",
        "fwd_seg_size_avg",
        "pkt_len_mean",
        "pkt_size_avg",
    ):
        idx = ip3_cfg.verifiable_66.index(col)
        q_rule[0, idx] = 0.90
        p_eff[0, idx] = 0.001

    attributor = RootCauseAttributor(dag, alpha_rc=0.05, tau_rc=0.20, beta=0.50, gamma=0.20, k_max=5)
    res1 = attributor.attribute_batch(q_rule, p_eff)
    res2 = attributor.attribute_batch(q_rule, p_eff)

    assert set(res1.top3_features[0][:2]) == {"flow_duration", "totlen_fwd_pkts"}
    assert set(res1.top3_groups[0][:2]) == {"duration_iat", "fwd_bwd_counts"}
    assert np.array_equal(res1.dag_root_score, res2.dag_root_score)

    # Empty batch safety (N=0)
    empty_res = attributor.attribute_batch(
        np.zeros((0, 66), dtype=np.float32),
        np.zeros((0, 66), dtype=np.float32),
    )
    assert empty_res.dag_root_score.shape == (0, 66)
    assert empty_res.top3_features == []
    assert empty_res.top3_groups == []


def test_rank_top3_reliability_consistent_breaks_symmetric_clique_tie(
    dag: FeatureDependencyDAG, ip3_cfg: IP3Config
) -> None:
    from sezgi.ip3.root_cause import rank_top3_reliability_consistent

    dag_s = np.zeros((1, 66), dtype=np.float32)
    r_mat = np.ones((1, 66), dtype=np.float32)
    s_full = np.zeros((1, 66), dtype=np.float32)

    idx_hub = ip3_cfg.verifiable_66.index("fwd_pkt_len_mean")
    idx_corrupt = ip3_cfg.verifiable_66.index("fwd_pkt_len_max")
    # Hub has slightly higher DAG root score, but fwd_pkt_len_max has low reliability and huge residual
    dag_s[0, idx_hub] = 0.50
    dag_s[0, idx_corrupt] = 0.45
    r_mat[0, idx_hub] = 0.85
    r_mat[0, idx_corrupt] = 0.02
    s_full[0, idx_hub] = 1.5
    s_full[0, idx_corrupt] = 500.0

    top3_f, top3_g = rank_top3_reliability_consistent(dag, dag_s, r_mat, s_full)
    assert top3_f[0][0] == "fwd_pkt_len_max"
    assert top3_g[0][0] == "length_stats"
    assert rank_top3_reliability_consistent(
        dag,
        np.zeros((0, 66), dtype=np.float32),
        np.zeros((0, 66), dtype=np.float32),
        np.zeros((0, 66), dtype=np.float32),
    ) == ([], [])

