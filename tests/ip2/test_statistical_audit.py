"""Unit tests for Holm-Bonferroni correction and session-clustered paired bootstrap."""

import numpy as np
import pytest

from sezgi.ip2.statistical_audit import (
    holm_bonferroni,
    session_clustered_bootstrap_paired_f1,
    session_clustered_bootstrap_paired_flip,
)


def test_holm_bonferroni_exact_step_down_values():
    raw_p = [0.001, 0.04, 0.03, 0.20]
    adj = holm_bonferroni(raw_p)
    # Sorted: 0.001 (*4=0.004), 0.03 (*3=0.09), 0.04 (*2=0.08 -> monotonic max 0.09), 0.20 (*1=0.20)
    assert np.allclose(adj, [0.004, 0.09, 0.09, 0.20])
    assert (adj <= 1.0).all()
    assert len(holm_bonferroni([])) == 0


def test_session_clustered_bootstrap_f1_detects_clear_improvement_and_null():
    rng = np.random.default_rng(0)
    n = 200
    y_true = np.array([0] * 100 + [1] * 100)
    groups = np.array([f"s_{i // 5}" for i in range(n)])
    pred_good = y_true.copy()
    pred_bad = y_true.copy()
    pred_bad[:40] = 1  # 40 false positives across 8 sessions

    res = session_clustered_bootstrap_paired_f1(
        y_true, pred_good, pred_bad, groups, task="binary", n_boot=300, seed=42
    )
    assert res["n_sessions"] == 40
    assert res["point_diff"] > 0.15
    assert res["ci95_low"] > 0.0
    assert res["p_value_two_sided"] < 0.05

    # Null difference
    res_null = session_clustered_bootstrap_paired_f1(
        y_true, pred_good, pred_good, groups, task="binary", n_boot=200, seed=42
    )
    assert res_null["point_diff"] == pytest.approx(0.0)
    assert res_null["p_value_two_sided"] == pytest.approx(1.0)


def test_session_clustered_bootstrap_flip_respects_cluster_structure():
    groups = np.array([f"g_{i // 4}" for i in range(120)])
    fa = np.zeros(120, dtype=int)
    fb = np.zeros(120, dtype=int)
    fa[:60] = 1  # 50% flip rate in A
    fb[:12] = 1  # 10% flip rate in B

    res = session_clustered_bootstrap_paired_flip(fa, fb, groups, n_boot=300, seed=42)
    assert res["n_injected_sessions"] == 30
    assert res["point_diff"] == pytest.approx(0.40)
    assert res["ci95_low"] > 0.15
    assert res["p_value_two_sided"] < 0.01
