"""Unit tests for E1/E3/E4/E5 controlled error injection library and physical propagation."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip2.injection.base import InjectionSpec
from sezgi.ip2.injection.engine import run_injection


def _make_sample_flows(n: int = 100) -> pd.DataFrame:
    rng = np.random.default_rng(7)
    dur = rng.uniform(50_000.0, 2_000_000.0, size=n)
    fwd_pkts = rng.integers(2, 20, size=n).astype(float)
    bwd_pkts = rng.integers(1, 15, size=n).astype(float)
    fwd_bytes = fwd_pkts * rng.uniform(40.0, 400.0, size=n)
    bwd_bytes = bwd_pkts * rng.uniform(60.0, 600.0, size=n)
    dur_s = dur / 1_000_000.0
    return pd.DataFrame(
        {
            "weekly_pair_id": [f"pair_{i:04d}" for i in range(n)],
            "label_original": ["Benign"] * (n // 2) + ["DoS Hulk"] * (n - n // 2),
            "attack_family": ["Benign"] * (n // 2) + ["DoS"] * (n - n // 2),
            "is_attempted": [False] * n,
            "label_binary": ["Benign"] * (n // 2) + ["Attack"] * (n - n // 2),
            "label_multiclass": ["Benign"] * (n // 2) + ["DoS"] * (n - n // 2),
            "flow_duration": dur,
            "tot_fwd_pkts": fwd_pkts,
            "tot_bwd_pkts": bwd_pkts,
            "totlen_fwd_pkts": fwd_bytes,
            "totlen_bwd_pkts": bwd_bytes,
            "down_up_ratio": np.floor(bwd_pkts / fwd_pkts),
            "fwd_pkt_len_max": rng.uniform(200.0, 1200.0, size=n),
            "fwd_pkt_len_min": rng.uniform(20.0, 80.0, size=n),
            "fwd_pkt_len_mean": fwd_bytes / fwd_pkts,
            "fwd_pkt_len_std": rng.uniform(5.0, 100.0, size=n),
            "bwd_pkt_len_max": rng.uniform(250.0, 1400.0, size=n),
            "bwd_pkt_len_min": rng.uniform(20.0, 90.0, size=n),
            "bwd_pkt_len_mean": bwd_bytes / bwd_pkts,
            "bwd_pkt_len_std": rng.uniform(5.0, 120.0, size=n),
            "pkt_len_mean": (fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts),
            "pkt_size_avg": (fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts),
            "flow_byts_s": (fwd_bytes + bwd_bytes) / dur_s,
            "flow_pkts_s": (fwd_pkts + bwd_pkts) / dur_s,
            "fwd_pkts_s": fwd_pkts / dur_s,
            "bwd_pkts_s": bwd_pkts / dur_s,
            "flow_iat_mean": dur / np.maximum(fwd_pkts + bwd_pkts - 1.0, 1.0),
            "flow_iat_std": rng.uniform(100.0, 5000.0, size=n),
            "flow_iat_max": dur * 0.5,
            "flow_iat_min": rng.uniform(10.0, 500.0, size=n),
            "fwd_iat_tot": dur * 0.9,
            "fwd_iat_mean": (dur * 0.9) / np.maximum(fwd_pkts - 1.0, 1.0),
            "fwd_iat_std": rng.uniform(50.0, 3000.0, size=n),
            "fwd_iat_max": dur * 0.4,
            "fwd_iat_min": rng.uniform(10.0, 200.0, size=n),
            "bwd_iat_tot": dur * 0.8,
            "bwd_iat_mean": (dur * 0.8) / np.maximum(bwd_pkts - 1.0, 1.0),
            "bwd_iat_std": rng.uniform(50.0, 3000.0, size=n),
            "bwd_iat_max": dur * 0.4,
            "bwd_iat_min": rng.uniform(10.0, 200.0, size=n),
            "fwd_psh_flags": rng.integers(0, 3, size=n).astype(float),
            "bwd_psh_flags": rng.integers(0, 3, size=n).astype(float),
            "fwd_urg_flags": np.zeros(n),
            "bwd_urg_flags": np.zeros(n),
            "fwd_header_len": fwd_pkts * 32.0,
            "bwd_header_len": bwd_pkts * 32.0,
            "fwd_seg_size_avg": fwd_bytes / fwd_pkts,
            "bwd_seg_size_avg": bwd_bytes / bwd_pkts,
            "init_fwd_win_byts": rng.integers(1024, 65535, size=n).astype(float),
            "init_bwd_win_byts": rng.integers(1024, 65535, size=n).astype(float),
            "active_mean": rng.uniform(1000.0, 50000.0, size=n),
            "active_std": rng.uniform(100.0, 5000.0, size=n),
            "active_max": rng.uniform(2000.0, 80000.0, size=n),
            "active_min": rng.uniform(100.0, 1000.0, size=n),
            "idle_mean": rng.uniform(1000.0, 50000.0, size=n),
            "idle_std": rng.uniform(100.0, 5000.0, size=n),
            "idle_max": rng.uniform(2000.0, 80000.0, size=n),
            "idle_min": rng.uniform(100.0, 1000.0, size=n),
        }
    )


@pytest.mark.parametrize("obs_type", ["E2", "E6"])
def test_e2_and_e6_raise_observational_only_error(obs_type: str):
    df = _make_sample_flows(20)
    with pytest.raises(ValueError, match="Observational-only"):
        spec = InjectionSpec(
            error_type=obs_type,
            rate=0.10,
            severity="medium",
            mode="raw",
            arity="single",
            seed=42,
        )
        run_injection(df, spec)


def test_injection_is_deterministic_and_never_modifies_attack_labels():
    df = _make_sample_flows(100)
    spec = InjectionSpec("E1", 0.10, "high", "physically_consistent", "single", seed=42)
    r1 = run_injection(df, spec)
    r2 = run_injection(df, spec)

    pd.testing.assert_frame_equal(r1.corrupted_df, r2.corrupted_df)
    assert np.array_equal(r1.is_injected_row, r2.is_injected_row)
    assert r1.affected_flow_ids == r2.affected_flow_ids
    for col in ["label_original", "attack_family", "is_attempted", "label_binary", "label_multiclass"]:
        assert list(r1.corrupted_df[col]) == list(df[col])


@pytest.mark.parametrize("rate", [0.01, 0.05, 0.10, 0.20])
def test_injection_rates_realized_accurately_and_no_noop_counted(rate: float):
    df = _make_sample_flows(200)
    spec = InjectionSpec("E4", rate, "medium", "raw", "single", seed=123)
    res = run_injection(df, spec)
    expected = int(round(200 * rate))
    assert abs(res.realized_count - expected) <= 1
    assert abs(res.realized_rate - rate) <= 0.01
    assert res.eligible_pool_insufficient is False


def test_e1_raw_vs_physically_consistent_recomputes_derived_rates():
    df = _make_sample_flows(50)
    raw_res = run_injection(df, InjectionSpec("E1", 0.20, "high", "raw", "single", seed=42))
    phys_res = run_injection(df, InjectionSpec("E1", 0.20, "high", "physically_consistent", "single", seed=42))

    idx = np.where(phys_res.is_injected_row)[0]
    assert len(idx) == 10
    # In raw mode, down_up_ratio is NOT recomputed
    assert np.allclose(raw_res.corrupted_df["down_up_ratio"].iloc[idx], df["down_up_ratio"].iloc[idx])
    # In physically_consistent mode, down_up_ratio & fwd_pkts_s are recomputed from swapped counts
    new_fwd = phys_res.corrupted_df["tot_fwd_pkts"].iloc[idx]
    new_bwd = phys_res.corrupted_df["tot_bwd_pkts"].iloc[idx]
    expected_ratio = np.where(new_fwd > 0, np.floor(new_bwd / new_fwd), 0.0)
    assert np.allclose(phys_res.corrupted_df["down_up_ratio"].iloc[idx], expected_ratio)
    assert "down_up_ratio" in phys_res.propagated_features


def test_e3_zero_duration_physically_consistent_sets_rates_inf_or_nan():
    df = _make_sample_flows(50)
    res = run_injection(df, InjectionSpec("E3", 0.20, "high", "physically_consistent", "single", seed=42))
    idx = np.where(res.is_injected_row)[0]
    assert len(idx) == 10
    assert (res.corrupted_df["flow_duration"].iloc[idx] == 0.0).all()
    assert np.isinf(res.corrupted_df["flow_pkts_s"].iloc[idx]).all()
    assert "flow_byts_s" in res.propagated_features


def test_e4_unit_scale_physically_consistent_inversely_scales_rates():
    df = _make_sample_flows(50)
    res = run_injection(df, InjectionSpec("E4", 0.20, "medium", "physically_consistent", "single", seed=42))
    idx = np.where(res.is_injected_row)[0]
    assert len(idx) == 10
    dur_ratio = res.corrupted_df["flow_duration"].iloc[idx] / df["flow_duration"].iloc[idx]
    rate_ratio = res.corrupted_df["flow_byts_s"].iloc[idx] / df["flow_byts_s"].iloc[idx]
    # duration * c => rate / c => product == 1.0
    assert np.allclose(dur_ratio * rate_ratio, 1.0, rtol=1e-5)


def test_e5_schema_swap_and_multi_arity():
    df = _make_sample_flows(80)
    res_single = run_injection(df, InjectionSpec("E5", 0.10, "high", "physically_consistent", "single", seed=2026))
    assert res_single.realized_count == 8
    assert len(res_single.root_cause_features) >= 2

    res_multi = run_injection(df, InjectionSpec("E4", 0.10, "medium", "raw", "multi", seed=2026))
    assert res_multi.realized_count == 8
    assert len(res_multi.root_cause_features) >= 2


def test_karar1_reliability_guard_excludes_needs_review_and_b_error_rows():
    df = _make_sample_flows(20)
    # Mark first 15 rows as needs_review on flow_duration -> only 5 eligible rows remain
    cell_status = {
        (f"pair_{i:04d}", "flow_duration"): ("needs_review" if i < 15 else "clean_verified")
        for i in range(20)
    }
    masks = FeatureReliabilityMasks(
        non_verifiable_features=frozenset(),
        verified_pair_ids=frozenset(df["weekly_pair_id"]),
        cell_status=cell_status,
    )
    # Ask for 50% (10 rows) when only 5 are eligible -> must NOT hide shortfall
    res = run_injection(
        df,
        InjectionSpec("E4", 0.50, "medium", "raw", "single", seed=42),
        reliability_masks=masks,
    )
    assert res.eligible_pool_insufficient is True
    assert res.eligible_pool_size == 5
    assert res.realized_count == 5
    assert all(int(pid.split("_")[1]) >= 15 for pid in res.affected_flow_ids)
