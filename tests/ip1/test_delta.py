import math
from pathlib import Path

import numpy as np
import pandas as pd

from sezgi.ip1.contract import load_contract
from sezgi.ip1.delta import compute_deltas


def test_equation_1_and_nonfinite_and_sentinel_values_tracked_as_status() -> None:
    # Review Focus #3: Equation (1), NaN/Inf E3 artifacts, and -1 sentinel values
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    pairs = pd.DataFrame(
        {
            "pair_id": ["p1", "p2", "p3"],
            "flow_uid_a": ["a1", "a2", "a3"],
            "flow_uid_b": ["b1", "b2", "b3"],
        }
    )
    df_a = pd.DataFrame(
        {
            "flow_uid": ["a1", "a2", "a3"],
            "tot_fwd_pkts": [10.0, 5.0, 5.0],
            "flow_byts_s": [100.0, np.inf, np.nan],
            "init_fwd_win_byts": [8192.0, -1.0, -1.0],
        }
    )
    df_b = pd.DataFrame(
        {
            "flow_uid": ["b1", "b2", "b3"],
            "tot_fwd_pkts": [8.0, 5.0, 5.0],
            "flow_byts_s": [100.0, 50.0, np.nan],
            "init_fwd_win_byts": [8192.0, 64240.0, -1.0],
        }
    )
    res = compute_deltas(
        pairs,
        df_a,
        df_b,
        contract,
        features=["tot_fwd_pkts", "flow_byts_s", "init_fwd_win_byts"],
    )
    d = res.deltas_long.set_index(["pair_id", "feature"])
    eps_pkt = contract.by_name()["tot_fwd_pkts"].epsilon

    assert math.isclose(
        float(d.loc[("p1", "tot_fwd_pkts"), "delta"]),
        abs(10.0 - 8.0) / (8.0 + eps_pkt),
        rel_tol=1e-9,
    )
    assert bool(d.loc[("p1", "tot_fwd_pkts"), "exceeds_tolerance"]) is True
    assert d.loc[("p2", "flow_byts_s"), "status"] == "inf_a"
    assert pd.isna(d.loc[("p2", "flow_byts_s"), "delta"])
    assert bool(d.loc[("p2", "flow_byts_s"), "exceeds_tolerance"]) is True

    assert d.loc[("p3", "flow_byts_s"), "status"] == "both_nonfinite"
    assert d.loc[("p2", "init_fwd_win_byts"), "status"] == "sentinel_mismatch"
    assert bool(d.loc[("p2", "init_fwd_win_byts"), "exceeds_tolerance"]) is True
    assert d.loc[("p3", "init_fwd_win_byts"), "status"] == "ok"
    assert bool(d.loc[("p3", "init_fwd_win_byts"), "exceeds_tolerance"]) is False

    pf = res.pair_flags.set_index("pair_id")
    assert bool(pf.loc["p1", "has_delta_exceed"]) is True
    assert bool(pf.loc["p2", "has_e3_nonfinite"]) is True
    assert bool(pf.loc["p3", "has_e3_nonfinite"]) is True
    assert set(res.feature_summary["feature"]) == {
        "tot_fwd_pkts",
        "flow_byts_s",
        "init_fwd_win_byts",
    }


def test_write_deltas_parquet_streams_per_feature_matching_in_memory(tmp_path: Path) -> None:
    # Review Issue #4: streaming Parquet writer avoids OOM while matching compute_deltas output
    from sezgi.ip1.delta import write_deltas_parquet

    contract = load_contract(Path("contracts/feature_contract.yaml"))
    pairs = pd.DataFrame(
        {"pair_id": ["p1", "p2"], "flow_uid_a": ["a1", "a2"], "flow_uid_b": ["b1", "b2"]}
    )
    df_a = pd.DataFrame({"flow_uid": ["a1", "a2"], "tot_fwd_pkts": [10.0, 5.0], "flow_byts_s": [100.0, np.inf]})
    df_b = pd.DataFrame({"flow_uid": ["b1", "b2"], "tot_fwd_pkts": [8.0, 5.0], "flow_byts_s": [100.0, 50.0]})
    out_pq = tmp_path / "deltas.parquet"
    pair_flags, summary = write_deltas_parquet(
        pairs, df_a, df_b, contract, out_pq, features=["tot_fwd_pkts", "flow_byts_s"]
    )
    loaded = pd.read_parquet(out_pq)
    assert len(loaded) == 4
    assert bool(pair_flags.set_index("pair_id").loc["p2", "has_e3_nonfinite"]) is True
    assert set(summary["feature"]) == {"tot_fwd_pkts", "flow_byts_s"}
