import pandas as pd

from sezgi.ip1.match import match_flows


def _flow(
    uid: str,
    sip: str,
    sp: int,
    dip: str,
    dp: int,
    proto: int,
    start_s: float,
    end_s: float,
) -> dict[str, object]:
    return {
        "flow_uid": uid,
        "src_ip": sip,
        "src_port": sp,
        "dst_ip": dip,
        "dst_port": dp,
        "protocol": proto,
        "start_epoch_us": int(round(start_s * 1_000_000)),
        "end_epoch_us": int(round(end_s * 1_000_000)),
    }


def test_exact_match_direction_flip_and_tcp_appendix_classification() -> None:
    df_b = pd.DataFrame(
        [
            _flow("b1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.0, 110.0),
            _flow("b2", "10.0.0.3", 6000, "10.0.0.4", 443, 6, 200.0, 205.0),
        ]
    )
    df_a = pd.DataFrame(
        [
            _flow("a1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.2, 105.0),
            _flow("a1_app", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 106.0, 109.5),
            _flow("a2_flip", "10.0.0.4", 443, "10.0.0.3", 6000, 6, 200.1, 205.0),
        ]
    )
    res = match_flows(df_a, df_b, match_window_s=1.0)
    assert res.report["match_rate_b"] == 1.0
    assert abs(res.report["match_rate_a"] - (2.0 / 3.0)) < 1e-9
    assert res.report["passes_s2"] is True
    assert res.report["cardinality"]["one_to_one"] == 1
    assert res.report["cardinality"]["one_b_to_many_a"] == 1
    assert res.report["cardinality"]["many_b_to_one_a"] == 0
    assert res.report["cardinality"]["unmatched_a_only"] == 0
    assert res.report["cardinality"]["unmatched_b_only"] == 0
    assert len(res.matched_pairs) == 2

    flip_row = res.matched_pairs.set_index("flow_uid_b").loc["b2"]
    assert bool(flip_row["direction_flip"]) is True
    assert len(res.unmatched_a) == 1
    assert res.unmatched_a.iloc[0]["unmatched_reason"] == "tcp_appendix"
    assert res.unmatched_a.iloc[0]["parent_flow_uid_b"] == "b1"
    assert len(res.unmatched_b) == 0


def test_reused_five_tuple_greedy_one_to_one_nearest_time() -> None:
    # Review Focus #4: reused 5-tuple must match 1:1 to nearest start_epoch_us within ±1s
    df_b = pd.DataFrame(
        [
            _flow("b1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.0, 101.0),
            _flow("b2", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.8, 102.0),
            _flow("b_lonely", "10.0.0.9", 7000, "10.0.0.8", 53, 17, 300.0, 301.0),
        ]
    )
    df_a = pd.DataFrame(
        [
            _flow("a1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.75, 101.9),
            _flow("a2", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.05, 101.0),
            _flow("a_far", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 500.0, 501.0),
        ]
    )
    res = match_flows(df_a, df_b, match_window_s=1.0)
    pairs = dict(zip(res.matched_pairs["flow_uid_b"], res.matched_pairs["flow_uid_a"]))
    assert pairs == {"b1": "a2", "b2": "a1"}
    assert len(res.unmatched_a) == 1
    assert res.unmatched_a.iloc[0]["unmatched_reason"] == "time_out_of_window"
    assert len(res.unmatched_b) == 1
    assert res.unmatched_b.iloc[0]["unmatched_reason"] == "no_candidate"
    assert res.report["passes_s2"] is False
