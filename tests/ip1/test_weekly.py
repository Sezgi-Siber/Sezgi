from pathlib import Path

import pandas as pd

from sezgi.ip1.split import create_split_manifest, verify_no_group_leakage
from sezgi.ip1.weekly import aggregate_match_reports, build_weekly_class_distribution


def _make_b_row(uid: str, sport: int, start_s: int, label: str = "DoS Hulk") -> dict[str, object]:
    return {
        "flow_uid": uid,
        "src_ip": "172.16.0.1",
        "src_port": sport,
        "dst_ip": "192.168.10.50",
        "dst_port": 80,
        "protocol": 6,
        "start_epoch_us": start_s * 1_000_000,
        "end_epoch_us": (start_s + 1) * 1_000_000,
        "label_multiclass": label,
    }


def test_create_split_manifest_isolates_pilot_seen_sessions_from_test() -> None:
    # Item 18: sessions seen during pilot development must NEVER land in final test split.
    b_rows = [_make_b_row(f"wednesday_b_{i}", 40000 + i, 1000 + i * 20) for i in range(10)]
    df_b = pd.DataFrame(b_rows)
    matched = pd.DataFrame(
        [
            {"pair_id": f"p_{i}", "flow_uid_a": f"wednesday_a_{i}", "flow_uid_b": f"wednesday_b_{i}"}
            for i in range(10)
        ]
    )
    unmatched_a = pd.DataFrame(
        columns=[
            "flow_uid",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "start_epoch_us",
            "end_epoch_us",
            "parent_flow_uid_b",
        ]
    )

    # Mark the last two chronological flows (which normally fall into test) as pilot-seen.
    pilot_seen = {"wednesday_b_8", "wednesday_b_9"}
    manifest, meta = create_split_manifest(
        df_b=df_b,
        matched_pairs=matched,
        unmatched_a=unmatched_a,
        split_ratios=(0.60, 0.20, 0.20),
        session_gap_s=5.0,
        exclude_from_test_uids=pilot_seen,
    )
    verify_no_group_leakage(manifest)
    test_uids = set(manifest[manifest["split"] == "test"]["flow_uid"])
    assert pilot_seen.isdisjoint(test_uids)
    # Matched A counterparts of pilot-seen B flows must also stay out of test (same group).
    assert {"wednesday_a_8", "wednesday_a_9"}.isdisjoint(test_uids)
    assert meta["pilot_seen_groups_relocated_from_test"] == 2
    assert meta["pilot_seen_flows_in_test"] == 0


def test_aggregate_match_reports_sums_directional_rates_and_cardinality() -> None:
    day_reports = {
        "monday": {
            "total_a": 100,
            "total_b": 80,
            "matched_pairs": 75,
            "direction_flip_count": 2,
            "match_rate_a": 0.75,
            "match_rate_b": 0.9375,
            "min_match_rate_threshold": 0.90,
            "passes_s2": True,
            "unmatched_a_count": 25,
            "unmatched_b_count": 5,
            "unmatched_a_reasons": {"tcp_appendix": 20, "split_flow": 5},
            "unmatched_b_reasons": {"split_flow": 4, "no_candidate": 1},
            "cardinality": {
                "one_to_one": 60,
                "one_b_to_many_a": 15,
                "many_b_to_one_a": 0,
                "many_to_many": 0,
                "unmatched_a_linked_fragments": 25,
                "unmatched_b_linked_fragments": 4,
                "unmatched_a_only": 0,
                "unmatched_b_only": 1,
            },
        },
        "tuesday": {
            "total_a": 200,
            "total_b": 120,
            "matched_pairs": 115,
            "direction_flip_count": 3,
            "match_rate_a": 0.575,
            "match_rate_b": 115 / 120,
            "min_match_rate_threshold": 0.90,
            "passes_s2": True,
            "unmatched_a_count": 85,
            "unmatched_b_count": 5,
            "unmatched_a_reasons": {"tcp_appendix": 80, "split_flow": 5},
            "unmatched_b_reasons": {"split_flow": 5},
            "cardinality": {
                "one_to_one": 90,
                "one_b_to_many_a": 25,
                "many_b_to_one_a": 0,
                "many_to_many": 0,
                "unmatched_a_linked_fragments": 85,
                "unmatched_b_linked_fragments": 5,
                "unmatched_a_only": 0,
                "unmatched_b_only": 0,
            },
        },
    }
    weekly = aggregate_match_reports(day_reports, min_match_rate=0.90)
    tot = weekly["weekly_total"]
    assert tot["total_a"] == 300
    assert tot["total_b"] == 200
    assert tot["matched_pairs"] == 190
    assert abs(tot["match_rate_a"] - (190 / 300)) < 1e-9
    assert abs(tot["match_rate_b"] - (190 / 200)) < 1e-9
    assert tot["passes_s2"] is True
    assert tot["cardinality"]["one_to_one"] == 150
    assert tot["cardinality"]["unmatched_a_only"] == 0
    assert tot["cardinality"]["unmatched_b_only"] == 1


def test_build_weekly_class_distribution_includes_per_day_and_all_week() -> None:
    df = pd.DataFrame(
        [
            {
                "day": "monday",
                "weekly_split": "train",
                "label_multiclass": "Benign",
                "label_binary": "Benign",
                "weekly_group_id": "grp_1",
                "pilot_inspected_session": False,
                "verification_status": "verified_clean",
            },
            {
                "day": "wednesday",
                "weekly_split": "val",
                "label_multiclass": "DoS Hulk",
                "label_binary": "Attack",
                "weekly_group_id": "grp_2",
                "pilot_inspected_session": True,
                "verification_status": "verified_needs_review",
            },
        ]
    )
    dist = build_weekly_class_distribution(df)
    assert set(dist["day"]) == {"monday", "wednesday", "ALL_WEEK"}
    all_week_hulk = dist[(dist["day"] == "ALL_WEEK") & (dist["label_multiclass"] == "DoS Hulk")].iloc[0]
    assert int(all_week_hulk["flow_count"]) == 1
    assert int(all_week_hulk["unique_sessions"]) == 1
    assert int(all_week_hulk["pilot_inspected_flows"]) == 1
    assert int(all_week_hulk["verified_needs_review_count"]) == 1
