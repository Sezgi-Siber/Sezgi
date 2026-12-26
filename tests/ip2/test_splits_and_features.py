"""Unit tests for feature allowlists, leakage guards, val_select/val_calib split, and Karar 1 masks."""

from pathlib import Path

import pandas as pd
import pytest

from sezgi.ip2.features import (
    assert_no_forbidden_columns,
    build_feature_allowlist_spec,
    build_feature_reliability_masks,
    get_feature_allowlist,
    get_verifiability_sets,
)
from sezgi.ip2.splits import partition_val_split, summarize_four_way_splits

FEATURE_CONTRACT = Path("contracts/feature_contract.yaml")


def test_without_ports_and_with_ports_allowlist_counts_and_spec():
    wo = get_feature_allowlist(FEATURE_CONTRACT, "without_ports")
    wp = get_feature_allowlist(FEATURE_CONTRACT, "with_ports")
    assert len(wo) == 77
    assert len(wp) == 79
    assert "protocol" in wo
    assert "src_port" not in wo and "dst_port" not in wo
    assert "src_port" in wp and "dst_port" in wp

    verifiable, non_verifiable = get_verifiability_sets(FEATURE_CONTRACT)
    assert len(verifiable) == 66
    assert len(non_verifiable) == 10

    spec_df = build_feature_allowlist_spec(FEATURE_CONTRACT)
    assert len(spec_df) == 79
    assert int(spec_df["in_without_ports"].sum()) == 77
    assert int(spec_df["in_with_ports"].sum()) == 79


@pytest.mark.parametrize(
    "bad_col",
    [
        "flow_id",
        "src_ip",
        "dst_ip",
        "timestamp_str",
        "start_epoch_us",
        "verification_status",
        "b_has_error",
        "has_needs_review",
        "s3_verified",
        "is_injected_row",
        "label_binary",
        "label_multiclass",
        "label_wtmc2021",
        "label_cns2022",
        "label_source",
        "label_disagreement",
        "label_match_status",
        "attack_context_original",
        "behavior_type",
    ],
)
def test_forbidden_columns_raise_value_error(bad_col: str):
    with pytest.raises(ValueError, match=bad_col):
        assert_no_forbidden_columns(["flow_duration", bad_col])


def test_partition_val_split_is_group_disjoint_and_chronological():
    rows = []
    # 2 days, 10 chronological session groups each, 2 flows per group
    pid = 0
    for day in ["thursday", "friday"]:
        for g in range(10):
            for k in range(2):
                rows.append(
                    {
                        "weekly_pair_id": f"p_{pid}",
                        "weekly_group_id": f"{day}_g{g}",
                        "day": day,
                        "start_epoch_us": g * 1_000_000 + k * 100,
                        "weekly_split": "val",
                    }
                )
                pid += 1
    val_df = pd.DataFrame(rows)
    part = partition_val_split(val_df, select_ratio=0.5)

    assert len(part) == len(val_df)
    sel_groups = set(part.loc[part["val_subsplit"] == "val_select", "weekly_group_id"])
    cal_groups = set(part.loc[part["val_subsplit"] == "val_calib", "weekly_group_id"])
    assert len(sel_groups & cal_groups) == 0
    assert len(sel_groups) == 10 and len(cal_groups) == 10

    # Chronological check within each day
    merged = val_df.merge(part[["weekly_pair_id", "val_subsplit"]], on="weekly_pair_id")
    for day, gdf in merged.groupby("day"):
        max_sel = gdf.loc[gdf["val_subsplit"] == "val_select", "start_epoch_us"].max()
        min_cal = gdf.loc[gdf["val_subsplit"] == "val_calib", "start_epoch_us"].min()
        assert max_sel < min_cal


def test_reliability_masks_follow_karar1_rules():
    dataset_df = pd.DataFrame(
        {
            "weekly_pair_id": ["p0", "p1", "p2", "p3"],
            "weekly_split": ["train", "val", "test", "test"],
            "s3_verified": [True, True, True, False],
        }
    )
    verified_errors_df = pd.DataFrame(
        {
            "weekly_pair_id": ["p0", "p0", "p1", "p2"],
            "extractor": ["extractor_b", "extractor_b", "extractor_b", "extractor_b"],
            "feature": ["flow_duration", "init_bwd_win_byts", "flow_duration", "flow_duration"],
            "adjudication": ["both_correct", "b_error", "a_error", "both_error_agree"],
            "is_error": [False, True, False, False],
            "needs_review": [False, False, False, True],
        }
    )
    masks = build_feature_reliability_masks(dataset_df, verified_errors_df, FEATURE_CONTRACT)
    # p0 flow_duration -> both_correct => clean_verified
    assert masks.status_of("p0", "flow_duration") == "clean_verified"
    # p0 init_bwd_win_byts -> b_error => natural_b_error (NOT clean)
    assert masks.status_of("p0", "init_bwd_win_byts") == "natural_b_error"
    # p1 flow_duration -> a_error with B verified clean => clean_verified
    assert masks.status_of("p1", "flow_duration") == "clean_verified"
    # p2 flow_duration -> both_error_agree => needs_review (NOT clean, NOT error)
    assert masks.status_of("p2", "flow_duration") == "needs_review"
    # p3 unverified => unverified (NOT clean_verified)
    assert masks.status_of("p3", "flow_duration") == "unverified"
    # non-verifiable bulk feature => always non_verifiable
    assert masks.status_of("p0", "fwd_byts_b_avg") == "non_verifiable"
    assert masks.is_clean_reference("p0", "flow_duration") is True
    assert masks.is_clean_reference("p0", "init_bwd_win_byts") is False
    assert masks.is_clean_reference("p2", "flow_duration") is False
    assert masks.is_clean_reference("p3", "flow_duration") is False
    assert masks.is_clean_reference("p0", "fwd_byts_b_avg") is False


def test_summarize_four_way_splits_reports_missing_classes():
    df = pd.DataFrame(
        {
            "weekly_pair_id": ["p0", "p1", "p2", "p3"],
            "weekly_group_id": ["g0", "g1", "g2", "g3"],
            "four_way_split": ["train", "val_select", "val_calib", "test"],
            "label_multiclass": ["Heartbleed", "Benign", "Benign", "Benign"],
        }
    )
    summary = summarize_four_way_splits(df, class_names=("Benign", "Heartbleed"))
    hb_test = summary[(summary["four_way_split"] == "test") & (summary["label_multiclass"] == "Heartbleed")]
    assert int(hb_test["flow_count"].iloc[0]) == 0
    assert bool(hb_test["zero_support"].iloc[0]) is True
