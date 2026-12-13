import pandas as pd
import pytest

from sezgi.ip1.split import create_split_manifest, verify_no_group_leakage


def test_distant_same_five_tuple_sessions_stay_separate_while_contiguous_merge() -> None:
    # Review Focus #4: contiguous/overlapping flows merge; hours-apart sessions stay separate
    rows_b = []
    for i in range(10):
        t0 = 1_000 + i * 3600  # 1 hour apart -> 10 separate sessions on same 5-tuple
        rows_b.append(
            {
                "flow_uid": f"b{i}",
                "src_ip": "10.0.0.1",
                "src_port": 5000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": t0 * 1_000_000,
                "end_epoch_us": (t0 + 10) * 1_000_000,
                "label_multiclass": "Benign",
            }
        )
    # Contiguous continuation 2s after b0 (within 5s session_gap_s) -> must join b0's group
    rows_b.append(
        {
            "flow_uid": "b0_cont",
            "src_ip": "10.0.0.1",
            "src_port": 5000,
            "dst_ip": "10.0.0.2",
            "dst_port": 80,
            "protocol": 6,
            "start_epoch_us": 1_012 * 1_000_000,
            "end_epoch_us": 1_020 * 1_000_000,
            "label_multiclass": "Benign",
        }
    )
    df_b = pd.DataFrame(rows_b)
    matched = pd.DataFrame({"pair_id": ["p0"], "flow_uid_a": ["a0"], "flow_uid_b": ["b0"]})
    unmatched_a = pd.DataFrame(
        {
            "flow_uid": ["a0_app"],
            "src_ip": ["10.0.0.1"],
            "src_port": [5000],
            "dst_ip": ["10.0.0.2"],
            "dst_port": [80],
            "protocol": [6],
            "start_epoch_us": [1_005 * 1_000_000],
            "end_epoch_us": [1_009 * 1_000_000],
            "unmatched_reason": ["tcp_appendix"],
            "parent_flow_uid_b": ["b0"],
        }
    )

    manifest_df, meta = create_split_manifest(
        df_b,
        matched,
        unmatched_a,
        split_ratios=(0.60, 0.20, 0.20),
        session_gap_s=5.0,
        random_seed=42,
        input_hashes={"b": "abc"},
    )
    verify_no_group_leakage(manifest_df)

    idx = manifest_df.set_index("flow_uid")
    assert (
        idx.loc["b0", "group_id"]
        == idx.loc["b0_cont", "group_id"]
        == idx.loc["a0", "group_id"]
        == idx.loc["a0_app", "group_id"]
    )
    assert idx.loc["b0", "group_id"] != idx.loc["b5", "group_id"]

    # Temporal order preserved within Benign: train max < val min, val max < test min
    b_only = manifest_df[manifest_df["extractor"] == "extractor_b"].merge(
        df_b[["flow_uid", "start_epoch_us"]], on="flow_uid"
    )
    assert (
        b_only[b_only["split"] == "train"]["start_epoch_us"].max()
        < b_only[b_only["split"] == "val"]["start_epoch_us"].min()
    )
    assert (
        b_only[b_only["split"] == "val"]["start_epoch_us"].max()
        < b_only[b_only["split"] == "test"]["start_epoch_us"].min()
    )
    assert meta["multi_label_groups"] == 0


def test_verify_no_group_leakage_catches_cross_split_group() -> None:
    leaked = pd.DataFrame(
        [
            {"flow_uid": "b1", "extractor": "extractor_b", "group_id": "g1", "split": "train"},
            {"flow_uid": "a1", "extractor": "extractor_a", "group_id": "g1", "split": "test"},
        ]
    )
    with pytest.raises(AssertionError, match="leakage"):
        verify_no_group_leakage(leaked)


def test_orphan_unmatched_a_within_session_gap_merges_with_b_session_group() -> None:
    # Review Issue #9: unmatched A flow 1.5s after B flow end (within 5s session_gap_s) merges into B's group
    df_b = pd.DataFrame(
        [
            {
                "flow_uid": "b0",
                "src_ip": "10.0.0.1",
                "src_port": 5000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_000_000_000,
                "end_epoch_us": 1_010_000_000,
                "label_multiclass": "Benign",
            }
        ]
    )
    matched = pd.DataFrame(columns=["pair_id", "flow_uid_a", "flow_uid_b"])
    unmatched_a = pd.DataFrame(
        [
            {
                "flow_uid": "a_tail",
                "src_ip": "10.0.0.1",
                "src_port": 5000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_011_500_000,  # 1.5s after b0 end -> within 5s session_gap_s
                "end_epoch_us": 1_012_000_000,
                "unmatched_reason": "time_out_of_window",
                "parent_flow_uid_b": None,
            }
        ]
    )
    manifest_df, _ = create_split_manifest(
        df_b, matched, unmatched_a, split_ratios=(0.60, 0.20, 0.20), session_gap_s=5.0
    )
    idx = manifest_df.set_index("flow_uid")
    assert idx.loc["a_tail", "group_id"] == idx.loc["b0", "group_id"]
    assert idx.loc["a_tail", "split"] == idx.loc["b0", "split"]
