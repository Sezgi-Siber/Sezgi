from pathlib import Path

import pandas as pd

from sezgi.ip1.contract import load_contract
from sezgi.ip1.extract import (
    ExtractorProvenance,
    check_distrinet_consistency,
    report_unb_comparison,
    write_provenance,
)


def _base_frame(n: int = 100) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "src_ip": ["10.0.0.1"] * n,
            "src_port": list(range(1000, 1000 + n)),
            "dst_ip": ["10.0.0.2"] * n,
            "dst_port": [80] * n,
            "protocol": [6] * n,
            "start_epoch_us": [1_500_000_000_000_000 + 1_000_000 * i for i in range(n)],
            "flow_duration": [500.0] * n,
            "tot_fwd_pkts": [5.0] * n,
        }
    )


def test_distrinet_consistency_gate_passes_and_fails_at_spec_thresholds() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    b_df = _base_frame(100)
    d_ok = b_df.copy()

    res_ok = check_distrinet_consistency(
        b_df,
        d_ok,
        contract,
        max_row_diff=0.01,
        min_feature_agree=0.99,
        features=["flow_duration", "tot_fwd_pkts"],
    )
    assert res_ok["passed"] is True
    assert res_ok["blocking"] is True
    assert res_ok["row_diff_ratio"] == 0.0
    assert res_ok["feature_agree_rate"] == 1.0

    # Dropping 2/100 rows gives 2% > 1% max_row_diff -> blocking fail.
    res_row_fail = check_distrinet_consistency(
        b_df,
        d_ok.iloc[:-2],
        contract,
        max_row_diff=0.01,
        min_feature_agree=0.99,
        features=["flow_duration", "tot_fwd_pkts"],
    )
    assert res_row_fail["passed"] is False

    # Corrupting 2/100 flows' features gives 98% < 99% -> blocking fail.
    d_feat_bad = d_ok.copy()
    d_feat_bad.loc[[0, 1], "tot_fwd_pkts"] = 999.0
    res_feat_fail = check_distrinet_consistency(
        b_df,
        d_feat_bad,
        contract,
        max_row_diff=0.01,
        min_feature_agree=0.99,
        features=["flow_duration", "tot_fwd_pkts"],
    )
    assert res_feat_fail["passed"] is False
    assert res_feat_fail["feature_agree_rate"] == 0.98


def test_unb_comparison_is_non_blocking_report() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    a_df = _base_frame(5)
    unb_df = _base_frame(4)
    unb_df.loc[0, "tot_fwd_pkts"] = 99.0
    rep = report_unb_comparison(a_df, unb_df, contract, features=["tot_fwd_pkts"])
    assert rep["blocking"] is False
    assert rep["row_count_a"] == 5
    assert rep["row_count_unb"] == 4
    assert "feature_agree_rate" in rep


def test_write_provenance_records_hashes_and_commits(tmp_path: Path) -> None:
    out = tmp_path / "extractor_provenance.json"
    record = ExtractorProvenance(
        extractor_name="extractor_a",
        repo_url="https://github.com/ahlashkari/CICFlowMeter.git",
        commit_sha="9d91f721cc3ef588f0d82ec0f19970660904812b",
        docker_image_id="sha256:deadbeef",
        java_version="openjdk version 1.8.0_412",
        patch_hashes={"apply_output_patches.py": "a" * 64},
        jar_sha256="b" * 64,
        flow_timeout_s=120,
        activity_timeout_s=5,
        output_csv_sha256="c" * 64,
    )
    write_provenance(out, [record])
    text = out.read_text(encoding="utf-8")
    assert "9d91f721cc3ef588f0d82ec0f19970660904812b" in text
    assert "apply_output_patches.py" in text


def test_distrinet_consistency_aligns_reused_five_tuple_without_start_epoch_us_on_right() -> None:
    # Review Issue #5: DistriNet CSV has timestamp_str (no start_epoch_us) and rows in flush order
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    b_df = pd.DataFrame(
        {
            "src_ip": ["10.0.0.1", "10.0.0.1"],
            "src_port": [5000, 5000],
            "dst_ip": ["10.0.0.2", "10.0.0.2"],
            "dst_port": [80, 80],
            "protocol": [6, 6],
            "timestamp_str": ["05/07/2017 10:45:00 AM", "05/07/2017 10:46:00 AM"],
            "start_epoch_us": [1_499_262_300_000_000, 1_499_262_360_000_000],
            "tot_fwd_pkts": [10.0, 25.0],
        }
    )
    # DistriNet CSV flushed later flow first (reversed row order) and has NO start_epoch_us column
    distrinet_df = pd.DataFrame(
        {
            "src_ip": ["10.0.0.1", "10.0.0.1"],
            "src_port": [5000, 5000],
            "dst_ip": ["10.0.0.2", "10.0.0.2"],
            "dst_port": [80, 80],
            "protocol": [6, 6],
            "timestamp_str": ["05/07/2017 10:46:00 AM", "05/07/2017 10:45:00 AM"],
            "tot_fwd_pkts": [25.0, 10.0],
        }
    )
    res = check_distrinet_consistency(
        b_df, distrinet_df, contract, max_row_diff=0.01, min_feature_agree=0.99, features=["tot_fwd_pkts"]
    )
    assert res["passed"] is True
    assert res["feature_agree_rate"] == 1.0


def test_distrinet_consistency_reports_per_feature_min_unmatched_and_nonfinite() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    b_df = _base_frame(100)
    d_df = _base_frame(100).iloc[:-1].copy()
    # Add an extra 5-tuple row present only in DistriNet and non-finite values on aligned rows.
    b_df.loc[0, "flow_duration"] = float("inf")
    d_df.loc[0, "flow_duration"] = float("inf")
    b_df.loc[1, "tot_fwd_pkts"] = float("nan")
    d_df.loc[1, "tot_fwd_pkts"] = float("nan")

    res = check_distrinet_consistency(
        b_df,
        d_df,
        contract,
        max_row_diff=0.01,
        min_feature_agree=0.99,
        features=["flow_duration", "tot_fwd_pkts"],
    )
    assert res["passed"] is True
    assert res["min_per_feature_agree"] == 1.0
    assert res["joint_feature_agree_rate"] == 1.0
    assert res["unmatched_analysis"]["unmatched_b_count"] == 1
    assert res["unmatched_analysis"]["unmatched_b_reasons"]["five_tuple_absent_in_distrinet"] == 1
    assert res["nonfinite_summary"]["both_pos_inf"] == 1
    assert res["nonfinite_summary"]["both_nan"] == 1
    assert res["nonfinite_summary"]["nonfinite_mismatch_count"] == 0
