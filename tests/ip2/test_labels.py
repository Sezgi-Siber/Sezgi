"""Unit tests for explicit 25-to-9 label contract mapping and P1/P2/P3 policies."""

from pathlib import Path

import pandas as pd
import pytest

from sezgi.ip2.labels import (
    LabelContract,
    apply_label_contract,
    attach_cns2022_labels,
    compare_wtmc2021_vs_cns2022_labels,
    load_label_contract,
)

CONTRACT_PATH = Path("contracts/label_contract.yaml")


def test_load_label_contract_covers_all_25_labels_and_9_families():
    contract = load_label_contract(CONTRACT_PATH)
    assert isinstance(contract, LabelContract)
    assert contract.fail_on_unmapped is True
    assert contract.active_policy_default in {"P1", "P1-WTMC2021"}
    assert len(contract.raw_label_mappings) == 25
    assert len(contract.cns2022_label_mappings) == 27
    assert len(contract.canonical_attack_families) == 9
    assert "Heartbleed" in contract.zero_test_support_classes
    assert "P1-WTMC2021" in contract.policies
    assert "P1-CNS2022" in contract.policies


def test_p1_maps_attempted_to_benign_while_preserving_original_and_family():
    contract = load_label_contract(CONTRACT_PATH)
    df = pd.DataFrame(
        {
            "label_multiclass": [
                "Benign",
                "DoS Hulk",
                "DoS Hulk - Attempted",
                "FTP-Patator - Attempted",
                "Web Attack - Sql Injection",
                "Heartbleed",
            ]
        }
    )
    out = apply_label_contract(df, contract, policy="P1")
    assert list(out["label_original"]) == list(df["label_multiclass"])
    assert list(out["attack_family"]) == [
        "Benign",
        "DoS",
        "DoS",
        "BruteForce/Patator",
        "WebAttack",
        "Heartbleed",
    ]
    assert list(out["is_attempted"]) == [False, False, True, True, False, False]
    # Under P1, Attempted flows become Benign in both binary and multiclass targets
    assert list(out["label_binary"]) == [
        "Benign",
        "Attack",
        "Benign",
        "Benign",
        "Attack",
        "Attack",
    ]
    assert list(out["label_multiclass"]) == [
        "Benign",
        "DoS",
        "Benign",
        "Benign",
        "WebAttack",
        "Heartbleed",
    ]


def test_p2_maps_attempted_to_attack_family_and_p3_excludes_attempted():
    contract = load_label_contract(CONTRACT_PATH)
    df = pd.DataFrame(
        {
            "label_multiclass": [
                "Benign",
                "Bot - Attempted",
                "SSH-Patator",
            ]
        }
    )
    out_p2 = apply_label_contract(df, contract, policy="P2")
    assert list(out_p2["label_binary"]) == ["Benign", "Attack", "Attack"]
    assert list(out_p2["label_multiclass"]) == ["Benign", "Bot", "BruteForce/Patator"]

    out_p3 = apply_label_contract(df, contract, policy="P3")
    assert len(out_p3) == 2
    assert list(out_p3["label_original"]) == ["Benign", "SSH-Patator"]
    assert list(out_p3["label_multiclass"]) == ["Benign", "BruteForce/Patator"]


def test_unmapped_label_raises_value_error_with_zero_silent_defaults():
    contract = load_label_contract(CONTRACT_PATH)
    df = pd.DataFrame({"label_multiclass": ["Benign", "UnknownAttack_XYZ"]})
    with pytest.raises(ValueError, match="UnknownAttack_XYZ"):
        apply_label_contract(df, contract, policy="P1")


def test_invalid_policy_raises_value_error():
    contract = load_label_contract(CONTRACT_PATH)
    df = pd.DataFrame({"label_multiclass": ["Benign"]})
    with pytest.raises(ValueError, match="P99"):
        apply_label_contract(df, contract, policy="P99")


def test_p1_cns2022_exact_timestamp_matching_preserves_metadata_and_excludes_unmatched_or_ambiguous():
    contract = load_label_contract(CONTRACT_PATH)
    ip1_df = pd.DataFrame(
        {
            "day": ["thursday", "wednesday", "friday", "friday", "monday"],
            "flow_id": ["f1", "f2", "f3", "f4", "f5"],
            "start_epoch_us": [1000, 2000, 3000, 4000, 5000],
            "weekly_split": ["val", "train", "test", "test", "train"],
            "label_multiclass": ["Benign", "DoS slowloris", "Benign", "Benign", "Benign"],
        }
    )
    cns_df = pd.DataFrame(
        {
            "day": ["thursday", "wednesday", "friday", "friday", "friday", "friday"],
            "flow_id": ["f1", "f2", "f3", "f3", "f4", "f4"],
            "start_epoch_us": [1000, 2000, 3000, 3000, 4000, 4000],
            "cns_label_original": [
                "Infiltration - Portscan",
                "DoS Slowloris - Attempted",
                "BENIGN",
                "BENIGN",
                "BENIGN",
                "Portscan",
            ],
            "cns_attempted_category": [-1, 5, -1, -1, -1, -1],
        }
    )

    attached = attach_cns2022_labels(ip1_df, cns_df, contract)
    assert list(attached["label_match_status"]) == [
        "matched_exact",
        "matched_exact",
        "matched_multi_consistent",
        "ambiguous_conflict",
        "unmatched_no_cns",
    ]
    assert pd.isna(attached.loc[3, "label_cns2022"])
    assert pd.isna(attached.loc[4, "label_cns2022"])
    assert bool(attached.loc[0, "label_disagreement"]) is True
    assert bool(attached.loc[1, "label_disagreement"]) is True
    assert bool(attached.loc[2, "label_disagreement"]) is False

    out = apply_label_contract(ip1_df, contract, policy="P1-CNS2022", cns_df=cns_df)
    # f4 (ambiguous) and f5 (unmatched) must be excluded with zero silent default
    assert len(out) == 3
    assert list(out["flow_id"]) == ["f1", "f2", "f3"]
    assert list(out["label_source"].unique()) == ["distrinet_cns2022_exact"]
    # f1: Infiltration - Portscan -> PortScan family & behavior, Infiltration original context
    f1 = out.loc[out["flow_id"] == "f1"].iloc[0]
    assert f1["attack_family"] == "PortScan"
    assert f1["attack_context_original"] == "Infiltration"
    assert f1["behavior_type"] == "PortScan"
    assert f1["label_binary"] == "Attack"
    assert f1["label_multiclass"] == "PortScan"
    assert f1["label_wtmc2021"] == "Benign"
    assert f1["label_cns2022"] == "Infiltration - Portscan"
    # f2: DoS Slowloris - Attempted -> Benign under P1-CNS2022
    f2 = out.loc[out["flow_id"] == "f2"].iloc[0]
    assert bool(f2["is_attempted"]) is True
    assert f2["label_binary"] == "Benign"
    assert f2["label_multiclass"] == "Benign"

    audit_df, summary = compare_wtmc2021_vs_cns2022_labels(ip1_df, cns_df, contract)
    assert summary["matched_exact_rows"] == 2
    assert summary["matched_multi_consistent_rows"] == 1
    assert summary["ambiguous_conflict_rows"] == 1
    assert summary["unmatched_no_cns_rows"] == 1
    assert summary["matched_p1_disagreement_count"] == 2
    assert len(audit_df) >= 2


def test_p1_cns2022_without_cns_df_raises_value_error():
    contract = load_label_contract(CONTRACT_PATH)
    df = pd.DataFrame({"label_multiclass": ["Benign"]})
    with pytest.raises(ValueError, match="silent fallback"):
        apply_label_contract(df, contract, policy="P1-CNS2022")


def test_unmapped_cns2022_label_raises_value_error():
    contract = load_label_contract(CONTRACT_PATH)
    ip1_df = pd.DataFrame(
        {"day": ["monday"], "flow_id": ["f1"], "start_epoch_us": [100], "label_multiclass": ["Benign"]}
    )
    cns_df = pd.DataFrame(
        {
            "day": ["monday"],
            "flow_id": ["f1"],
            "start_epoch_us": [100],
            "cns_label_original": ["Unknown_CNS_Attack"],
            "cns_attempted_category": [-1],
        }
    )
    with pytest.raises(ValueError, match="Unknown_CNS_Attack"):
        attach_cns2022_labels(ip1_df, cns_df, contract)
