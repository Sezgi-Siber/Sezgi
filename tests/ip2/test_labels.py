"""Unit tests for explicit 25-to-9 label contract mapping and P1/P2/P3 policies."""

from pathlib import Path

import pandas as pd
import pytest

from sezgi.ip2.labels import (
    LabelContract,
    apply_label_contract,
    load_label_contract,
)

CONTRACT_PATH = Path("contracts/label_contract.yaml")


def test_load_label_contract_covers_all_25_labels_and_9_families():
    contract = load_label_contract(CONTRACT_PATH)
    assert isinstance(contract, LabelContract)
    assert contract.fail_on_unmapped is True
    assert contract.active_policy_default == "P1"
    assert len(contract.raw_label_mappings) == 25
    assert len(contract.canonical_attack_families) == 9
    assert "Heartbleed" in contract.zero_test_support_classes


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
