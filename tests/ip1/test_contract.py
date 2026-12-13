from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip1.contract import load_contract, map_and_validate_frame


def test_contract_forbids_identifiers_as_features() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    features = set(contract.feature_names())
    forbidden = {
        "flow_id",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "timestamp_str",
        "start_epoch_us",
        "end_epoch_us",
        "raw_label",
    }
    assert features.isdisjoint(forbidden)
    assert len(contract.feature_names()) == 76
    assert len(contract.verifiable_feature_names()) >= 50


def test_unmapped_column_raises_schema_error() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    df = pd.DataFrame({"Unknown Surprise Col": [1]})
    with pytest.raises(ValueError, match="Unmapped columns"):
        map_and_validate_frame(df, contract, source_key="extractor_b")


def test_duplicate_and_whitespace_columns_handled_explicitly() -> None:
    # Review Focus #1: whitespace-padded headers and duplicate column collisions
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    sample_cols = {}
    for spec in contract.features:
        if "extractor_a" not in spec.source_columns:
            continue
        col = spec.source_columns["extractor_a"]
        sample_cols[f" {col} "] = ["sample"] if spec.dtype == "string" else [1]
    df = pd.DataFrame(sample_cols)
    mapped = map_and_validate_frame(df, contract, source_key="extractor_a")
    assert "flow_duration" in mapped.columns
    assert "start_epoch_us" in mapped.columns

    # Duplicate collision must raise instead of silently overwriting
    df_dup = pd.concat([df, df.iloc[:, [0]]], axis=1)
    with pytest.raises(ValueError, match="Duplicate"):
        map_and_validate_frame(df_dup, contract, source_key="extractor_a")


def test_unb_ignored_duplicate_dropped_and_nonfinite_preserved() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    sample_cols = {}
    for spec in contract.features:
        if "unb_csv" not in spec.source_columns:
            continue
        col = spec.source_columns["unb_csv"]
        if spec.name == "flow_byts_s":
            sample_cols[col] = ["Infinity"]
        elif spec.name == "flow_pkts_s":
            sample_cols[col] = ["NaN"]
        elif spec.dtype == "string":
            sample_cols[col] = ["val"]
        else:
            sample_cols[col] = [10]
    sample_cols[" Fwd Header Length.1 "] = [10]
    df = pd.DataFrame(sample_cols)
    mapped = map_and_validate_frame(df, contract, source_key="unb_csv")
    assert "Fwd Header Length.1" not in mapped.columns
    assert np.isinf(mapped.loc[0, "flow_byts_s"])
    assert pd.isna(mapped.loc[0, "flow_pkts_s"])


def test_distrinet_csv_ignores_published_id_and_attempted_category_columns() -> None:
    # Published DistriNet improved CSV includes metadata and CNS 2022 non-canonical extra columns.
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    cns_extra = [
        "Fwd RST Flags",
        "Bwd RST Flags",
        "ICMP Code",
        "ICMP Type",
        "Total TCP Flow Time",
    ]
    # Condition 5: non-canonical extra features must NOT be classified as duplicate columns.
    dup_cols = set(contract.ignored_duplicate_columns.get("distrinet_csv", []))
    extra_cols = set(contract.non_canonical_extra_columns.get("distrinet_csv", []))
    for col in cns_extra:
        assert col not in dup_cols
        assert col in extra_cols

    sample_cols = {}
    for spec in contract.features:
        if "distrinet_csv" not in spec.source_columns:
            continue
        col = spec.source_columns["distrinet_csv"]
        sample_cols[col] = ["val"] if spec.dtype == "string" else [1]
    sample_cols["id"] = [42]
    sample_cols["Attempted Category"] = [-1]
    for col in cns_extra:
        sample_cols[col] = [0]
    mapped = map_and_validate_frame(pd.DataFrame(sample_cols), contract, source_key="distrinet_csv")
    assert "id" not in mapped.columns
    assert "Attempted Category" not in mapped.columns
    for col in cns_extra:
        assert col not in mapped.columns
    assert "flow_duration" in mapped.columns
    assert len(contract.feature_names()) == 76
