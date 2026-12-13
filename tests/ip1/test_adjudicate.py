from pathlib import Path

import numpy as np
import pandas as pd

from sezgi.ip1.adjudicate import adjudicate_value, run_adjudication
from sezgi.ip1.contract import load_contract


def test_five_way_adjudication_and_needs_review_rules() -> None:
    spec = load_contract(Path("contracts/feature_contract.yaml")).by_name()["tot_fwd_pkts"]
    assert adjudicate_value(10.0, 10.0, 10.0, 10.0, spec)["adjudication"] == "both_correct"
    assert adjudicate_value(12.0, 10.0, 10.0, 10.0, spec)["adjudication"] == "a_error"
    assert adjudicate_value(10.0, 12.0, 10.0, 10.0, spec)["adjudication"] == "b_error"

    both_agree = adjudicate_value(12.0, 12.0, 10.0, 10.0, spec)
    assert both_agree["adjudication"] == "both_error_agree"
    assert both_agree["needs_review"] is True
    assert both_agree["usable_as_error_label"] is False

    three_way = adjudicate_value(12.0, 15.0, 10.0, 10.0, spec)
    assert three_way["adjudication"] == "three_way_disagree"
    assert three_way["needs_review"] is True
    assert three_way["usable_as_error_label"] is False


def test_adjudication_handles_nonfinite_and_sentinel_values() -> None:
    # Review Focus #3: Inf/NaN and -1 sentinel handling in adjudication
    by_name = load_contract(Path("contracts/feature_contract.yaml")).by_name()
    rate_spec = by_name["flow_byts_s"]
    res_inf = adjudicate_value(np.inf, 0.0, 0.0, 0.0, rate_spec)
    assert res_inf["adjudication"] == "a_error"
    assert res_inf["usable_as_error_label"] is True

    win_spec = by_name["init_fwd_win_byts"]
    res_sent = adjudicate_value(-1.0, 64240.0, 64240.0, 64240.0, win_spec)
    assert res_sent["adjudication"] == "a_error"


def test_run_adjudication_enforces_s3_self_check_and_review_threshold() -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    sampled_pairs = pd.DataFrame(
        [
            {"pair_id": "p1", "flow_uid_a": "a1", "flow_uid_b": "b1"},
            {"pair_id": "p2", "flow_uid_a": "a2", "flow_uid_b": "b2"},
        ]
    )
    df_a = pd.DataFrame(
        [
            {"flow_uid": "a1", "tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
            {"flow_uid": "a2", "tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
        ]
    )
    df_b = pd.DataFrame(
        [
            {"flow_uid": "b1", "tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
            {"flow_uid": "b2", "tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
        ]
    )
    ref_a = {
        "a1": {
            "features": {"tot_fwd_pkts": 10.0, "tot_bwd_pkts": 5.0},
            "self_check_passed": True,
            "boundary_ok": True,
            "boundary_violation_type": None,
        },
        "a2": {
            "features": {"tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
            "self_check_passed": False,  # fails self check -> NOT counted in S3
            "boundary_ok": True,
            "boundary_violation_type": None,
        },
    }
    ref_b = {
        "b1": {
            "features": {"tot_fwd_pkts": 10.0, "tot_bwd_pkts": 5.0},
            "self_check_passed": True,
            "boundary_ok": True,
            "boundary_violation_type": None,
        },
        "b2": {
            "features": {"tot_fwd_pkts": 10.0, "tot_bwd_pkts": 8.0},
            "self_check_passed": True,
            "boundary_ok": True,
            "boundary_violation_type": None,
        },
    }
    out = run_adjudication(
        sampled_pairs,
        df_a,
        df_b,
        ref_a,
        ref_b,
        contract,
        verifiable_features=["tot_fwd_pkts", "tot_bwd_pkts"],
        needs_review_threshold=0.05,
    )
    assert out.verified_pair_count == 1
    assert "tot_bwd_pkts" in out.features_needing_review
    assert "tot_fwd_pkts" not in out.features_needing_review
