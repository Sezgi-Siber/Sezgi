"""Synthetic T1 tests for Task 2. No dataset or model artifacts are opened."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import warnings

import numpy as np
import pandas as pd
import pytest
import yaml

from sezgi.ip3.config import load_ip3_config
from sezgi.ip3.interfaces import RuleEngineProtocol, RuleEvaluationResult
from sezgi.ip3.pipeline import load_rule_engine_or_raise, validate_rule_engine_contract


CONFIG_PATH = Path("configs/ip3.yaml")
RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 49))


@pytest.fixture(scope="module")
def cfg():
    return load_ip3_config(CONFIG_PATH)


@pytest.fixture(scope="module")
def engine(cfg):
    return load_rule_engine_or_raise(cfg)


def make_clean_flow(cfg, protocol=6, *, backward=True):
    """Four equally spaced packets (two if unidirectional), each with 100 B payload."""
    row = dict.fromkeys(cfg.schema_universe_67, 0.0)
    n_fwd, n_bwd = 2, 2 if backward else 0
    duration = (n_fwd + n_bwd - 1) * 1_000_000
    seconds = duration / 1_000_000
    header = 20 if protocol == 6 else 8
    row.update(
        protocol=protocol,
        flow_duration=duration,
        tot_fwd_pkts=n_fwd,
        tot_bwd_pkts=n_bwd,
        totlen_fwd_pkts=100 * n_fwd,
        totlen_bwd_pkts=100 * n_bwd,
        flow_byts_s=100 * (n_fwd + n_bwd) / seconds,
        flow_pkts_s=(n_fwd + n_bwd) / seconds,
        fwd_pkts_s=n_fwd / seconds,
        bwd_pkts_s=n_bwd / seconds,
        down_up_ratio=n_bwd / n_fwd,
        fwd_header_len=header * n_fwd,
        bwd_header_len=header * n_bwd,
        fwd_seg_size_min=header,
        fwd_act_data_pkts=n_fwd,
        init_fwd_win_byts=1024 if protocol == 6 else 0,
        init_bwd_win_byts=1024 if protocol == 6 and backward else 0,
        ack_flag_cnt=n_fwd + n_bwd if protocol == 6 else 0,
        pkt_size_avg=100,
        fwd_seg_size_avg=100,
        bwd_seg_size_avg=100 if backward else 0,
    )
    for prefix in ("pkt_len", "fwd_pkt_len", "bwd_pkt_len"):
        length = 0 if prefix == "bwd_pkt_len" and not backward else 100
        for stat in ("min", "mean", "max"):
            row[f"{prefix}_{stat}"] = length
    for prefix, gap in (
        ("flow_iat", 1_000_000),
        ("fwd_iat", 2_000_000 if backward else 1_000_000),
        ("bwd_iat", 2_000_000 if backward else 0),
    ):
        for stat in ("min", "mean", "max"):
            row[f"{prefix}_{stat}"] = gap
        if prefix != "flow_iat":
            row[f"{prefix}_tot"] = gap
    return row


@pytest.fixture
def clean_flows(cfg):
    return pd.DataFrame(
        [
            make_clean_flow(cfg, protocol, backward=backward)
            for protocol in (6, 17)
            for backward in (True, False)
        ]
    )


def test_catalog_has_ordered_complete_metadata_and_canonical_features(cfg):
    path = cfg.paths["consistency_rules_contract"]
    catalog = yaml.safe_load(path.read_bytes())
    rules = catalog["rules"]
    assert tuple(rule["id"] for rule in rules) == RULE_IDS
    mandatory = {
        "id",
        "expression",
        "features",
        "protocol_condition",
        "tolerance",
        "error_types",
        "exceptions",
        "verification_source",
        "saturation_scale",
    }
    for rule in rules:
        assert mandatory <= rule.keys()
        assert (
            rule["expression"] and rule["error_types"] and rule["verification_source"]
        )
        assert rule["features"] and set(rule["features"]) <= set(cfg.verifiable_66)
        assert len(set(rule["features"])) == len(rule["features"])


def test_clean_tcp_udp_flows_are_valid_even_with_r33(engine, clean_flows):
    out = engine.evaluate(clean_flows, enable_r33=True)
    assert not out.violations.any()
    assert not out.feature_suspicion.any()
    assert not out.feature_violation_count.any()


# Each rule has an independently chosen bad case and a passing value at or near
# its boundary. Other rules may legitimately react to the same changed input.
RULE_CASES = [
    ("R01", 6, {"flow_duration": -0.5}, {"flow_duration": 0.0}),
    ("R02", 6, {"tot_fwd_pkts": 1.001}, {"tot_fwd_pkts": 1.0}),
    ("R03", 6, {"tot_bwd_pkts": 0.001}, {"tot_bwd_pkts": 0.0}),
    ("R04", 6, {"totlen_bwd_pkts": -0.5}, {"totlen_bwd_pkts": 0.0}),
    ("R05", 6, {"pkt_len_var": -0.5}, {"pkt_len_var": 0.0}),
    ("R06", 6, {"ack_flag_cnt": 0.01}, {"ack_flag_cnt": 0.000001}),
    ("R07", 6, {"bwd_pkts_s": -0.5}, {"bwd_pkts_s": 0.0}),
    ("R08", 6, {"flow_iat_min": -0.5}, {"flow_iat_min": 0.0}),
    ("R09", 6, {"fwd_seg_size_min": 0.5}, {"fwd_seg_size_min": 0.0}),
    ("R10", 6, {"bwd_urg_flags": 1.0}, {"bwd_urg_flags": 0.0}),
    ("R11", 6, {"fwd_pkt_len_mean": 100.002}, {"fwd_pkt_len_mean": 100.0009}),
    ("R12", 6, {"bwd_pkt_len_min": 100.002}, {"bwd_pkt_len_min": 100.0009}),
    ("R13", 6, {"pkt_len_min": 100.002}, {"pkt_len_min": 100.0009}),
    ("R14", 6, {"flow_iat_mean": 1_000_011}, {"flow_iat_mean": 1_000_010}),
    ("R15", 6, {"fwd_iat_mean": 2_000_021}, {"fwd_iat_mean": 2_000_020}),
    ("R16", 6, {"bwd_iat_min": 2_000_021}, {"bwd_iat_min": 2_000_020}),
    ("R17", 6, {"active_mean": 2.0}, {"active_mean": 1.0}),
    ("R18", 6, {"idle_min": 2.0}, {"idle_min": 1.0}),
    ("R19", 6, {"pkt_len_var": 0.00011}, {"pkt_len_var": 0.0001}),
    ("R20", 6, {"fwd_pkt_len_std": 0.000002}, {"fwd_pkt_len_std": 0.000001}),
    ("R21", 6, {"idle_std": 1.001}, {"idle_std": 1.0}),
    ("R22", 6, {"pkt_len_max": 99.99}, {"pkt_len_max": 99.9999991}),
    ("R23", 6, {"fwd_pkt_len_mean": 100.011}, {"fwd_pkt_len_mean": 100.0099}),
    ("R24", 6, {"bwd_pkt_len_mean": 99.989}, {"bwd_pkt_len_mean": 99.9901}),
    ("R25", 6, {"fwd_seg_size_avg": 100.011}, {"fwd_seg_size_avg": 100.0099}),
    ("R26", 6, {"bwd_seg_size_avg": 100.011}, {"bwd_seg_size_avg": 100.0099}),
    ("R27", 6, {"pkt_len_mean": 100.011}, {"pkt_len_mean": 100.0099}),
    ("R28", 6, {"pkt_size_avg": 100.011}, {"pkt_size_avg": 100.0099}),
    ("R29", 6, {"flow_byts_s": 133.35}, {"flow_byts_s": 133.346}),
    ("R30", 6, {"flow_pkts_s": 1.335}, {"flow_pkts_s": 1.3343}),
    ("R31", 6, {"bwd_pkts_s": 0.668}, {"bwd_pkts_s": 0.6676}),
    ("R32", 6, {"flow_pkts_s": 1.335}, {"flow_pkts_s": 1.3343}),
    ("R33", 6, {"down_up_ratio": 0.9998}, {"down_up_ratio": 0.99991}),
    ("R34", 6, {"fwd_iat_tot": 3_000_002}, {"fwd_iat_tot": 3_000_001}),
    ("R35", 6, {"bwd_iat_tot": 3_000_002}, {"bwd_iat_tot": 3_000_001}),
    ("R36", 6, {"flow_iat_max": 3_000_002}, {"flow_iat_max": 3_000_001}),
    ("R37", 6, {"idle_max": 3_000_002}, {"idle_max": 3_000_001}),
    ("R38", 6, {"fwd_iat_mean": 2_000_201}, {"fwd_iat_mean": 2_000_200}),
    ("R39", 6, {"bwd_iat_mean": 1_999_799}, {"bwd_iat_mean": 1_999_800}),
    ("R40", 17, {"syn_flag_cnt": 1}, {"syn_flag_cnt": 0}),
    ("R41", 17, {"init_fwd_win_byts": 1}, {"init_fwd_win_byts": 0}),
    ("R42", 6, {"init_fwd_win_byts": 65536}, {"init_fwd_win_byts": 65535}),
    ("R43", 6, {"fwd_seg_size_min": 21}, {"fwd_seg_size_min": 20}),
    ("R44", 6, {"fwd_header_len": 39}, {"fwd_header_len": 40}),
    ("R45", 17, {"fwd_header_len": 17}, {"fwd_header_len": 16}),
    ("R46", 6, {"fwd_psh_flags": 1}, {"fwd_psh_flags": 1, "psh_flag_cnt": 1}),
    ("R47", 6, {"flow_duration": 0.5}, {"flow_duration": 1.0}),
    ("R48", 6, {"flow_byts_s": 1.25e10 + 1}, {"flow_byts_s": 1.25e10}),
]


@pytest.mark.parametrize("rule_id,protocol,bad,boundary", RULE_CASES, ids=RULE_IDS)
def test_rule_passes_clean_and_boundary_and_detects_violation(
    cfg, engine, rule_id, protocol, bad, boundary
):
    clean = make_clean_flow(cfg, protocol)
    out = engine.evaluate(
        pd.DataFrame([clean, clean | boundary, clean | bad]), enable_r33=True
    )
    good, edge, violation = out.violations[:, RULE_IDS.index(rule_id)]
    assert good == edge == 0.0
    assert 0.0 < violation <= 1.0


@pytest.mark.parametrize("feature", ["fwd_urg_flags", "bwd_urg_flags", "urg_flag_cnt"])
def test_r10_enforces_all_three_urg_constants(cfg, engine, feature):
    row = make_clean_flow(cfg)
    out = engine.evaluate(pd.DataFrame([row | {feature: 1.0}]))
    assert out.violations[0, 9] == 1.0
    assert out.feature_violation_count[0, cfg.verifiable_66.index(feature)] >= 1


def test_r33_switch_is_per_call_and_does_not_leak(cfg, engine):
    row = make_clean_flow(cfg) | {"down_up_ratio": 0.0}
    df = pd.DataFrame([row])
    off = engine.evaluate(df)
    on = engine.evaluate(df, enable_r33=True)
    assert engine.enable_r33 is off.r33_enabled is False
    assert on.r33_enabled is True
    np.testing.assert_array_equal(
        np.flatnonzero(on.violations[0] != off.violations[0]), [32]
    )
    assert on.feature_violation_count[0, cfg.verifiable_66.index("down_up_ratio")] == 1
    assert not engine.evaluate(df).violations.any()
    default_on = load_rule_engine_or_raise(cfg, enable_r33=True)
    assert default_on.enable_r33 and default_on.evaluate(df).violations[0, 32] > 0
    assert not default_on.evaluate(df, enable_r33=False).violations.any()


def test_r42_tcp_sentinel_is_exempt_only_in_absent_backward_direction(cfg, engine):
    tcp = make_clean_flow(cfg)
    one_way = make_clean_flow(cfg, backward=False)
    udp = make_clean_flow(cfg, protocol=17)
    rows = [
        tcp | {"init_fwd_win_byts": -1},
        one_way | {"init_fwd_win_byts": -1},
        tcp | {"init_bwd_win_byts": -1},
        one_way | {"init_bwd_win_byts": -1},
        one_way | {"init_bwd_win_byts": -2},
        one_way | {"init_bwd_win_byts": 65535},
        udp | {"init_bwd_win_byts": -1},
    ]
    out = engine.evaluate(pd.DataFrame(rows))
    assert (out.violations[:, 41] > 0).tolist() == [
        True,
        True,
        True,
        False,
        True,
        False,
        False,
    ]
    assert out.violations[-1, 40] > 0


def test_branch_conditions_apply_per_operand(cfg, engine):
    tcp = make_clean_flow(cfg)
    udp = make_clean_flow(cfg, protocol=17)
    one_way = make_clean_flow(cfg, backward=False)
    rows = [
        tcp | {"bwd_psh_flags": 1, "bwd_header_len": 39},
        udp | {"fwd_header_len": 15, "fwd_psh_flags": 1, "fwd_act_data_pkts": 3},
        one_way | {"bwd_header_len": 1, "bwd_pkt_len_mean": 0.5, "bwd_iat_tot": 1},
        tcp | {"flow_duration": 0.0},
        tcp | {"flow_duration": -1.0},
        tcp | {"pkt_len_max": 65536},
    ]
    v = engine.evaluate(pd.DataFrame(rows)).violations
    assert v[0, 43] > 0 and v[0, 44] == 0 and v[0, 45] > 0
    assert v[1, 43] == 0 and v[1, 44] > 0 and v[1, 45] > 0
    assert np.all(v[2, [8, 11, 23, 34, 38]] > 0)
    assert v[3, 46] == 0 and not v[3:5, 28:31].any()
    assert v[4, 0] > 0 and not v[4, 33:37].any()
    assert v[5, 47] > 0


def test_nonfinite_saturates_attributable_rules_and_does_not_warn(cfg, engine):
    row = make_clean_flow(cfg)
    extreme = np.finfo(np.float64).max
    rows = [
        row | {"flow_duration": 0, "flow_byts_s": np.inf, "flow_pkts_s": np.nan},
        row | {"flow_duration": np.nan, "tot_fwd_pkts": -np.inf, "active_max": np.nan},
        row
        | {"pkt_len_std": extreme, "tot_fwd_pkts": extreme, "tot_bwd_pkts": extreme},
        row | {"flow_byts_s": np.inf, "pkt_len_max": 65536},
    ]
    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        out = engine.evaluate(pd.DataFrame(rows), enable_r33=True)
    assert out.violations[0, 6] == 1 and not out.violations[0, 28:32].any()
    assert out.violations[0, 47] == 0 and out.violations[3, 47] > 0
    assert (out.violations[1, [0, 1, 7]] == 1).all()
    assert out.violations[2, 18] == 1
    assert (
        np.isfinite(out.violations).all() and np.isfinite(out.feature_suspicion).all()
    )


def test_graduated_severity_weighted_product_and_counts(cfg, engine):
    row = make_clean_flow(cfg)
    rows = [row] + [
        row | {"flow_duration": -d, "flow_iat_min": -d} for d in (0.2, 0.5, 1.0, 2.0)
    ]
    out = engine.evaluate(pd.DataFrame(rows))
    expected = np.minimum(1.0, np.log1p([0.0, 0.2, 0.5, 1.0, 2.0]) / np.log1p(1.0))
    np.testing.assert_allclose(out.violations[:, 0], expected)
    np.testing.assert_allclose(out.violations[:, 7], expected)
    j = cfg.verifiable_66.index("flow_duration")
    np.testing.assert_allclose(out.feature_suspicion[:, j], expected)
    np.testing.assert_array_equal(out.feature_violation_count[:, j], [0, 1, 1, 1, 1])

    df = pd.DataFrame([row | {"fwd_seg_size_avg": -0.5}])
    out = engine.evaluate(df)
    j = cfg.verifiable_66.index("fwd_seg_size_avg")
    v05, v25 = out.violations[0, [4, 24]]
    assert v05 > 0 and v25 > 0
    assert out.feature_suspicion[0, j] == pytest.approx(
        1.0 - (1.0 - v05 / np.sqrt(16)) * (1.0 - v25 / np.sqrt(2))
    )
    assert out.feature_violation_count[0, j] == 2


def test_float_tolerance_endpoint_and_next_representable_value(cfg, engine):
    row = make_clean_flow(cfg)
    mean = row["fwd_pkt_len_mean"]
    boundary = mean + max(1e-4, 1e-4 * mean)
    rows = [
        row | {"fwd_seg_size_avg": boundary},
        row | {"fwd_seg_size_avg": np.nextafter(boundary, np.inf)},
    ]
    at_boundary, above = engine.evaluate(pd.DataFrame(rows)).violations[:, 24]
    assert at_boundary == 0.0
    assert above > 0.0


def test_positive_severity_smaller_than_machine_epsilon_reaches_feature_score(
    cfg, engine
):
    row = make_clean_flow(cfg) | {"flow_duration": -1e-20}
    out = engine.evaluate(pd.DataFrame([row]))
    index = cfg.verifiable_66.index("flow_duration")
    assert 0.0 < out.violations[0, 0] < np.finfo(np.float64).eps
    assert out.feature_suspicion[0, index] == out.violations[0, 0]
    assert out.feature_violation_count[0, index] == 1


def test_pipeline_contract_shapes_sha_order_determinism_and_immutability(
    cfg, engine, clean_flows
):
    assert isinstance(engine, RuleEngineProtocol)
    assert engine.rule_ids == RULE_IDS
    expected_sha = hashlib.sha256(
        cfg.paths["consistency_rules_contract"].read_bytes()
    ).hexdigest()
    df = clean_flows.iloc[:, ::-1].assign(**{cfg.non_verifiable_10[0]: 123})
    df.index = [9, 9, 2, 1]
    before = df.copy(deep=True)
    out = engine.evaluate(df)
    again = engine.evaluate(df)
    assert isinstance(out, RuleEvaluationResult)
    assert out.rule_ids == RULE_IDS
    assert out.rules_sha256 == engine.rules_sha256 == expected_sha
    assert out.feature_names == cfg.verifiable_66
    assert out.violations.shape == (4, 48)
    assert out.feature_suspicion.shape == out.feature_violation_count.shape == (4, 66)
    assert out.violations.dtype.kind == out.feature_suspicion.dtype.kind == "f"
    assert out.feature_violation_count.dtype == np.int32
    np.testing.assert_array_equal(out.violations, again.violations)
    np.testing.assert_array_equal(out.feature_suspicion, again.feature_suspicion)
    np.testing.assert_array_equal(
        out.feature_violation_count, again.feature_violation_count
    )
    pd.testing.assert_frame_equal(before, df)
    report = validate_rule_engine_contract(engine, cfg, df)
    assert (
        report["contract_passed"]
        and report["deterministic"]
        and report["input_unchanged"]
    )


def test_empty_batch_missing_columns_and_nullable_inputs(cfg, engine, clean_flows):
    out = engine.evaluate(clean_flows.iloc[:0])
    assert out.violations.shape == (0, 48) and out.feature_suspicion.shape == (0, 66)
    with pytest.raises(ValueError, match="flow_duration"):
        engine.evaluate(clean_flows.drop(columns=["flow_duration"]))
    duplicate = pd.concat([clean_flows, clean_flows[["tot_fwd_pkts"]]], axis=1)
    with pytest.raises(ValueError, match="tot_fwd_pkts"):
        engine.evaluate(duplicate)
    df = clean_flows.astype({"tot_fwd_pkts": "Int64"})
    df.loc[0, "tot_fwd_pkts"] = pd.NA
    assert engine.evaluate(df).violations[0, 1] == 1


def test_check_rules_cli_uses_existing_loader_and_real_catalog(
    cfg, clean_flows, tmp_path, capsys
):
    from sezgi.ip3.cli import main

    dataset = tmp_path / "weekly_development.parquet"
    partition = tmp_path / "val_partition.parquet"
    clean_flows.assign(
        weekly_pair_id=["syn-0", "syn-1", "syn-2", "syn-3"],
        weekly_split=["train", "train", "val", "val"],
    ).to_parquet(dataset)
    pd.DataFrame(
        {
            "weekly_pair_id": ["syn-2", "syn-3"],
            "four_way_split": ["val_select", "val_calib"],
        }
    ).to_parquet(partition)
    config = yaml.safe_load(CONFIG_PATH.read_bytes())
    config["paths"].update(weekly_dataset=str(dataset), val_partition=str(partition))
    local_config = tmp_path / "ip3.yaml"
    local_config.write_text(yaml.safe_dump(config), encoding="utf-8")

    assert main(["check-rules", "--config", str(local_config)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["contract_passed"] and report["r33_flag_verified"]
    assert report["n_rules"] == 48 and report["n_sample_rows"] == 2
    assert (
        report["rules_sha256"]
        == hashlib.sha256(
            cfg.paths["consistency_rules_contract"].read_bytes()
        ).hexdigest()
    )
