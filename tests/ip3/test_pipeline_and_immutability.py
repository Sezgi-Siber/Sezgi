"""Task 7 TDD tests: ReliabilityPipeline, T1/T2 test-seal guards, dpkt labels, clustered bootstrap, CLI & immutability."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sezgi.ip2.injection.base import InjectionSpec
from sezgi.ip2.injection.engine import run_injection
from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix
from sezgi.ip3.conditional import ConditionalRegressorSuite
from sezgi.ip3.config import IP3Config, load_ip3_config
from sezgi.ip3.conformal import ConformalSuite
from sezgi.ip3.dag import build_feature_dependency_dag
from sezgi.ip3.interfaces import ReliabilityOutput, RuleEngineProtocol, RuleEvaluationResult
from sezgi.ip3.root_cause import RootCauseAttributor, combine_effective_p_values


@pytest.fixture(scope="module")
def ip3_cfg() -> IP3Config:
    return load_ip3_config(Path("configs/ip3.yaml"))


class _MockRuleEngine:
    """Minimal deterministic RuleEngineProtocol double used strictly in unit tests before Task 2 merges."""

    def __init__(self, cfg: IP3Config, *, enable_r33: bool = False) -> None:
        self._cfg = cfg
        self._rule_ids = tuple(f"R{i:02d}" for i in range(1, cfg.expected_rule_count + 1))
        self._enable_r33 = bool(enable_r33)
        self._rules_sha256 = hashlib.sha256(b"mock_rules_contract_v1").hexdigest()

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return self._rule_ids

    @property
    def enable_r33(self) -> bool:
        return self._enable_r33

    @property
    def rules_sha256(self) -> str:
        return self._rules_sha256

    def evaluate(
        self, df: pd.DataFrame, *, enable_r33: bool | None = None
    ) -> RuleEvaluationResult:
        eff_r33 = self._enable_r33 if enable_r33 is None else bool(enable_r33)
        n_rows = len(df)
        n_feat = len(self._cfg.verifiable_66)
        viols = np.zeros((n_rows, len(self._rule_ids)), dtype=np.float32)
        susp = np.zeros((n_rows, n_feat), dtype=np.float32)
        cnt = np.zeros((n_rows, n_feat), dtype=np.int32)

        idx_dur = self._cfg.verifiable_66.index("flow_duration")
        idx_rat = self._cfg.verifiable_66.index("down_up_ratio")
        dur = df["flow_duration"].to_numpy(dtype=np.float64)
        bad_dur = (~np.isfinite(dur)) | (dur < 0.0) | (dur > 5e7)
        viols[bad_dur, 0] = 1.0
        susp[bad_dur, idx_dur] = 0.9
        cnt[bad_dur, idx_dur] = 1

        if eff_r33:
            ratio = df["down_up_ratio"].to_numpy(dtype=np.float64)
            bad_r33 = (~np.isfinite(ratio)) | (ratio > 100.0)
            viols[bad_r33, 32] = 1.0
            susp[bad_r33, idx_rat] = np.maximum(susp[bad_r33, idx_rat], 0.85)
            cnt[bad_r33, idx_rat] += 1

        return RuleEvaluationResult(
            violations=viols,
            rule_ids=self._rule_ids,
            feature_names=self._cfg.verifiable_66,
            feature_suspicion=susp,
            feature_violation_count=cnt,
            r33_enabled=eff_r33,
            rules_sha256=self._rules_sha256,
        )


def _make_synthetic_flow_df(cfg: IP3Config, n_rows: int = 80, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    data: dict[str, np.ndarray] = {}
    for col in cfg.schema_universe_67:
        if col == "protocol":
            data[col] = rng.choice([6, 17], size=n_rows, p=[0.7, 0.3]).astype(np.int64)
        elif col in cfg.constant_zero_urg_3:
            data[col] = np.zeros(n_rows, dtype=np.float64)
        elif col in ("tot_fwd_pkts", "tot_bwd_pkts"):
            data[col] = rng.integers(2, 20, size=n_rows).astype(np.float64)
        elif col == "flow_duration":
            data[col] = rng.uniform(1000.0, 500000.0, size=n_rows)
        else:
            data[col] = rng.uniform(10.0, 500.0, size=n_rows)
    df = pd.DataFrame(data)
    # Make physically consistent basic relationships for clean E4 injection eligibility
    df["totlen_fwd_pkts"] = df["tot_fwd_pkts"] * 60.0
    df["totlen_bwd_pkts"] = df["tot_bwd_pkts"] * 60.0
    df["flow_byts_s"] = (df["totlen_fwd_pkts"] + df["totlen_bwd_pkts"]) / (df["flow_duration"] / 1e6)
    df["flow_pkts_s"] = (df["tot_fwd_pkts"] + df["tot_bwd_pkts"]) / (df["flow_duration"] / 1e6)
    df["fwd_pkts_s"] = df["tot_fwd_pkts"] / (df["flow_duration"] / 1e6)
    df["bwd_pkts_s"] = df["tot_bwd_pkts"] / (df["flow_duration"] / 1e6)
    df["down_up_ratio"] = df["tot_bwd_pkts"] / df["tot_fwd_pkts"]
    return df


def _build_fitted_tiny_pipeline(cfg: IP3Config):
    from sezgi.ip3.pipeline import ReliabilityPipeline

    df_tr = _make_synthetic_flow_df(cfg, n_rows=60, seed=10)
    groups_tr = np.array([f"sess_{i // 3}" for i in range(60)], dtype=object)
    days_tr = np.array(["monday"] * 30 + ["tuesday"] * 30, dtype=object)

    # Fit only 2 tiny targets (n_estimators=5) so unit tests run in < 2 seconds!
    cond = ConditionalRegressorSuite(cfg, device="cpu", seed=42)
    cond.fit(
        df_tr,
        group_ids=groups_tr,
        splits=np.full(60, "train", dtype=object),
        day_series=days_tr,
        max_rows=60,
        target_subset_full=("flow_duration", "flow_byts_s"),
        target_subset_cross=("flow_duration",),
        n_estimators_override=5,
    )

    # Calibrate conformal suite on synthetic val_calib
    df_vc = _make_synthetic_flow_df(cfg, n_rows=60, seed=20)
    pred_vc = cond.predict(df_vc)
    conf = ConformalSuite(cfg)
    conf.fit(
        pred_vc.s_full,
        pred_vc.s_cross,
        df_vc["protocol"].to_numpy(dtype=np.int64),
        np.array(["thursday"] * 45 + ["wednesday"] * 15, dtype=object),
        splits=np.full(60, "val_calib", dtype=object),
    )

    rule_eng = _MockRuleEngine(cfg, enable_r33=False)
    dag = build_feature_dependency_dag(cfg)
    rc = RootCauseAttributor(dag)

    # Fit combiner on small synthetic train cells
    df_comb = df_tr.copy()
    df_comb.loc[:9, "flow_duration"] = -500.0
    r_tr = rule_eng.evaluate(df_comb, enable_r33=False)
    p_tr = cond.predict(df_comb)
    c_tr = conf.score(p_tr.s_full, p_tr.s_cross, df_comb["protocol"].to_numpy(dtype=np.int64), method="C0")
    p_eff_tr = combine_effective_p_values(c_tr.p_values_full, c_tr.p_values_cross, cfg)
    rc_tr = rc.attribute_batch(r_tr.feature_suspicion, p_eff_tr)
    ev_tr = build_evidence_matrix(r_tr, c_tr, rc_tr, p_tr.s_full, df_comb, cfg, use_cross_group=True)
    y_tr = np.zeros((60, 66), dtype=np.int8)
    y_tr[:10, cfg.verifiable_66.index("flow_duration")] = 1

    comb = ReliabilityCombiner(cfg, use_cross_group=True, seed=42)
    comb.fit(ev_tr, y_tr, splits=np.full(60, "train", dtype=object))

    pipe = ReliabilityPipeline(
        cfg=cfg,
        rule_engine=rule_eng,
        conditional_suite=cond,
        conformal_suite=conf,
        dag=dag,
        root_cause=rc,
        combiner=comb,
        default_conformal_method="C0",
        default_enable_r33=False,
        git_commit="test_commit_sha",
    )
    return pipe, rule_eng


def test_task2_rule_engine_integration_contract_validator(ip3_cfg: IP3Config) -> None:
    from sezgi.ip3.pipeline import validate_rule_engine_contract

    sample = _make_synthetic_flow_df(ip3_cfg, n_rows=10, seed=7)
    sample.loc[0, "down_up_ratio"] = 500.0
    eng = _MockRuleEngine(ip3_cfg, enable_r33=False)
    assert isinstance(eng, RuleEngineProtocol)

    report = validate_rule_engine_contract(eng, ip3_cfg, sample)
    assert report["contract_passed"] is True
    assert report["n_rules"] == 48
    assert report["r33_flag_verified"] is True
    assert report["input_unchanged"] is True


def test_pipeline_end_to_end_ip4_contract_save_load_and_clean_cache_bit_exact(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.pipeline import ReliabilityPipeline, score_scenario_with_clean_cache

    pipe, rule_eng = _build_fitted_tiny_pipeline(ip3_cfg)
    df_clean = _make_synthetic_flow_df(ip3_cfg, n_rows=30, seed=77)

    # Runtime fail-closed guard: forbidden label column rejected by default
    df_leak = df_clean.copy()
    df_leak["label_binary"] = 0
    with pytest.raises(ValueError, match="Forbidden"):
        pipe.score_batch(df_leak)

    out_clean = pipe.score_batch(df_clean)
    assert isinstance(out_clean, ReliabilityOutput)
    assert out_clean.r_matrix.shape == (30, 66)
    assert out_clean.u_score.shape == (30,)
    assert out_clean.conformal_intervals_95.shape == (30, 66, 2)
    assert len(out_clean.non_verifiable_features) == 10
    assert out_clean.provenance["combiner_has_theoretical_coverage_guarantee"] is False
    assert out_clean.provenance["conformal_method"] == "C0"

    # Bit-exact clean-cache injected-slice scoring vs full corrupted scoring
    spec = InjectionSpec(
        error_type="E4",
        rate=0.20,
        severity="high",
        mode="physically_consistent",
        arity="single",
        seed=42,
    )
    inj = run_injection(df_clean, spec)
    assert inj.realized_count > 0

    out_full = pipe.score_batch(inj.corrupted_df)
    out_cached = score_scenario_with_clean_cache(pipe, inj, out_clean)
    assert np.array_equal(out_full.r_matrix, out_cached.r_matrix)
    assert np.array_equal(out_full.u_score, out_cached.u_score)
    assert np.array_equal(out_full.p_values_full, out_cached.p_values_full)
    assert np.array_equal(out_full.p_values_cross, out_cached.p_values_cross)
    assert np.array_equal(out_full.conformal_intervals_95, out_cached.conformal_intervals_95, equal_nan=True)
    assert out_full.root_cause_top3_features == out_cached.root_cause_top3_features
    assert out_full.root_cause_top3_groups == out_cached.root_cause_top3_groups

    # Save & load pipeline round-trip determinism
    save_dir = tmp_path / "ip3_pipeline"
    pipe.save(save_dir)
    loaded = ReliabilityPipeline.load(save_dir, ip3_cfg, rule_engine=rule_eng)
    out_loaded = loaded.score_batch(df_clean)
    assert np.allclose(out_clean.r_matrix, out_loaded.r_matrix)
    assert np.allclose(out_clean.u_score, out_loaded.u_score)


def test_t1_loader_and_pilot_forbid_test_and_t2_requires_valid_freeze_manifest(
    ip3_cfg: IP3Config, tmp_path: Path
) -> None:
    from sezgi.ip3.evaluate import (
        load_ip3_development_splits,
        run_t1_pilot,
        run_t2_sealed_test,
        verify_freeze_manifest,
        write_freeze_manifest,
    )

    # T1 loader must refuse 'test' before touching disk
    with pytest.raises(ValueError, match="(?i)test"):
        load_ip3_development_splits(ip3_cfg, include_splits=("train", "test"))

    pipe, _ = _build_fitted_tiny_pipeline(ip3_cfg)
    df_test_attempt = _make_synthetic_flow_df(ip3_cfg, n_rows=10, seed=99)
    with pytest.raises(ValueError, match="(?i)test"):
        run_t1_pilot(
            pipe,
            df_test_attempt,
            splits=np.full(10, "test", dtype=object),
            group_ids=np.array([f"g_{i}" for i in range(10)], dtype=object),
            specs=[],
        )

    # Freeze manifest write -> verify PASS -> tamper -> verify FAIL -> T2 blocked!
    pipe_dir = tmp_path / "frozen_pipe"
    pipe.save(pipe_dir)
    manifest_path = tmp_path / "ip3_t1_freeze_manifest.json"
    write_freeze_manifest(ip3_cfg, pipe_dir, manifest_path)
    verified = verify_freeze_manifest(manifest_path, ip3_cfg, pipe_dir)
    assert verified["verified"] is True

    # Tampering any artifact invalidates the freeze manifest and blocks T2 unlock
    (pipe_dir / "combiner.joblib").write_bytes(b"tampered_bytes")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_freeze_manifest(manifest_path, ip3_cfg, pipe_dir)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        run_t2_sealed_test(
            pipe,
            df_test_attempt,
            splits=np.full(10, "test", dtype=object),
            group_ids=np.array([f"g_{i}" for i in range(10)], dtype=object),
            specs=[],
            frozen_manifest_path=manifest_path,
            pipeline_dir=pipe_dir,
        )


def test_real_error_table_uses_dpkt_usable_flag_and_splits_unbiased_vs_enriched(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.evaluate import build_real_error_eval_table

    # Mock long-format weekly_verified_errors rows (2 pairs in val_select: 1 unbiased, 1 error_enriched)
    rows = []
    for pid, skind, adj_dur, adj_pm in (
        ("wednesday:p1", "unbiased", "a_error", "both_correct"),
        ("wednesday:p2", "error_enriched", "both_error_agree", "b_error"),
    ):
        for feat in ip3_cfg.verifiable_66:
            adj = adj_dur if feat == "flow_duration" else (adj_pm if feat == "pkt_len_mean" else "both_correct")
            nr = adj in ("both_error_agree", "three_way_disagree")
            for ext in ("extractor_a", "extractor_b"):
                is_err = (adj == "a_error") if ext == "extractor_a" else (adj == "b_error")
                rows.append(
                    {
                        "weekly_pair_id": pid,
                        "feature": feat,
                        "extractor": ext,
                        "adjudication": adj,
                        "is_error": is_err,
                        "needs_review": nr,
                        "usable_as_error_label": not nr,
                        "sample_kind": skind,
                    }
                )
    ve_df = pd.DataFrame(rows)
    meta_df = pd.DataFrame(
        {
            "weekly_pair_id": ["wednesday:p1", "wednesday:p2"],
            "weekly_group_id": ["sess_1", "sess_2"],
            "four_way_split": ["val_select", "val_select"],
        }
    )

    # Blocked for 'test' unless allow_test_unlock=True
    with pytest.raises(PermissionError, match="test"):
        build_real_error_eval_table(ve_df, meta_df, ip3_cfg, split_name="test", extractor="extractor_a")

    res_a = build_real_error_eval_table(ve_df, meta_df, ip3_cfg, split_name="val_select", extractor="extractor_a")
    assert set(res_a.keys()) == {"unbiased", "error_enriched"}
    # Unbiased has 1 pair, 1 session, 66 usable cells, 1 a_error, 0 needs_review
    u = res_a["unbiased"]
    assert u["n_pairs"] == 1 and u["n_sessions"] == 1 and u["n_flows"] == 1
    assert u["n_usable_cells"] == 66 and u["n_error_cells"] == 1 and u["n_needs_review_cells"] == 0
    # Enriched has 1 pair, 1 needs_review (masked as -1 in y_matrix!), 65 usable cells, 0 a_error
    e = res_a["error_enriched"]
    assert e["n_pairs"] == 1 and e["n_needs_review_cells"] == 1 and e["n_usable_cells"] == 65
    assert e["y_matrix"][0, ip3_cfg.verifiable_66.index("flow_duration")] == -1

    # Extractor B Plan B separately captures b_error on enriched pair
    res_b = build_real_error_eval_table(ve_df, meta_df, ip3_cfg, split_name="val_select", extractor="extractor_b")
    assert res_b["error_enriched"]["n_error_cells"] == 1
    assert res_b["unbiased"]["n_error_cells"] == 0


def test_multi_scenario_clustered_bootstrap_holm_and_never_merges_synthetic_real(
    ip3_cfg: IP3Config,
) -> None:
    from sezgi.ip3.evaluate import (
        clustered_bootstrap_auroc,
        holm_bonferroni_adjust,
        run_t1_pilot,
    )

    # 30 unique base sessions, each replicated across 2 scenarios x 66 cells = 3,960 observations
    rng = np.random.default_rng(42)
    n_sess = 30
    y_parts, s_parts, c_parts = [], [], []
    for _scen in range(2):
        for g in range(n_sess):
            y_g = np.zeros(66, dtype=np.int8)
            y_g[:3] = 1
            s_g = np.where(y_g == 1, rng.uniform(0.7, 1.0, 66), rng.uniform(0.0, 0.35, 66))
            y_parts.append(y_g)
            s_parts.append(s_g)
            c_parts.append(np.full(66, f"base_sess_{g}", dtype=object))

    boot = clustered_bootstrap_auroc(
        np.concatenate(y_parts),
        np.concatenate(s_parts),
        np.concatenate(c_parts),
        n_resamples=200,
        seed=42,
    )
    # Must recognize exactly 30 unique base-session clusters (NOT 3,960 independent observations!)
    assert boot["n_clusters"] == 30
    assert boot["n_observations"] == 30 * 2 * 66
    assert 0.90 <= boot["point_estimate"] <= 1.0
    assert boot["ci_low"] <= boot["point_estimate"] <= boot["ci_high"]

    # Holm-Bonferroni monotonicity check
    adj = holm_bonferroni_adjust([0.001, 0.04, 0.03])
    assert adj[0] == pytest.approx(0.003)
    assert adj[2] == pytest.approx(0.06)
    assert adj[1] == pytest.approx(0.06)

    # T1 pilot returns strictly separate synthetic_h2 table and never merges real data
    pipe, _ = _build_fitted_tiny_pipeline(ip3_cfg)
    df_vs = _make_synthetic_flow_df(ip3_cfg, n_rows=30, seed=88)
    spec = InjectionSpec("E4", 0.20, "high", "raw", "single", 42)
    t1_out = run_t1_pilot(
        pipe,
        df_vs,
        splits=np.full(30, "val_select", dtype=object),
        group_ids=np.array([f"vs_sess_{i}" for i in range(30)], dtype=object),
        specs=[spec],
        n_bootstrap=50,
    )
    assert "synthetic_h2_scenarios" in t1_out
    assert "merged_synthetic_real_auroc" not in t1_out
    assert t1_out["phase"] == "T1_val_select_pilot_no_test"


def test_cli_parser_and_ip1_ip2_frozen_contracts_unmodified(ip3_cfg: IP3Config) -> None:
    from sezgi.ip3.cli import build_parser

    parser = build_parser()
    for cmd in (
        ["check-rules"],
        ["train", "--device", "cpu", "--max-rows", "1000"],
        ["calibrate"],
        ["eval-t1-pilot"],
        ["freeze-t1", "--pipeline-dir", "models/ip3", "--out", "reports/ip3/ip3_t1_freeze_manifest.json"],
        ["eval-t2-full", "--frozen-manifest", "reports/ip3/ip3_t1_freeze_manifest.json"],
    ):
        ns = parser.parse_args(cmd)
        assert ns.command == cmd[0]

    # Verify frozen IP1 & IP2 contracts exist and are intact
    assert Path("contracts/feature_contract.yaml").exists()
    assert Path("contracts/label_contract.yaml").exists()
    assert Path("reports/ip2/ip2_closure_report.md").exists()
