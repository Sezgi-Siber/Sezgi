"""End-to-end IP3 ReliabilityPipeline, clean-cache scenario scoring, and Task 2 rule engine integration contract."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from sezgi.ip2.injection.base import InjectionResult
from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix
from sezgi.ip3.conditional import ConditionalRegressorSuite
from sezgi.ip3.config import IP3Config
from sezgi.ip3.conformal import ConformalSuite
from sezgi.ip3.dag import FeatureDependencyDAG, build_feature_dependency_dag
from sezgi.ip3.interfaces import (
    ReliabilityOutput,
    RuleEngineProtocol,
    RuleEvaluationResult,
    extract_schema_and_gbdt_matrices,
)
from sezgi.ip3.root_cause import (
    RootCauseAttributor,
    combine_effective_p_values,
    rank_top3_reliability_consistent,
)


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def current_git_commit() -> str:
    """Return current Git HEAD commit hash or 'unknown' if Git is unavailable."""
    try:
        return (
            subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        )
    except Exception:
        return "unknown"


def load_rule_engine_or_raise(cfg: IP3Config, *, enable_r33: bool | None = None) -> RuleEngineProtocol:
    """Load Ömer's Task 2 ConsistencyRuleEngine (`sezgi.ip3.rules.ConsistencyRuleEngine`) via strict contract."""
    eff_r33 = cfg.r33_synthetic_primary if enable_r33 is None else bool(enable_r33)
    try:
        mod = importlib.import_module("sezgi.ip3.rules")
    except ModuleNotFoundError as exc:
        raise ImportError(
            "Task 2 rule engine module 'sezgi.ip3.rules' is not yet present on this branch. "
            "See docs/handover/ip3_task2_integration_contract.md for the exact "
            "ConsistencyRuleEngine(cfg, enable_r33=...) contract."
        ) from exc

    engine_cls = getattr(mod, "ConsistencyRuleEngine", None)
    if engine_cls is None:
        raise ImportError(
            "Module 'sezgi.ip3.rules' must expose class 'ConsistencyRuleEngine(cfg, enable_r33=...)' "
            "implementing RuleEngineProtocol."
        )
    engine = engine_cls(cfg, enable_r33=eff_r33)
    if not isinstance(engine, RuleEngineProtocol):
        raise TypeError("ConsistencyRuleEngine does not satisfy RuleEngineProtocol.")
    return engine


def validate_rule_engine_contract(
    engine: Any,
    cfg: IP3Config,
    sample_df: pd.DataFrame,
) -> dict[str, Any]:
    """Verify Ömer's Task 2 RuleEngineProtocol implementation before plugging into ReliabilityPipeline."""
    if not isinstance(engine, RuleEngineProtocol):
        raise TypeError("Rule engine does not satisfy RuleEngineProtocol (missing rule_ids/enable_r33/rules_sha256/evaluate).")

    rule_ids = tuple(engine.rule_ids)
    expected_ids = tuple(f"R{i:02d}" for i in range(1, cfg.expected_rule_count + 1))
    if len(rule_ids) != cfg.expected_rule_count or rule_ids != expected_ids:
        raise ValueError(
            f"Rule ID contract mismatch: expected {cfg.expected_rule_count} rules R01..R48, got {len(rule_ids)} ({rule_ids[:5]}...)."
        )

    sha = str(engine.rules_sha256)
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha.lower()):
        raise ValueError(f"rules_sha256 must be a valid 64-char SHA-256 hex digest, got {sha!r}.")

    snap_before = sample_df.copy(deep=True)
    res_off = engine.evaluate(sample_df, enable_r33=False)
    res_off_2 = engine.evaluate(sample_df, enable_r33=False)
    res_on = engine.evaluate(sample_df, enable_r33=True)

    for res, exp_r33 in ((res_off, False), (res_on, True)):
        if not isinstance(res, RuleEvaluationResult):
            raise TypeError(f"evaluate() must return RuleEvaluationResult, got {type(res).__name__}.")
        if res.feature_names != cfg.verifiable_66:
            raise ValueError("RuleEvaluationResult.feature_names must match cfg.verifiable_66 exact order.")
        if res.r33_enabled is not exp_r33:
            raise ValueError(f"Expected r33_enabled={exp_r33}, got {res.r33_enabled}.")

    r33_idx = rule_ids.index("R33")
    if np.any(res_off.violations[:, r33_idx] != 0.0):
        raise ValueError("D-IP3-5 violation: R33 emitted non-zero violation while enable_r33=False.")

    deterministic = (
        np.array_equal(res_off.violations, res_off_2.violations)
        and np.array_equal(res_off.feature_suspicion, res_off_2.feature_suspicion)
        and np.array_equal(res_off.feature_violation_count, res_off_2.feature_violation_count)
    )
    if not deterministic:
        raise ValueError("Rule engine evaluate() is non-deterministic across repeated identical calls.")

    input_unchanged = snap_before.equals(sample_df)
    if not input_unchanged:
        raise ValueError("Rule engine evaluate() mutated the input DataFrame in place.")

    return {
        "contract_passed": True,
        "n_rules": len(rule_ids),
        "rules_sha256": sha,
        "r33_flag_verified": True,
        "deterministic": deterministic,
        "input_unchanged": input_unchanged,
        "n_sample_rows": len(sample_df),
    }


class ReliabilityPipeline:
    """End-to-end label-free IP3 scoring pipeline adhering to ReliabilityScorerProtocol and IP3->IP4 contract."""

    def __init__(
        self,
        *,
        cfg: IP3Config,
        rule_engine: RuleEngineProtocol,
        conditional_suite: ConditionalRegressorSuite,
        conformal_suite: ConformalSuite,
        dag: FeatureDependencyDAG,
        root_cause: RootCauseAttributor,
        combiner: ReliabilityCombiner,
        default_conformal_method: str = "C0",
        default_w_cap: float | None = None,
        default_enable_r33: bool | None = None,
        git_commit: str | None = None,
    ) -> None:
        if not isinstance(rule_engine, RuleEngineProtocol):
            raise TypeError("rule_engine must satisfy RuleEngineProtocol.")
        self.cfg = cfg
        self.rule_engine = rule_engine
        self.conditional_suite = conditional_suite
        self.conformal_suite = conformal_suite
        self.dag = dag
        self.root_cause = root_cause
        self.combiner = combiner
        self.default_conformal_method = str(default_conformal_method).strip().upper()
        self.default_w_cap = default_w_cap
        self.default_enable_r33 = (
            cfg.r33_synthetic_primary if default_enable_r33 is None else bool(default_enable_r33)
        )
        self.git_commit = git_commit if git_commit is not None else current_git_commit()

    def _epsilon_and_transformers(self) -> tuple[np.ndarray, dict[str, Any]]:
        eps = np.zeros(len(self.cfg.verifiable_66), dtype=np.float64)
        transformers: dict[str, Any] = {}
        for j, col in enumerate(self.cfg.verifiable_66):
            if col in self.conditional_suite.full_models:
                m = self.conditional_suite.full_models[col]
                eps[j] = float(m.epsilon)
                transformers[col] = m.transformer
            elif col in self.conditional_suite.urg_estimators:
                eps[j] = float(self.conditional_suite.urg_estimators[col].epsilon)
        return eps, transformers

    def score_batch(
        self,
        df: pd.DataFrame,
        *,
        enable_r33: bool | None = None,
        conformal_method: str | None = None,
        w_cap: float | None = None,
        allow_extra_metadata: bool = False,
    ) -> ReliabilityOutput:
        """Score a flow batch deterministically without reading labels, timestamps, or validation masks."""
        prepared = extract_schema_and_gbdt_matrices(
            df, self.cfg, allow_extra_metadata=allow_extra_metadata
        )
        schema_df = prepared.schema_df
        eff_r33 = self.default_enable_r33 if enable_r33 is None else bool(enable_r33)
        eff_method = (
            self.default_conformal_method
            if conformal_method is None
            else str(conformal_method).strip().upper()
        )
        eff_w_cap = self.default_w_cap if w_cap is None else w_cap

        rule_res = self.rule_engine.evaluate(schema_df, enable_r33=eff_r33)
        cond_pred = self.conditional_suite.predict(schema_df)
        eps_full, transformers = self._epsilon_and_transformers()
        proto = schema_df[self.cfg.protocol_column].to_numpy(dtype=np.int64)

        conf_res = self.conformal_suite.score(
            cond_pred.s_full,
            cond_pred.s_cross,
            proto,
            method=eff_method,
            w_cap=eff_w_cap,
            g_hat_full_transformed=cond_pred.g_hat_full_transformed,
            sigma_hat_full_transformed=cond_pred.sigma_hat_full_transformed,
            epsilon_full=eps_full,
            transformers=transformers,
        )
        p_eff = (
            combine_effective_p_values(conf_res.p_values_full, conf_res.p_values_cross, self.cfg)
            if self.combiner.use_cross_group
            else np.asarray(conf_res.p_values_full, dtype=np.float32)
        )
        rc_res = self.root_cause.attribute_batch(rule_res.feature_suspicion, p_eff)
        ev = build_evidence_matrix(
            rule_res,
            conf_res,
            rc_res,
            cond_pred.s_full,
            schema_df,
            self.cfg,
            use_cross_group=self.combiner.use_cross_group,
        )
        r_mat, u_score = self.combiner.predict_reliability(ev, x_verifiable=schema_df)
        top3_features, top3_groups = rank_top3_reliability_consistent(
            self.dag, rc_res.dag_root_score, r_mat, cond_pred.s_full
        )

        provenance: dict[str, Any] = {
            "git_commit": self.git_commit,
            "config_sha256": self.cfg.config_hash,
            "rules_sha256": rule_res.rules_sha256,
            "conformal_method": conf_res.method_meta.method_id,
            "conformal_theoretical_status": conf_res.method_meta.theoretical_status,
            "conformal_is_theoretically_guaranteed": conf_res.method_meta.is_theoretically_guaranteed,
            "w_cap": conf_res.method_meta.w_cap,
            "r33_enabled": rule_res.r33_enabled,
            "use_cross_group": self.combiner.use_cross_group,
            "root_cause_ranking": "v2_reliability_consistent",
            "combiner_post_calibrator": self.combiner.post_calibrator_method,
            "combiner_is_post_calibrated": self.combiner.is_post_calibrated,
            "combiner_has_theoretical_coverage_guarantee": False,
        }

        return ReliabilityOutput(
            feature_names_66=self.cfg.verifiable_66,
            r_matrix=r_mat,
            u_score=u_score,
            p_values_full=conf_res.p_values_full,
            p_values_cross=conf_res.p_values_cross,
            g_hat=cond_pred.g_hat_full_orig,
            sigma_hat=cond_pred.sigma_hat_full_orig,
            conformal_intervals_95=conf_res.conformal_intervals_95,
            root_cause_top3_features=top3_features,
            root_cause_top3_groups=top3_groups,
            non_verifiable_features=self.cfg.non_verifiable_10,
            provenance=provenance,
        )

    def save(self, out_dir: Path) -> Path:
        """Persist complete IP3 pipeline bundle atomically with SHA-256 artifact manifest."""
        out_dir.mkdir(parents=True, exist_ok=True)
        cond_dir = out_dir / "conditional"
        conf_path = out_dir / "conformal.joblib"
        comb_path = out_dir / "combiner.joblib"

        self.conditional_suite.save(cond_dir)
        self.conformal_suite.save(conf_path)
        self.combiner.save(comb_path)

        artifact_hashes: dict[str, str] = {}
        for p in sorted(out_dir.rglob("*")):
            if p.is_file() and p.name != "pipeline_manifest.json":
                rel = p.relative_to(out_dir).as_posix()
                artifact_hashes[rel] = _file_sha256(p)

        manifest = {
            "config_hash": self.cfg.config_hash,
            "rules_sha256": self.rule_engine.rules_sha256,
            "git_commit": self.git_commit,
            "default_conformal_method": self.default_conformal_method,
            "default_w_cap": self.default_w_cap,
            "default_enable_r33": self.default_enable_r33,
            "root_cause_params": {
                "alpha_rc": self.root_cause.alpha_rc,
                "tau_rc": self.root_cause.tau_rc,
                "beta": self.root_cause.beta,
                "gamma": self.root_cause.gamma,
                "k_max": self.root_cause.k_max,
            },
            "artifact_sha256": artifact_hashes,
        }
        m_path = out_dir / "pipeline_manifest.json"
        tmp = m_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, m_path)
        return out_dir

    @classmethod
    def load(
        cls,
        bundle_dir: Path,
        cfg: IP3Config,
        *,
        rule_engine: RuleEngineProtocol,
    ) -> ReliabilityPipeline:
        """Reload ReliabilityPipeline and verify config_hash and rules_sha256 provenance."""
        m_path = bundle_dir / "pipeline_manifest.json"
        manifest = json.loads(m_path.read_text(encoding="utf-8"))
        if manifest["config_hash"] != cfg.config_hash:
            raise ValueError(
                f"Config hash mismatch loading ReliabilityPipeline: {manifest['config_hash']} != {cfg.config_hash}"
            )
        if manifest["rules_sha256"] != rule_engine.rules_sha256:
            raise ValueError(
                f"Rules SHA-256 mismatch loading ReliabilityPipeline: "
                f"{manifest['rules_sha256']} != {rule_engine.rules_sha256}"
            )

        cond = ConditionalRegressorSuite.load(bundle_dir / "conditional", cfg)
        conf = ConformalSuite.load(bundle_dir / "conformal.joblib", cfg)
        comb = ReliabilityCombiner.load(bundle_dir / "combiner.joblib", cfg)
        dag = build_feature_dependency_dag(cfg)
        rcp = manifest["root_cause_params"]
        rc = RootCauseAttributor(
            dag,
            alpha_rc=rcp["alpha_rc"],
            tau_rc=rcp["tau_rc"],
            beta=rcp["beta"],
            gamma=rcp["gamma"],
            k_max=rcp["k_max"],
        )
        return cls(
            cfg=cfg,
            rule_engine=rule_engine,
            conditional_suite=cond,
            conformal_suite=conf,
            dag=dag,
            root_cause=rc,
            combiner=comb,
            default_conformal_method=manifest["default_conformal_method"],
            default_w_cap=manifest["default_w_cap"],
            default_enable_r33=manifest["default_enable_r33"],
            git_commit=manifest.get("git_commit", "unknown"),
        )


def score_scenario_with_clean_cache(
    pipeline: ReliabilityPipeline,
    injection_result: InjectionResult,
    clean_output: ReliabilityOutput,
    *,
    enable_r33: bool | None = None,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    allow_extra_metadata: bool = False,
) -> ReliabilityOutput:
    """Bit-exact injected-slice scoring: reuse clean_output on untouched rows and score ONLY injected rows."""
    inj_mask = np.asarray(injection_result.is_injected_row, dtype=bool)
    n_rows = len(inj_mask)
    if clean_output.r_matrix.shape[0] != n_rows:
        raise ValueError(
            f"clean_output row count ({clean_output.r_matrix.shape[0]}) != injection row count ({n_rows})."
        )

    r_mat = clean_output.r_matrix.copy()
    u_score = clean_output.u_score.copy()
    p_full = clean_output.p_values_full.copy()
    p_cross = clean_output.p_values_cross.copy()
    g_hat = clean_output.g_hat.copy()
    sigma_hat = clean_output.sigma_hat.copy()
    intervals = clean_output.conformal_intervals_95.copy()
    top3_feat = list(clean_output.root_cause_top3_features)
    top3_grp = list(clean_output.root_cause_top3_groups)
    prov = dict(clean_output.provenance)

    inj_idx = np.flatnonzero(inj_mask)
    if inj_idx.size > 0:
        sub_df = injection_result.corrupted_df.iloc[inj_idx]
        sub_out = pipeline.score_batch(
            sub_df,
            enable_r33=enable_r33,
            conformal_method=conformal_method,
            w_cap=w_cap,
            allow_extra_metadata=allow_extra_metadata,
        )
        r_mat[inj_idx] = sub_out.r_matrix
        u_score[inj_idx] = sub_out.u_score
        p_full[inj_idx] = sub_out.p_values_full
        p_cross[inj_idx] = sub_out.p_values_cross
        g_hat[inj_idx] = sub_out.g_hat
        sigma_hat[inj_idx] = sub_out.sigma_hat
        intervals[inj_idx] = sub_out.conformal_intervals_95
        for pos, row_i in enumerate(inj_idx.tolist()):
            top3_feat[row_i] = sub_out.root_cause_top3_features[pos]
            top3_grp[row_i] = sub_out.root_cause_top3_groups[pos]
        prov = dict(sub_out.provenance)

    return ReliabilityOutput(
        feature_names_66=clean_output.feature_names_66,
        r_matrix=r_mat,
        u_score=u_score,
        p_values_full=p_full,
        p_values_cross=p_cross,
        g_hat=g_hat,
        sigma_hat=sigma_hat,
        conformal_intervals_95=intervals,
        root_cause_top3_features=top3_feat,
        root_cause_top3_groups=top3_grp,
        non_verifiable_features=clean_output.non_verifiable_features,
        provenance=prov,
    )
