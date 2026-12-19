"""Pinned configuration loader, provenance hashing, and feature-set partition guards for IP3 (D-IP3-1..D-IP3-6)."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sezgi.ip2.features import assert_no_forbidden_columns, get_verifiability_sets


@dataclass(frozen=True)
class IP3Config:
    """Immutable configuration pinning IP3 feature partitions, conformal rules, and H2 gates."""

    version: str
    design_revision: str
    extractor_a_version: str
    extractor_b_version: str
    dataset_version: str
    seeds: list[int]
    protocol_column: str
    verifiable_66: tuple[str, ...]
    non_verifiable_10: tuple[str, ...]
    constant_zero_urg_3: tuple[str, ...]
    active_targets_63: tuple[str, ...]
    clique_t_groups: tuple[str, ...]
    clique_t_27: tuple[str, ...]
    non_temporal_verifiable_39: tuple[str, ...]
    schema_universe_67: tuple[str, ...]
    clique_t_schema_40: tuple[str, ...]
    gbdt_universe_64: tuple[str, ...]
    clique_t_gbdt_predictors_37: tuple[str, ...]
    verifiable_groups: dict[str, tuple[str, ...]]
    expected_rule_count: int
    r33_real_default: bool
    r33_synthetic_primary: bool
    r33_synthetic_sensitivity: bool
    clean_train_max_non_e6_fpr: float
    oof_folds: int
    group_col: str
    max_train_rows: int
    mean_n_estimators: int
    mean_max_depth: int
    mean_learning_rate: float
    scale_n_estimators: int
    scale_max_depth: int
    scale_learning_rate: float
    min_sigma_iqr_fraction: float
    min_sigma_floor: float
    conformal_reference_method: str
    conformal_methods: tuple[str, ...]
    c1_n_min_group: int
    c2_default_w_cap: float
    c2_w_cap_grid: tuple[float, ...]
    c2_ess_min_group: float
    c2_theoretical_status: str
    c2_is_theoretically_guaranteed: bool
    conformal_alphas: tuple[float, ...]
    root_cause_alpha_rc: float
    root_cause_tau_rc: float
    root_cause_beta: float
    root_cause_gamma: float
    root_cause_k_max: int
    combiner_c_grid: tuple[float, ...]
    combiner_forbid_isotonic: bool
    combiner_allowed_post_calibrators: tuple[str, ...]
    synthetic_auroc_target: float
    synthetic_hit_rate_at_3_target: float
    t1_real_unbiased_feasibility_auroc: float
    forbid_merging_synthetic_and_real: bool
    primary_real_sample_kind: str
    exploratory_real_sample_kind: str
    t1_forbid_test_access: bool
    t1_pilot_seed: int
    t1_pilot_rates: tuple[float, ...]
    bootstrap_cluster_col: str
    bootstrap_t1_resamples: int
    bootstrap_t2_resamples: int
    bootstrap_keep_scenarios_same_cluster: bool
    paths: dict[str, Path]
    config_hash: str


def compute_config_hash(path: Path) -> str:
    """Return SHA-256 hex digest of the raw configuration YAML bytes."""
    if not path.exists():
        raise FileNotFoundError(f"IP3 config file not found: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _require_nonempty_list(raw: dict[str, Any], key: str) -> list[Any]:
    val = raw.get(key)
    if not isinstance(val, list) or len(val) == 0:
        raise ValueError(f"IP3 config key '{key}' must be a non-empty list.")
    return val


def _parse_w_cap(value: Any) -> float:
    if isinstance(value, str) and value.strip().lower() in {".inf", "inf", "infinity"}:
        return float("inf")
    parsed = float(value)
    if math.isnan(parsed) or parsed <= 0.0:
        raise ValueError(f"c2_w_cap must be > 0 or inf, got {value!r}")
    return parsed


def _load_verifiable_groups(contract_path: Path) -> dict[str, tuple[str, ...]]:
    raw = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    grouped: dict[str, list[str]] = {}
    for entry in raw["features"]:
        if entry.get("role") == "feature" and bool(entry.get("verifiable")):
            grouped.setdefault(str(entry["group"]), []).append(str(entry["name"]))
    return {group: tuple(cols) for group, cols in grouped.items()}


def load_ip3_config(path: Path) -> IP3Config:
    """Load, cross-check against feature_contract.yaml, and validate the pinned IP3 YAML config."""
    if not path.exists():
        raise FileNotFoundError(f"IP3 config file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("IP3 config must be a YAML mapping.")

    prov = raw["provenance"]
    feat_cfg = raw["features"]
    rules_cfg = raw["rules"]
    cond_cfg = raw["conditional"]
    conf_cfg = raw["conformal"]
    rc_cfg = raw["root_cause"]
    comb_cfg = raw["combiner"]
    h2_cfg = raw["h2_criteria"]
    eval_cfg = raw["evaluation"]
    paths = {str(k): Path(v) for k, v in raw["paths"].items()}

    contract_path = paths["feature_contract"]
    verifiable_list, non_verifiable_list = get_verifiability_sets(contract_path)
    verifiable_66 = tuple(verifiable_list)
    non_verifiable_10 = tuple(non_verifiable_list)
    verifiable_groups = _load_verifiable_groups(contract_path)

    if len(verifiable_66) != 66 or len(non_verifiable_10) != 10:
        raise ValueError(
            f"Expected 66 verifiable and 10 non-verifiable features, got "
            f"{len(verifiable_66)} and {len(non_verifiable_10)}."
        )

    protocol_col = str(feat_cfg["protocol_column"])
    urg_3 = tuple(str(c) for c in _require_nonempty_list(feat_cfg, "constant_zero_urg_features"))
    clique_t_groups = tuple(str(g) for g in _require_nonempty_list(feat_cfg, "clique_t_groups"))
    clique_t_27 = tuple(str(c) for c in _require_nonempty_list(feat_cfg, "clique_t_features"))

    # Verify URG and Clique T invariants strictly against contracts/feature_contract.yaml
    ver_set = set(verifiable_66)
    urg_set = set(urg_3)
    clique_t_set = set(clique_t_27)

    if len(urg_3) != 3 or not (urg_set < ver_set):
        raise ValueError(f"Expected 3 verifiable URG features, got {urg_3}")
    if len(clique_t_27) != 27 or len(clique_t_set) != 27 or not (clique_t_set < ver_set):
        raise ValueError(f"Expected 27 unique verifiable Clique T features, got {len(clique_t_27)}")
    if not clique_t_set.isdisjoint(urg_set):
        raise ValueError("Clique T must be disjoint from constant-zero URG features.")

    expected_clique_t: set[str] = set()
    for grp in clique_t_groups:
        if grp not in verifiable_groups:
            raise ValueError(f"Unknown Clique T group '{grp}' not in feature_contract.yaml.")
        expected_clique_t.update(verifiable_groups[grp])
    if clique_t_set != expected_clique_t:
        raise ValueError(
            f"Clique T feature list mismatch with groups {clique_t_groups}: "
            f"diff={clique_t_set ^ expected_clique_t}"
        )

    # Exact partitions separating 67/40 schema contract from 64/37 active GBDT matrices (URG excluded!)
    active_targets_63 = tuple(f for f in verifiable_66 if f not in urg_set)
    non_temporal_verifiable_39 = tuple(f for f in verifiable_66 if f not in clique_t_set)
    schema_universe_67 = verifiable_66 + (protocol_col,)
    clique_t_schema_40 = non_temporal_verifiable_39 + (protocol_col,)
    gbdt_universe_64 = active_targets_63 + (protocol_col,)
    clique_t_gbdt_predictors_37 = tuple(
        f for f in active_targets_63 if f not in clique_t_set
    ) + (protocol_col,)

    # Belt-and-suspenders leakage & cardinality assertions
    assert_no_forbidden_columns(schema_universe_67)
    assert_no_forbidden_columns(gbdt_universe_64)
    if len(active_targets_63) != 63 or len(non_temporal_verifiable_39) != 39:
        raise ValueError("Invalid verifiable feature partition cardinalities.")
    if len(schema_universe_67) != 67 or len(clique_t_schema_40) != 40:
        raise ValueError("Invalid schema contract partition cardinalities.")
    if len(gbdt_universe_64) != 64 or len(clique_t_gbdt_predictors_37) != 37:
        raise ValueError("Invalid GBDT predictor partition cardinalities.")

    # D-IP3-3: Enforce honest exploratory classification of C2 at config load time
    c2_status = str(conf_cfg["c2_theoretical_status"])
    c2_guaranteed = bool(conf_cfg["c2_is_theoretically_guaranteed"])
    if c2_guaranteed or c2_status != "exploratory_heuristic":
        raise ValueError(
            "D-IP3-3 violation: C2 must be classified as 'exploratory_heuristic' "
            "with c2_is_theoretically_guaranteed=False."
        )

    if not bool(comb_cfg["forbid_isotonic"]) or "isotonic" in {
        str(m).lower() for m in comb_cfg.get("allowed_post_calibrators", [])
    }:
        raise ValueError("IP3 combiner forbids IsotonicRegression calibration (IP2 plateau distortion lesson).")

    c2_w_cap_grid = tuple(_parse_w_cap(v) for v in _require_nonempty_list(conf_cfg, "c2_w_cap_grid"))

    return IP3Config(
        version=str(raw["version"]),
        design_revision=str(prov["design_revision"]),
        extractor_a_version=str(prov["extractor_a_version"]),
        extractor_b_version=str(prov["extractor_b_version"]),
        dataset_version=str(prov["dataset_version"]),
        seeds=[int(s) for s in _require_nonempty_list(raw, "seeds")],
        protocol_column=protocol_col,
        verifiable_66=verifiable_66,
        non_verifiable_10=non_verifiable_10,
        constant_zero_urg_3=urg_3,
        active_targets_63=active_targets_63,
        clique_t_groups=clique_t_groups,
        clique_t_27=clique_t_27,
        non_temporal_verifiable_39=non_temporal_verifiable_39,
        schema_universe_67=schema_universe_67,
        clique_t_schema_40=clique_t_schema_40,
        gbdt_universe_64=gbdt_universe_64,
        clique_t_gbdt_predictors_37=clique_t_gbdt_predictors_37,
        verifiable_groups=verifiable_groups,
        expected_rule_count=int(rules_cfg["expected_rule_count"]),
        r33_real_default=bool(rules_cfg["r33_real_default"]),
        r33_synthetic_primary=bool(rules_cfg["r33_synthetic_primary"]),
        r33_synthetic_sensitivity=bool(rules_cfg["r33_synthetic_sensitivity"]),
        clean_train_max_non_e6_fpr=float(rules_cfg["clean_train_max_non_e6_fpr"]),
        oof_folds=int(cond_cfg["oof_folds"]),
        group_col=str(cond_cfg["group_col"]),
        max_train_rows=int(cond_cfg["max_train_rows"]),
        mean_n_estimators=int(cond_cfg["mean_n_estimators"]),
        mean_max_depth=int(cond_cfg["mean_max_depth"]),
        mean_learning_rate=float(cond_cfg["mean_learning_rate"]),
        scale_n_estimators=int(cond_cfg["scale_n_estimators"]),
        scale_max_depth=int(cond_cfg["scale_max_depth"]),
        scale_learning_rate=float(cond_cfg["scale_learning_rate"]),
        min_sigma_iqr_fraction=float(cond_cfg["min_sigma_iqr_fraction"]),
        min_sigma_floor=float(cond_cfg["min_sigma_floor"]),
        conformal_reference_method=str(conf_cfg["reference_method"]),
        conformal_methods=tuple(str(m) for m in _require_nonempty_list(conf_cfg, "methods")),
        c1_n_min_group=int(conf_cfg["c1_n_min_group"]),
        c2_default_w_cap=_parse_w_cap(conf_cfg["c2_default_w_cap"]),
        c2_w_cap_grid=c2_w_cap_grid,
        c2_ess_min_group=float(conf_cfg["c2_ess_min_group"]),
        c2_theoretical_status=c2_status,
        c2_is_theoretically_guaranteed=c2_guaranteed,
        conformal_alphas=tuple(float(a) for a in _require_nonempty_list(conf_cfg, "alphas")),
        root_cause_alpha_rc=float(rc_cfg["alpha_rc"]),
        root_cause_tau_rc=float(rc_cfg["tau_rc"]),
        root_cause_beta=float(rc_cfg["beta"]),
        root_cause_gamma=float(rc_cfg["gamma"]),
        root_cause_k_max=int(rc_cfg["k_max"]),
        combiner_c_grid=tuple(float(c) for c in _require_nonempty_list(comb_cfg, "c_grid")),
        combiner_forbid_isotonic=bool(comb_cfg["forbid_isotonic"]),
        combiner_allowed_post_calibrators=tuple(
            str(m) for m in _require_nonempty_list(comb_cfg, "allowed_post_calibrators")
        ),
        synthetic_auroc_target=float(h2_cfg["synthetic_auroc_target"]),
        synthetic_hit_rate_at_3_target=float(h2_cfg["synthetic_hit_rate_at_3_target"]),
        t1_real_unbiased_feasibility_auroc=float(h2_cfg["t1_real_unbiased_feasibility_auroc"]),
        forbid_merging_synthetic_and_real=bool(h2_cfg["forbid_merging_synthetic_and_real"]),
        primary_real_sample_kind=str(h2_cfg["primary_real_sample_kind"]),
        exploratory_real_sample_kind=str(h2_cfg["exploratory_real_sample_kind"]),
        t1_forbid_test_access=bool(eval_cfg["t1_forbid_test_access"]),
        t1_pilot_seed=int(eval_cfg["t1_pilot_seed"]),
        t1_pilot_rates=tuple(float(r) for r in _require_nonempty_list(eval_cfg, "t1_pilot_rates")),
        bootstrap_cluster_col=str(eval_cfg["bootstrap_cluster_col"]),
        bootstrap_t1_resamples=int(eval_cfg["bootstrap_t1_resamples"]),
        bootstrap_t2_resamples=int(eval_cfg["bootstrap_t2_resamples"]),
        bootstrap_keep_scenarios_same_cluster=bool(eval_cfg["bootstrap_keep_scenarios_same_cluster"]),
        paths=paths,
        config_hash=compute_config_hash(path),
    )


def get_full_gbdt_predictors_for(target: str, cfg: IP3Config) -> tuple[str, ...]:
    """Return the exact 63 active GBDT predictors for full-(x_-j) target j (target & URG excluded)."""
    if target not in cfg.active_targets_63:
        raise ValueError(
            f"Feature '{target}' is not an active GBDT target "
            "(URG features use R10; non-verifiable features are excluded)."
        )
    predictors = tuple(c for c in cfg.gbdt_universe_64 if c != target)
    # Guard against target leakage, URG leakage, and non-verifiable leakage
    if target in predictors or len(predictors) != 63:
        raise ValueError(f"Invalid full GBDT predictor set constructed for '{target}'.")
    if not set(cfg.constant_zero_urg_3).isdisjoint(predictors):
        raise ValueError(f"URG feature leaked into full GBDT predictors for '{target}'.")
    if not set(cfg.non_verifiable_10).isdisjoint(predictors):
        raise ValueError(f"Non-verifiable feature leaked into full GBDT predictors for '{target}'.")
    return predictors


def get_cross_gbdt_predictors_for(target: str, cfg: IP3Config) -> tuple[str, ...]:
    """Return the exact 37 active non-temporal GBDT predictors for Clique T target j (Clique T & URG excluded)."""
    if target not in cfg.clique_t_27:
        raise ValueError(
            f"Feature '{target}' is not in fixed Clique T (27 time/rate features)."
        )
    predictors = cfg.clique_t_gbdt_predictors_37
    if target in predictors or len(predictors) != 37:
        raise ValueError(f"Invalid cross-group GBDT predictor set constructed for '{target}'.")
    if not set(cfg.clique_t_27).isdisjoint(predictors):
        raise ValueError(f"Clique T feature leaked into cross-group predictors for '{target}'.")
    if not set(cfg.constant_zero_urg_3).isdisjoint(predictors):
        raise ValueError(f"URG feature leaked into cross-group predictors for '{target}'.")
    if not set(cfg.non_verifiable_10).isdisjoint(predictors):
        raise ValueError(f"Non-verifiable feature leaked into cross-group predictors for '{target}'.")
    return predictors
