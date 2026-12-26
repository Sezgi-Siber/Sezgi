"""Phase-guarded IP3 data loaders, dpkt ground-truth builders, multi-scenario clustered bootstrap, and T1->T2 freeze gate."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from sezgi.ip2.features import FeatureReliabilityMasks, build_feature_reliability_masks
from sezgi.ip2.injection.base import InjectionSpec
from sezgi.ip2.injection.engine import generate_scenario_grid, run_injection
from sezgi.ip3.baselines import (
    FeatureZScoreBaseline,
    IsolationForestBaseline,
    MahalanobisBaseline,
)
from sezgi.ip3.combiner import ReliabilityCombiner, build_evidence_matrix
from sezgi.ip3.conditional import ConditionalRegressorSuite
from sezgi.ip3.config import IP3Config
from sezgi.ip3.conformal import ConformalSuite, select_conformal_method_on_val_select
from sezgi.ip3.dag import build_feature_dependency_dag
from sezgi.ip3.interfaces import ReliabilityOutput, RuleEngineProtocol, assert_no_test_split_in_t1
from sezgi.ip3.pipeline import (
    ReliabilityPipeline,
    current_git_commit,
    load_rule_engine_or_raise,
    score_scenario_with_clean_cache,
)
from sezgi.ip3.root_cause import RootCauseAttributor, combine_effective_p_values, compute_hit_rate_at_k


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_ip3_development_splits(
    cfg: IP3Config,
    *,
    include_splits: Sequence[str] = ("train", "val_select", "val_calib"),
    columns: Sequence[str] | None = None,
) -> pd.DataFrame:
    """Load ONLY T1 development splits (train/val_select/val_calib), filtering out 'test' prior to Parquet read."""
    requested = tuple(str(s).strip().lower() for s in include_splits)
    assert_no_test_split_in_t1(requested)
    valid_dev = {"train", "val_select", "val_calib"}
    unknown = set(requested) - valid_dev
    if unknown:
        raise ValueError(f"Unknown development split(s): {sorted(unknown)}. Expected subset of {sorted(valid_dev)}.")

    raw_weekly_splits: list[str] = []
    if "train" in requested:
        raw_weekly_splits.append("train")
    if "val_select" in requested or "val_calib" in requested:
        raw_weekly_splits.append("val")

    read_cols: list[str] | None = None
    if columns is not None:
        base_cols = list(columns)
        for req_col in ("weekly_pair_id", "weekly_split"):
            if req_col not in base_cols:
                base_cols.append(req_col)
        read_cols = base_cols

    df = pd.read_parquet(
        cfg.paths["weekly_dataset"],
        columns=read_cols,
        filters=[("weekly_split", "in", raw_weekly_splits)],
    )
    if "test" in set(df["weekly_split"].astype(str).str.lower()):
        raise RuntimeError("Invariant breach: 'test' row appeared inside T1 development loader.")

    val_part = pd.read_parquet(cfg.paths["val_partition"])
    # Resolve four_way_split using frozen IP2 K2 val_partition
    part_col = "four_way_split" if "four_way_split" in val_part.columns else "val_subsplit"
    part_map = dict(zip(val_part["weekly_pair_id"].astype(str), val_part[part_col].astype(str)))
    four_way = df["weekly_split"].astype(str).to_numpy(dtype=object).copy()
    is_val = df["weekly_split"].astype(str).to_numpy() == "val"
    if is_val.any():
        val_pids = df.loc[is_val, "weekly_pair_id"].astype(str).to_numpy()
        four_way[is_val] = [part_map.get(pid, "val_unknown") for pid in val_pids]
    df["four_way_split"] = four_way

    df = df[df["four_way_split"].isin(requested)].reset_index(drop=True)
    assert_no_test_split_in_t1(df["four_way_split"].unique())
    return df


def build_real_error_eval_table(
    verified_errors_df: pd.DataFrame,
    dataset_meta_df: pd.DataFrame,
    cfg: IP3Config,
    *,
    split_name: str,
    extractor: str = "extractor_a",
    allow_test_unlock: bool = False,
) -> dict[str, dict[str, Any]]:
    """Build separate unbiased (primary) and error_enriched (exploratory) ground-truth tables strictly from dpkt."""
    split_norm = str(split_name).strip().lower()
    if split_norm == "test" and not allow_test_unlock:
        raise PermissionError(
            "Accessing 'test' dpkt error labels is blocked during T1. "
            "Verify T1 freeze manifest and set allow_test_unlock=True only in one-shot T2."
        )
    ext_norm = str(extractor).strip().lower()
    if ext_norm not in {"extractor_a", "extractor_b"}:
        raise ValueError(f"Unknown extractor {extractor!r}. Expected 'extractor_a' or 'extractor_b'.")

    meta = dataset_meta_df.loc[
        dataset_meta_df["four_way_split"].astype(str).str.lower() == split_norm,
        ["weekly_pair_id", "weekly_group_id"],
    ].drop_duplicates(subset=["weekly_pair_id"])
    split_pids = set(meta["weekly_pair_id"].astype(str))
    pid_to_group = dict(zip(meta["weekly_pair_id"].astype(str), meta["weekly_group_id"].astype(str)))

    sub = verified_errors_df[
        (verified_errors_df["extractor"].astype(str).str.lower() == ext_norm)
        & (verified_errors_df["weekly_pair_id"].astype(str).isin(split_pids))
        & (verified_errors_df["feature"].isin(cfg.verifiable_66))
    ].copy()

    feat_to_idx = {f: j for j, f in enumerate(cfg.verifiable_66)}
    out: dict[str, dict[str, Any]] = {}

    for stratum in ("unbiased", "error_enriched"):
        s_df = sub[sub["sample_kind"].astype(str).str.lower() == stratum]
        pair_ids = sorted(s_df["weekly_pair_id"].astype(str).unique().tolist())
        n_pairs = len(pair_ids)
        pid_to_row = {pid: i for i, pid in enumerate(pair_ids)}

        # -1 denotes masked/excluded cell (needs_review or missing); 0=clean, 1=dpkt-verified error
        y_mat = np.full((n_pairs, len(cfg.verifiable_66)), -1, dtype=np.int8)
        n_nr = 0
        for row in s_df.itertuples(index=False):
            i = pid_to_row[str(row.weekly_pair_id)]
            j = feat_to_idx[str(row.feature)]
            usable = bool(row.usable_as_error_label) and not bool(row.needs_review)
            if not usable:
                y_mat[i, j] = -1
                n_nr += 1
            else:
                y_mat[i, j] = 1 if bool(row.is_error) else 0

        group_ids = np.array([pid_to_group[pid] for pid in pair_ids], dtype=object)
        n_usable = int(np.sum(y_mat >= 0))
        n_err = int(np.sum(y_mat == 1))
        out[stratum] = {
            "extractor": ext_norm,
            "split_name": split_norm,
            "sample_kind": stratum,
            "role": "primary_real_validation" if stratum == "unbiased" else "exploratory_error_enriched",
            "pair_ids": pair_ids,
            "group_ids": group_ids,
            "y_matrix": y_mat,
            "n_pairs": n_pairs,
            "n_sessions": int(len(set(group_ids.tolist()))),
            "n_flows": n_pairs,
            "n_total_cells": n_pairs * len(cfg.verifiable_66),
            "n_usable_cells": n_usable,
            "n_error_cells": n_err,
            "n_needs_review_cells": n_nr,
        }
    return out


def clustered_bootstrap_auroc(
    y_true: np.ndarray,
    y_score: np.ndarray,
    cluster_ids: np.ndarray,
    *,
    n_resamples: int = 2000,
    seed: int = 42,
    confidence: float = 0.95,
) -> dict[str, Any]:
    """Session-clustered bootstrap keeping all 66 cells and all scenarios of a base session in one cluster."""
    y = np.asarray(y_true, dtype=np.int8).reshape(-1)
    s = np.asarray(y_score, dtype=np.float64).reshape(-1)
    c = np.asarray(cluster_ids, dtype=object).reshape(-1)
    if not (y.size == s.size == c.size):
        raise ValueError("y_true, y_score, and cluster_ids must have identical length.")

    valid = (y >= 0) & np.isfinite(s)
    y = (y[valid] > 0).astype(np.int8)
    s = s[valid]
    c = c[valid]

    n_obs = int(y.size)
    if n_obs == 0 or len(np.unique(y)) < 2:
        return {
            "point_estimate": float("nan"),
            "ci_low": float("nan"),
            "ci_high": float("nan"),
            "n_clusters": int(len(np.unique(c))),
            "n_observations": n_obs,
            "n_valid_resamples": 0,
            "n_skipped_single_class": int(n_resamples),
        }

    point = float(roc_auc_score(y, s))

    # Group observation indices by unique session cluster ID
    uniq_clusters, inv = np.unique(c, return_inverse=True)
    n_clusters = int(len(uniq_clusters))
    order = np.argsort(inv, kind="mergesort")
    sorted_inv = inv[order]
    boundaries = np.flatnonzero(np.diff(sorted_inv)) + 1
    starts = np.concatenate([[0], boundaries])
    ends = np.concatenate([boundaries, [n_obs]])
    cluster_slices = [order[st:en] for st, en in zip(starts, ends)]

    rng = np.random.default_rng(seed)
    boot_vals: list[float] = []
    skipped = 0
    for _ in range(int(n_resamples)):
        drawn_clusters = rng.integers(0, n_clusters, size=n_clusters)
        idx = np.concatenate([cluster_slices[k] for k in drawn_clusters])
        yb = y[idx]
        if yb.min() == yb.max():
            skipped += 1
            continue
        boot_vals.append(float(roc_auc_score(yb, s[idx])))

    alpha_half = 0.5 * (1.0 - float(confidence))
    if boot_vals:
        arr = np.asarray(boot_vals, dtype=np.float64)
        ci_lo = float(np.quantile(arr, alpha_half))
        ci_hi = float(np.quantile(arr, 1.0 - alpha_half))
    else:
        ci_lo = ci_hi = float("nan")

    return {
        "point_estimate": point,
        "ci_low": ci_lo,
        "ci_high": ci_hi,
        "n_clusters": n_clusters,
        "n_observations": n_obs,
        "n_valid_resamples": len(boot_vals),
        "n_skipped_single_class": skipped,
    }


def holm_bonferroni_adjust(p_values: Sequence[float]) -> np.ndarray:
    """Apply step-down Holm-Bonferroni family-wise error adjustment."""
    p = np.asarray(p_values, dtype=np.float64)
    m = p.size
    if m == 0:
        return np.zeros(0, dtype=np.float64)
    order = np.argsort(p, kind="mergesort")
    adj_sorted = np.empty(m, dtype=np.float64)
    running_max = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, p[idx] * (m - rank))
        running_max = max(running_max, val)
        adj_sorted[rank] = running_max
    out = np.empty(m, dtype=np.float64)
    out[order] = adj_sorted
    return out


def write_freeze_manifest(
    cfg: IP3Config,
    pipeline_dir: Path,
    out_path: Path,
) -> dict[str, Any]:
    """Cryptographically freeze T1 code, config, rules contract, and pipeline artifacts prior to T2 test unlock."""
    if not pipeline_dir.exists():
        raise FileNotFoundError(f"Pipeline directory not found for freeze manifest: {pipeline_dir}")

    frozen_files: dict[str, str] = {
        "configs/ip3.yaml": _sha256_file(Path("configs/ip3.yaml")),
        "contracts/feature_contract.yaml": _sha256_file(cfg.paths["feature_contract"]),
    }
    rules_contract = cfg.paths["consistency_rules_contract"]
    if rules_contract.exists():
        frozen_files["contracts/consistency_rules.yaml"] = _sha256_file(rules_contract)

    pipeline_files: dict[str, str] = {}
    for p in sorted(pipeline_dir.rglob("*")):
        if p.is_file():
            pipeline_files[p.relative_to(pipeline_dir).as_posix()] = _sha256_file(p)

    manifest = {
        "schema_version": "1.0",
        "git_commit": current_git_commit(),
        "config_hash": cfg.config_hash,
        "frozen_repo_files_sha256": frozen_files,
        "pipeline_artifacts_sha256": pipeline_files,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, out_path)
    return manifest


def verify_freeze_manifest(
    manifest_path: Path,
    cfg: IP3Config,
    pipeline_dir: Path,
) -> dict[str, Any]:
    """Verify every SHA-256 hash in the T1 freeze manifest; fail closed on ANY modification."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"T1 freeze manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("config_hash") != cfg.config_hash:
        raise ValueError(
            f"Freeze manifest config_hash mismatch: {manifest.get('config_hash')} != {cfg.config_hash}"
        )

    for rel_str, expected_sha in manifest.get("frozen_repo_files_sha256", {}).items():
        p = Path(rel_str)
        if not p.exists():
            raise ValueError(f"Frozen file missing: {p}")
        actual = _sha256_file(p)
        if actual != expected_sha:
            raise ValueError(f"SHA-256 mismatch on frozen file {p}: {actual} != {expected_sha}")

    for rel_str, expected_sha in manifest.get("pipeline_artifacts_sha256", {}).items():
        p = pipeline_dir / rel_str
        if not p.exists():
            raise ValueError(f"Frozen pipeline artifact missing: {p}")
        actual = _sha256_file(p)
        if actual != expected_sha:
            raise ValueError(f"SHA-256 mismatch on frozen pipeline artifact {p}: {actual} != {expected_sha}")

    return {
        "verified": True,
        "git_commit": manifest.get("git_commit"),
        "n_verified_artifacts": len(manifest.get("pipeline_artifacts_sha256", {})),
    }


def _evaluate_synthetic_scenarios(
    pipeline: ReliabilityPipeline,
    base_df: pd.DataFrame,
    group_ids: np.ndarray,
    specs: Sequence[InjectionSpec],
    *,
    reliability_masks: FeatureReliabilityMasks | None = None,
    enable_r33: bool = False,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    n_bootstrap: int = 2000,
    seed: int = 42,
) -> dict[str, Any]:
    """Run deterministic synthetic H2 scenarios via bit-exact clean-cache + multi-scenario clustered bootstrap."""
    clean_out: ReliabilityOutput = pipeline.score_batch(
        base_df,
        enable_r33=enable_r33,
        conformal_method=conformal_method,
        w_cap=w_cap,
    )
    feat_to_idx = {f: j for j, f in enumerate(pipeline.cfg.verifiable_66)}
    feat_to_group = {
        f: grp for grp, feats in pipeline.cfg.verifiable_groups.items() for f in feats
    }

    scenario_rows: list[dict[str, Any]] = []
    pooled_y_cells: list[np.ndarray] = []
    pooled_s_cells: list[np.ndarray] = []
    pooled_c_cells: list[np.ndarray] = []

    for spec in specs:
        inj = run_injection(base_df, spec, reliability_masks=reliability_masks)
        out = score_scenario_with_clean_cache(
            pipeline,
            inj,
            clean_out,
            enable_r33=enable_r33,
            conformal_method=conformal_method,
            w_cap=w_cap,
        )
        y_cell = np.zeros((len(base_df), len(pipeline.cfg.verifiable_66)), dtype=np.int8)
        inj_cols = [c for c in inj.injected_feature_columns if c in feat_to_idx]
        for c_name in inj_cols:
            y_cell[inj.is_injected_row, feat_to_idx[c_name]] = 1

        q_cell = 1.0 - out.r_matrix
        has_both_cell = y_cell.min() != y_cell.max()
        cell_auc = float(roc_auc_score(y_cell.reshape(-1), q_cell.reshape(-1))) if has_both_cell else float("nan")
        y_flow = inj.is_injected_row.astype(np.int8)
        flow_auc = float(roc_auc_score(y_flow, out.u_score)) if y_flow.min() != y_flow.max() else float("nan")

        inj_idx = np.flatnonzero(inj.is_injected_row)
        true_roots_f = [set(inj.root_cause_features) for _ in inj_idx]
        true_roots_g = [
            {feat_to_group[f] for f in inj.root_cause_features if f in feat_to_group}
            for _ in inj_idx
        ]
        pred_f = [out.root_cause_top3_features[i] for i in inj_idx]
        pred_g = [out.root_cause_top3_groups[i] for i in inj_idx]
        hit3_f = compute_hit_rate_at_k(pred_f, true_roots_f, k=3) if len(inj_idx) > 0 else float("nan")
        hit3_g = compute_hit_rate_at_k(pred_g, true_roots_g, k=3) if len(inj_idx) > 0 else float("nan")

        scenario_rows.append(
            {
                "scenario_id": spec.scenario_id,
                "error_type": spec.error_type,
                "rate_target": spec.rate,
                "rate_realized": inj.realized_rate,
                "severity": spec.severity,
                "mode": spec.mode,
                "arity": spec.arity,
                "seed": spec.seed,
                "r33_enabled": enable_r33,
                "cell_auroc": cell_auc,
                "flow_auroc": flow_auc,
                "hit_rate_at_3_feature": hit3_f,
                "hit_rate_at_3_group": hit3_g,
            }
        )

        # Keep all 66 cells and all scenarios of the same base session in the same cluster
        pooled_y_cells.append(y_cell.reshape(-1))
        pooled_s_cells.append(q_cell.reshape(-1))
        pooled_c_cells.append(np.repeat(group_ids, len(pipeline.cfg.verifiable_66)))

    boot = (
        clustered_bootstrap_auroc(
            np.concatenate(pooled_y_cells),
            np.concatenate(pooled_s_cells),
            np.concatenate(pooled_c_cells),
            n_resamples=n_bootstrap,
            seed=seed,
        )
        if pooled_y_cells
        else {"point_estimate": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"), "n_clusters": 0}
    )

    return {
        "synthetic_h2_scenarios": pd.DataFrame(scenario_rows),
        "synthetic_h2_pooled_cell_auroc_bootstrap": boot,
        "h2_binding_targets": {
            "synthetic_auroc_target": pipeline.cfg.synthetic_auroc_target,
            "synthetic_hit_rate_at_3_target": pipeline.cfg.synthetic_hit_rate_at_3_target,
        },
    }


def run_t1_pilot(
    pipeline: ReliabilityPipeline,
    val_select_df: pd.DataFrame,
    *,
    splits: np.ndarray,
    group_ids: np.ndarray,
    specs: Sequence[InjectionSpec],
    reliability_masks: FeatureReliabilityMasks | None = None,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    n_bootstrap: int | None = None,
) -> dict[str, Any]:
    """Run T1 val_select-only pilot strictly forbidding 'test' and never merging synthetic & real AUROCs."""
    assert_no_test_split_in_t1(splits)
    seen = {str(s).strip().lower() for s in splits}
    if seen != {"val_select"}:
        raise ValueError(f"run_t1_pilot accepts ONLY 'val_select' rows, got {sorted(seen)}.")

    eff_boot = pipeline.cfg.bootstrap_t1_resamples if n_bootstrap is None else int(n_bootstrap)
    synth = _evaluate_synthetic_scenarios(
        pipeline,
        val_select_df,
        group_ids=group_ids,
        specs=specs,
        reliability_masks=reliability_masks,
        enable_r33=pipeline.cfg.r33_synthetic_primary,
        conformal_method=conformal_method,
        w_cap=w_cap,
        n_bootstrap=eff_boot,
        seed=pipeline.cfg.t1_pilot_seed,
    )
    return {
        "phase": "T1_val_select_pilot_no_test",
        **synth,
    }


def run_t2_sealed_test(
    pipeline: ReliabilityPipeline,
    test_df: pd.DataFrame,
    *,
    splits: np.ndarray,
    group_ids: np.ndarray,
    specs: Sequence[InjectionSpec],
    frozen_manifest_path: Path,
    pipeline_dir: Path,
    reliability_masks: FeatureReliabilityMasks | None = None,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    n_bootstrap: int | None = None,
) -> dict[str, Any]:
    """One-shot sealed T2 test evaluation: cryptographically verifies T1 freeze manifest before unlocking test."""
    verify_res = verify_freeze_manifest(frozen_manifest_path, pipeline.cfg, pipeline_dir)
    seen = {str(s).strip().lower() for s in splits}
    if seen != {"test"}:
        raise ValueError(f"run_t2_sealed_test expects ONLY 'test' rows, got {sorted(seen)}.")

    eff_boot = pipeline.cfg.bootstrap_t2_resamples if n_bootstrap is None else int(n_bootstrap)
    synth = _evaluate_synthetic_scenarios(
        pipeline,
        test_df,
        group_ids=group_ids,
        specs=specs,
        reliability_masks=reliability_masks,
        enable_r33=pipeline.cfg.r33_synthetic_primary,
        conformal_method=conformal_method,
        w_cap=w_cap,
        n_bootstrap=eff_boot,
        seed=pipeline.cfg.t1_pilot_seed,
    )
    return {
        "phase": "T2_one_shot_sealed_test",
        "freeze_verification": verify_res,
        **synth,
    }


def build_t1_pilot_specs(cfg: IP3Config) -> list[InjectionSpec]:
    """Build deterministic 96-scenario T1 pilot grid (4 types x 2 rates x 3 severities x 2 modes x 2 arities x 1 seed)."""
    return generate_scenario_grid(
        error_types=["E1", "E3", "E4", "E5"],
        rates=list(cfg.t1_pilot_rates),
        severities=["low", "medium", "high"],
        modes=["raw", "physically_consistent"],
        arities=["single", "multi"],
        seeds=[int(cfg.t1_pilot_seed)],
    )


def build_t2_full_specs(cfg: IP3Config) -> list[InjectionSpec]:
    """Build deterministic 960-scenario T2 full grid (4 types x 4 rates x 3 severities x 2 modes x 2 arities x 5 seeds)."""
    return generate_scenario_grid(
        error_types=["E1", "E3", "E4", "E5"],
        rates=[0.01, 0.05, 0.10, 0.20],
        severities=["low", "medium", "high"],
        modes=["raw", "physically_consistent"],
        arities=["single", "multi"],
        seeds=[int(s) for s in cfg.seeds],
    )


def build_train_synthetic_combiner_dataset(
    train_df: pd.DataFrame,
    *,
    splits: np.ndarray,
    specs: Sequence[InjectionSpec],
    cfg: IP3Config,
    pair_ids: np.ndarray | None = None,
    reliability_masks: FeatureReliabilityMasks | None = None,
) -> tuple[pd.DataFrame, np.ndarray]:
    """Generate strictly train-only synthetic corrupted schema rows and Karar 1 masked (M, 66) cell labels."""
    seen = {str(s).strip().lower() for s in splits}
    if seen != {"train"}:
        raise ValueError(
            f"build_train_synthetic_combiner_dataset accepts ONLY 'train' rows, got {sorted(seen)}."
        )
    if not specs:
        raise ValueError("build_train_synthetic_combiner_dataset requires at least 1 InjectionSpec.")

    feat_to_idx = {f: j for j, f in enumerate(cfg.verifiable_66)}
    schema_cols = list(cfg.schema_universe_67)
    base_df = train_df.loc[:, schema_cols].copy()
    if pair_ids is not None:
        base_with_pid = base_df.copy()
        base_with_pid["weekly_pair_id"] = np.asarray(pair_ids, dtype=object)
    else:
        base_with_pid = base_df

    df_parts: list[pd.DataFrame] = []
    y_parts: list[np.ndarray] = []

    for spec in specs:
        inj = run_injection(base_with_pid, spec, reliability_masks=reliability_masks)
        corrupted_schema = inj.corrupted_df.loc[:, schema_cols].reset_index(drop=True)
        y_cell = np.zeros((len(corrupted_schema), len(cfg.verifiable_66)), dtype=np.int8)
        for col in inj.injected_feature_columns:
            if col in feat_to_idx:
                y_cell[inj.is_injected_row, feat_to_idx[col]] = 1

        # Apply Karar 1 masking: mask known natural_b_error / needs_review cells as -1
        if pair_ids is not None and reliability_masks is not None and reliability_masks.verified_pair_ids:
            verified = reliability_masks.verified_pair_ids
            for row_i, pid in enumerate(pair_ids):
                pid_s = str(pid)
                if pid_s not in verified:
                    continue
                for j, feat in enumerate(cfg.verifiable_66):
                    if reliability_masks.is_known_bad_or_ambiguous(pid_s, feat):
                        y_cell[row_i, j] = -1

        df_parts.append(corrupted_schema)
        y_parts.append(y_cell)

    return pd.concat(df_parts, ignore_index=True), np.vstack(y_parts)


def evaluate_real_error_split(
    pipeline: ReliabilityPipeline,
    features_df: pd.DataFrame,
    real_eval_table: dict[str, dict[str, Any]],
    *,
    enable_r33: bool = True,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    baselines: dict[str, Any] | None = None,
    n_bootstrap: int = 2000,
    seed: int = 42,
) -> dict[str, dict[str, Any]]:
    """Evaluate zero-shot real Extractor A/B performance strictly separating unbiased (primary) & error_enriched."""
    if "weekly_pair_id" not in features_df.columns:
        raise ValueError("features_df must contain 'weekly_pair_id' to align with dpkt real_eval_table.")

    indexed = features_df.drop_duplicates(subset=["weekly_pair_id"]).set_index(
        features_df.drop_duplicates(subset=["weekly_pair_id"])["weekly_pair_id"].astype(str)
    )
    schema_cols = list(pipeline.cfg.schema_universe_67)
    results: dict[str, dict[str, Any]] = {}

    for stratum in ("unbiased", "error_enriched"):
        if stratum not in real_eval_table:
            continue
        tbl = real_eval_table[stratum]
        pids: list[str] = list(tbl["pair_ids"])
        y_mat: np.ndarray = tbl["y_matrix"]
        group_ids: np.ndarray = tbl["group_ids"]

        if len(pids) == 0:
            results[stratum] = {
                **{k: v for k, v in tbl.items() if k not in {"pair_ids", "group_ids", "y_matrix"}},
                "r33_enabled": bool(enable_r33),
                "pilot_feasibility_threshold": pipeline.cfg.t1_real_unbiased_feasibility_auroc,
                "pilot_threshold_is_binding_h2_target": False,
                "sezgi_cell_auroc_bootstrap": {"point_estimate": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"), "n_clusters": 0},
                "sezgi_flow_auroc_bootstrap": {"point_estimate": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"), "n_clusters": 0},
                "baselines_flow_auroc": {},
                "baselines_cell_auroc": {},
            }
            continue

        aligned_schema = indexed.loc[pids, schema_cols].reset_index(drop=True)
        out = pipeline.score_batch(
            aligned_schema,
            enable_r33=enable_r33,
            conformal_method=conformal_method,
            w_cap=w_cap,
        )
        q_cell = 1.0 - out.r_matrix
        y_flow = np.any(y_mat == 1, axis=1).astype(np.int8)
        cell_clusters = np.repeat(group_ids, len(pipeline.cfg.verifiable_66))

        cell_boot = clustered_bootstrap_auroc(
            y_mat.reshape(-1),
            q_cell.reshape(-1),
            cell_clusters,
            n_resamples=n_bootstrap,
            seed=seed,
        )
        flow_boot = clustered_bootstrap_auroc(
            y_flow,
            out.u_score,
            group_ids,
            n_resamples=n_bootstrap,
            seed=seed,
        )

        bl_flow: dict[str, dict[str, Any]] = {}
        bl_cell: dict[str, dict[str, Any]] = {}
        if baselines:
            for bname, det in baselines.items():
                f_scores = det.score_flows(aligned_schema)
                bl_flow[bname] = clustered_bootstrap_auroc(
                    y_flow, f_scores, group_ids, n_resamples=n_bootstrap, seed=seed
                )
                if hasattr(det, "score_cells"):
                    c_scores = det.score_cells(aligned_schema)
                    bl_cell[bname] = clustered_bootstrap_auroc(
                        y_mat.reshape(-1),
                        c_scores.reshape(-1),
                        cell_clusters,
                        n_resamples=n_bootstrap,
                        seed=seed,
                    )

        results[stratum] = {
            **{k: v for k, v in tbl.items() if k not in {"pair_ids", "group_ids", "y_matrix"}},
            "r33_enabled": bool(enable_r33),
            "pilot_feasibility_threshold": pipeline.cfg.t1_real_unbiased_feasibility_auroc,
            "pilot_threshold_is_binding_h2_target": False,
            "meets_t1_pilot_feasibility": bool(
                np.isfinite(cell_boot["point_estimate"])
                and cell_boot["point_estimate"] >= pipeline.cfg.t1_real_unbiased_feasibility_auroc
            ),
            "sezgi_cell_auroc_bootstrap": cell_boot,
            "sezgi_flow_auroc_bootstrap": flow_boot,
            "baselines_flow_auroc": bl_flow,
            "baselines_cell_auroc": bl_cell,
        }
    return results


def evaluate_baselines_and_ablation(
    pipeline: ReliabilityPipeline,
    base_df: pd.DataFrame,
    *,
    group_ids: np.ndarray,
    specs: Sequence[InjectionSpec],
    baselines: dict[str, Any] | None = None,
    reliability_masks: FeatureReliabilityMasks | None = None,
    conformal_method: str | None = None,
    w_cap: float | None = None,
    n_bootstrap: int = 2000,
    seed: int = 42,
) -> pd.DataFrame:
    """Fair side-by-side paired session-clustered bootstrap & Holm-Bonferroni comparison across SEZGI arms & baselines."""
    schema_cols = list(pipeline.cfg.schema_universe_67)
    base_schema = base_df.loc[:, schema_cols].reset_index(drop=True)

    clean_off = pipeline.score_batch(
        base_schema, enable_r33=False, conformal_method=conformal_method, w_cap=w_cap
    )
    clean_on = pipeline.score_batch(
        base_schema, enable_r33=True, conformal_method=conformal_method, w_cap=w_cap
    )
    bl_clean: dict[str, np.ndarray] = {}
    if baselines:
        for bname, det in baselines.items():
            bl_clean[bname] = det.score_flows(base_schema)

    arm_names = ["sezgi_r33_off", "sezgi_r33_on"] + (list(baselines.keys()) if baselines else [])
    arm_scores: dict[str, list[np.ndarray]] = {a: [] for a in arm_names}
    pooled_y: list[np.ndarray] = []
    pooled_c: list[np.ndarray] = []

    for spec in specs:
        inj = run_injection(base_df, spec, reliability_masks=reliability_masks)
        out_off = score_scenario_with_clean_cache(
            pipeline, inj, clean_off, enable_r33=False, conformal_method=conformal_method, w_cap=w_cap
        )
        out_on = score_scenario_with_clean_cache(
            pipeline, inj, clean_on, enable_r33=True, conformal_method=conformal_method, w_cap=w_cap
        )
        arm_scores["sezgi_r33_off"].append(out_off.u_score.astype(np.float64))
        arm_scores["sezgi_r33_on"].append(out_on.u_score.astype(np.float64))

        if baselines:
            inj_idx = np.flatnonzero(inj.is_injected_row)
            sub_schema = inj.corrupted_df.loc[:, schema_cols].iloc[inj_idx]
            for bname, det in baselines.items():
                sc = bl_clean[bname].copy()
                if inj_idx.size > 0:
                    sc[inj_idx] = det.score_flows(sub_schema)
                arm_scores[bname].append(sc)

        pooled_y.append(inj.is_injected_row.astype(np.int8))
        pooled_c.append(np.asarray(group_ids, dtype=object))

    y_all = np.concatenate(pooled_y)
    c_all = np.concatenate(pooled_c)
    s_all = {a: np.concatenate(arm_scores[a]) for a in arm_names}

    # Pre-compute identical session-cluster slices for genuinely paired bootstrap resamples
    uniq_c, inv = np.unique(c_all, return_inverse=True)
    n_clusters = int(len(uniq_c))
    order = np.argsort(inv, kind="mergesort")
    sorted_inv = inv[order]
    boundaries = np.flatnonzero(np.diff(sorted_inv)) + 1
    starts = np.concatenate([[0], boundaries])
    ends = np.concatenate([boundaries, [y_all.size]])
    cluster_slices = [order[st:en] for st, en in zip(starts, ends)]

    rng = np.random.default_rng(seed)
    boot_mat: dict[str, list[float]] = {a: [] for a in arm_names}
    for _ in range(int(n_bootstrap)):
        drawn = rng.integers(0, n_clusters, size=n_clusters)
        idx = np.concatenate([cluster_slices[k] for k in drawn])
        yb = y_all[idx]
        if yb.min() == yb.max():
            continue
        for a in arm_names:
            boot_mat[a].append(float(roc_auc_score(yb, s_all[a][idx])))

    ref_arm = "sezgi_r33_off"
    ref_point = float(roc_auc_score(y_all, s_all[ref_arm])) if y_all.min() != y_all.max() else float("nan")
    ref_boot = np.asarray(boot_mat[ref_arm], dtype=np.float64)

    rows: list[dict[str, Any]] = []
    raw_p_idx: list[int] = []
    raw_p_vals: list[float] = []

    for a in arm_names:
        pt = float(roc_auc_score(y_all, s_all[a])) if y_all.min() != y_all.max() else float("nan")
        arr = np.asarray(boot_mat[a], dtype=np.float64)
        ci_lo = float(np.quantile(arr, 0.025)) if arr.size > 0 else float("nan")
        ci_hi = float(np.quantile(arr, 0.975)) if arr.size > 0 else float("nan")
        delta = pt - ref_point if (np.isfinite(pt) and np.isfinite(ref_point)) else float("nan")
        if a == ref_arm or arr.size == 0:
            p_val = float("nan")
        else:
            diffs = arr - ref_boot
            p_pos = float(np.mean(diffs >= 0.0))
            p_neg = float(np.mean(diffs <= 0.0))
            p_val = min(1.0, 2.0 * min(p_pos, p_neg))
            raw_p_idx.append(len(rows))
            raw_p_vals.append(p_val)

        rows.append(
            {
                "arm": a,
                "n_clusters": n_clusters,
                "n_observations": int(y_all.size),
                "flow_auroc": pt,
                "ci_low": ci_lo,
                "ci_high": ci_hi,
                "delta_vs_sezgi_r33_off": delta,
                "p_value_paired": p_val,
                "p_value_holm": float("nan"),
            }
        )

    if raw_p_vals:
        adj = holm_bonferroni_adjust(raw_p_vals)
        for row_idx, p_adj in zip(raw_p_idx, adj):
            rows[row_idx]["p_value_holm"] = float(p_adj)

    return pd.DataFrame(rows)


def orchestrate_t1_train(
    cfg: IP3Config,
    *,
    device: str = "auto",
    max_rows: int | None = None,
    out_dir: Path | None = None,
    reports_dir: Path | None = None,
) -> dict[str, Path]:
    """Train 63 full + 27 cross-group OOF GBDTs and 3 clean-train baselines strictly on 'train' split."""
    eff_out = out_dir if out_dir is not None else cfg.paths["models_dir"]
    eff_rep = reports_dir if reports_dir is not None else cfg.paths["reports_dir"]
    eff_out.mkdir(parents=True, exist_ok=True)
    eff_rep.mkdir(parents=True, exist_ok=True)

    cols = list(cfg.schema_universe_67) + ["weekly_pair_id", "weekly_group_id", "weekly_split", "day", "s3_verified"]
    train_df = load_ip3_development_splits(cfg, include_splits=("train",), columns=cols)
    ve_train = pd.read_parquet(cfg.paths["verified_errors"], filters=[("weekly_split", "==", "train")])
    masks = build_feature_reliability_masks(train_df, ve_train, cfg.paths["feature_contract"])

    suite = ConditionalRegressorSuite(cfg, device=device, seed=int(cfg.t1_pilot_seed))
    suite.fit(
        train_df,
        group_ids=train_df["weekly_group_id"].to_numpy(),
        pair_ids=train_df["weekly_pair_id"].to_numpy(),
        reliability_masks=masks,
        splits=train_df["four_way_split"].to_numpy(),
        day_series=train_df["day"].to_numpy(),
        max_rows=max_rows,
        checkpoint_dir=eff_out / "conditional_ckpt",
        resume=True,
    )
    cond_dir = suite.save(eff_out / "conditional")
    oof_csv = eff_rep / "ip3_conditional_oof_summary.csv"
    suite.oof_summary_df().to_csv(oof_csv, index=False)

    bl_dir = eff_out / "baselines"
    bl_dir.mkdir(parents=True, exist_ok=True)
    splits_tr = train_df["four_way_split"].to_numpy()
    pids_tr = train_df["weekly_pair_id"].to_numpy()
    gids_tr = train_df["weekly_group_id"].to_numpy()
    days_tr = train_df["day"].to_numpy()
    eff_max = int(max_rows) if max_rows is not None else cfg.max_train_rows

    z_path = FeatureZScoreBaseline(cfg).fit(
        train_df, splits=splits_tr, pair_ids=pids_tr, reliability_masks=masks
    ).save(bl_dir / "zscore.joblib")
    if_path = IsolationForestBaseline(cfg, seed=int(cfg.t1_pilot_seed), max_rows=eff_max).fit(
        train_df, splits=splits_tr, pair_ids=pids_tr, reliability_masks=masks, group_ids=gids_tr, day_series=days_tr
    ).save(bl_dir / "iforest.joblib")
    mh_path = MahalanobisBaseline(cfg, seed=int(cfg.t1_pilot_seed), max_rows=eff_max).fit(
        train_df, splits=splits_tr, pair_ids=pids_tr, reliability_masks=masks, group_ids=gids_tr, day_series=days_tr
    ).save(bl_dir / "mahalanobis.joblib")

    return {
        "conditional_dir": cond_dir,
        "oof_summary_csv": oof_csv,
        "zscore": z_path,
        "iforest": if_path,
        "mahalanobis": mh_path,
    }


def orchestrate_t1_calibrate(
    cfg: IP3Config,
    *,
    models_dir: Path | None = None,
    reports_dir: Path | None = None,
    rule_engine: RuleEngineProtocol | None = None,
) -> dict[str, Any]:
    """Fit C0/C1/C2 on val_calib, select method on val_select, train & save ReliabilityPipeline (ZERO test)."""
    eff_models = models_dir if models_dir is not None else cfg.paths["models_dir"]
    eff_rep = reports_dir if reports_dir is not None else cfg.paths["reports_dir"]
    eff_rep.mkdir(parents=True, exist_ok=True)

    engine = rule_engine if rule_engine is not None else load_rule_engine_or_raise(cfg, enable_r33=cfg.r33_synthetic_primary)
    cond = ConditionalRegressorSuite.load(eff_models / "conditional", cfg)
    cols = list(cfg.schema_universe_67) + ["weekly_pair_id", "weekly_group_id", "weekly_split", "day", "s3_verified"]
    dev_df = load_ip3_development_splits(cfg, include_splits=("val_calib", "val_select"), columns=cols)
    ve_val = pd.read_parquet(cfg.paths["verified_errors"], filters=[("weekly_split", "==", "val")])
    masks = build_feature_reliability_masks(dev_df, ve_val, cfg.paths["feature_contract"])

    vc_df = dev_df[dev_df["four_way_split"] == "val_calib"].reset_index(drop=True)
    vs_df = dev_df[dev_df["four_way_split"] == "val_select"].reset_index(drop=True)
    schema_cols = list(cfg.schema_universe_67)

    pred_vc = cond.predict(vc_df.loc[:, schema_cols])
    conf = ConformalSuite(cfg).fit(
        pred_vc.s_full,
        pred_vc.s_cross,
        vc_df[cfg.protocol_column].to_numpy(dtype=np.int64),
        vc_df["day"].to_numpy(),
        pair_ids_cal=vc_df["weekly_pair_id"].to_numpy(),
        reliability_masks=masks,
        splits=vc_df["four_way_split"].to_numpy(),
    )
    audit_csv = eff_rep / "ip3_conformal_calibration_audit.csv"
    conf.calibration_audit_df().to_csv(audit_csv, index=False)
    conf_path = conf.save(eff_models / "conformal.joblib")

    pred_vs = cond.predict(vs_df.loc[:, schema_cols])
    sel = select_conformal_method_on_val_select(
        conf,
        pred_vs.s_full,
        pred_vs.s_cross,
        vs_df[cfg.protocol_column].to_numpy(dtype=np.int64),
        vs_df["day"].to_numpy(),
        splits=vs_df["four_way_split"].to_numpy(),
    )
    sel_csv = eff_rep / "ip3_conformal_val_select_comparison.csv"
    sel["comparison_table"].to_csv(sel_csv, index=False)

    return {
        "conformal_path": conf_path,
        "conformal_audit_csv": audit_csv,
        "val_select_comparison_csv": sel_csv,
        "selected_method": sel["selected_method"],
        "selected_w_cap": sel["selected_w_cap"],
        "rule_engine_sha256": engine.rules_sha256,
    }
