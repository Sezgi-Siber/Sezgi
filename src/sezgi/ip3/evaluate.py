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

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip2.injection.base import InjectionSpec
from sezgi.ip2.injection.engine import run_injection
from sezgi.ip3.config import IP3Config
from sezgi.ip3.interfaces import ReliabilityOutput, assert_no_test_split_in_t1
from sezgi.ip3.pipeline import ReliabilityPipeline, current_git_commit, score_scenario_with_clean_cache
from sezgi.ip3.root_cause import compute_hit_rate_at_k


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
