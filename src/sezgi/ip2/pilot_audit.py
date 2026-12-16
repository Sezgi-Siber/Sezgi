"""Revised IP2 scientific pilot audit: P1-WTMC2021 vs P1-CNS2022 label audit, split audit, and dev-only calibration comparison."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from sezgi.ip2.config import IP2Config
from sezgi.ip2.features import get_feature_allowlist
from sezgi.ip2.labels import (
    apply_label_contract,
    attach_cns2022_labels,
    compare_wtmc2021_vs_cns2022_labels,
    load_cns2022_reference_labels,
    load_label_contract,
)
from sezgi.ip2.models.bundle import load_model_bundle, save_model_bundle
from sezgi.ip2.models.calibrate import evaluate_calibration_candidates_cv
from sezgi.ip2.models.metrics import compute_binary_metrics, compute_multiclass_metrics
from sezgi.ip2.models.train import _encode_targets, train_reference_model
from sezgi.ip2.splits import attach_four_way_split, partition_val_split, summarize_four_way_splits


def run_label_and_split_audit(cfg: IP2Config) -> dict[str, Any]:
    """Audit WTMC2021 vs CNS2022 exact-timestamp label agreement, unmatched rows, and 4-way split support."""
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    contract = load_label_contract(cfg.paths["label_contract"])

    meta_cols = [
        "weekly_pair_id",
        "weekly_group_id",
        "day",
        "flow_id",
        "start_epoch_us",
        "weekly_split",
        "label_multiclass",
    ]
    ip1_meta = pd.read_parquet(cfg.paths["weekly_dataset"], columns=meta_cols)
    cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])

    # 1. Exact-timestamp disagreement & unmatched audit
    audit_df, summary = compare_wtmc2021_vs_cns2022_labels(ip1_meta, cns_df, contract)
    audit_df.to_csv(reports_dir / "ip2_label_disagreement_audit.csv", index=False)
    (reports_dir / "ip2_label_disagreement_audit_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 2. Compare class distributions under P1-WTMC2021 and P1-CNS2022 with fixed IP1 weekly splits
    attached = attach_cns2022_labels(ip1_meta, cns_df, contract, wtmc_col="label_multiclass")
    val_part_existing = pd.read_parquet(cfg.paths["val_partition"])

    # Also build global chronological (day-only, no class stratification) val partition for leakage/comparison audit
    wtmc_df = apply_label_contract(attached, contract, policy="P1-WTMC2021")
    cns_pol_df = apply_label_contract(attached, contract, policy="P1-CNS2022")

    val_part_global_chrono = partition_val_split(
        wtmc_df[wtmc_df["weekly_split"] == "val"],
        group_col=cfg.val_group_col,
        time_col=cfg.val_time_col,
        select_ratio=cfg.val_select_ratio,
        strata_col=None,
    )
    # Also check re-partitioning val_select/val_calib under P1-CNS2022 (day, attack_family)
    val_part_cns_strat = partition_val_split(
        cns_pol_df[cns_pol_df["weekly_split"] == "val"],
        group_col=cfg.val_group_col,
        time_col=cfg.val_time_col,
        select_ratio=cfg.val_select_ratio,
        strata_col="label_multiclass",
    )

    dist_frames: list[pd.DataFrame] = []
    for pol_name, df_pol, vp_name, vp in [
        ("P1-WTMC2021", wtmc_df, "stratified_existing", val_part_existing),
        ("P1-WTMC2021", wtmc_df, "global_chronological", val_part_global_chrono),
        ("P1-CNS2022", cns_pol_df, "stratified_existing", val_part_existing),
        ("P1-CNS2022", cns_pol_df, "stratified_cns_rebuilt", val_part_cns_strat),
        ("P1-CNS2022", cns_pol_df, "global_chronological", val_part_global_chrono),
    ]:
        fw = attach_four_way_split(df_pol, vp)
        sd = summarize_four_way_splits(fw, class_names=contract.canonical_attack_families)
        sd["label_policy"] = pol_name
        sd["val_partition_scheme"] = vp_name
        dist_frames.append(sd)

    dist_all = pd.concat(dist_frames, ignore_index=True)
    dist_all.to_csv(reports_dir / "ip2_label_policy_split_comparison.csv", index=False)

    # Check session disjointness on existing val_partition under P1-CNS2022
    cns_fw = attach_four_way_split(cns_pol_df, val_part_existing)
    sel_g = set(cns_fw.loc[cns_fw["four_way_split"] == "val_select", "weekly_group_id"])
    cal_g = set(cns_fw.loc[cns_fw["four_way_split"] == "val_calib", "weekly_group_id"])
    tr_g = set(cns_fw.loc[cns_fw["four_way_split"] == "train", "weekly_group_id"])
    te_g = set(cns_fw.loc[cns_fw["four_way_split"] == "test", "weekly_group_id"])

    summary["split_integrity_p1_cns2022"] = {
        "train_rows": int((cns_fw["four_way_split"] == "train").sum()),
        "val_select_rows": int((cns_fw["four_way_split"] == "val_select").sum()),
        "val_calib_rows": int((cns_fw["four_way_split"] == "val_calib").sum()),
        "test_rows": int((cns_fw["four_way_split"] == "test").sum()),
        "excluded_unmatched_or_ambiguous_rows": int(len(attached) - len(cns_pol_df)),
        "session_overlap_train_val": len(tr_g & (sel_g | cal_g)),
        "session_overlap_val_select_calib": len(sel_g & cal_g),
        "session_overlap_dev_test": len((tr_g | sel_g | cal_g) & te_g),
    }
    (reports_dir / "ip2_label_disagreement_audit_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


def run_dev_only_pilot_comparison(
    cfg: IP2Config,
    seed: int = 42,
    feature_set: str = "without_ports",
    n_jobs: int = 6,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Compare P1-WTMC2021 vs P1-CNS2022 on 6 reference models (seed=42, without_ports) STRICTLY on dev splits.

    ZERO test-set access: hyperparameter selection on val_select, calibration candidate evaluation
    and selection via session-disjoint 5-fold GroupKFold OOF cross-fitting on val_calib.
    """
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    contract = load_label_contract(cfg.paths["label_contract"])
    feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], feature_set)
    val_part = pd.read_parquet(cfg.paths["val_partition"])

    read_cols = sorted(
        set(feat_cols)
        | {
            "weekly_pair_id",
            "weekly_group_id",
            "day",
            "flow_id",
            "start_epoch_us",
            "weekly_split",
            "label_multiclass",
            "s3_verified",
        }
    )
    base_df = pd.read_parquet(cfg.paths["weekly_dataset"], columns=read_cols)
    # Restrict strictly to development splits (train + val) — NEVER load test into pilot selection!
    dev_base = base_df[base_df["weekly_split"].isin(["train", "val"])].copy()
    del base_df

    cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])
    dev_attached = attach_cns2022_labels(dev_base, cns_df, contract, wtmc_col="label_multiclass")
    del dev_base, cns_df

    pilot_models_root = Path("models/ip2_revised_pilot")
    cal_rows: list[dict[str, Any]] = []
    rel_diagrams: dict[str, Any] = {}
    model_summaries: list[dict[str, Any]] = []

    for policy in ["P1-WTMC2021", "P1-CNS2022"]:
        pol_df = apply_label_contract(dev_attached, contract, policy=policy)
        pol_df = attach_four_way_split(pol_df, val_part)

        tr = pol_df[pol_df["four_way_split"] == "train"]
        vs = pol_df[pol_df["four_way_split"] == "val_select"]
        vc = pol_df[pol_df["four_way_split"] == "val_calib"]

        for task in ["binary", "multiclass"]:
            class_names = ("Benign", "Attack") if task == "binary" else contract.canonical_attack_families
            y_vs = _encode_targets(vs, task, class_names)
            y_vc = _encode_targets(vc, task, class_names)
            vc_groups = vc["weekly_group_id"].to_numpy()

            for model_name in ["logistic_regression", "random_forest", "xgboost"]:
                bdir = pilot_models_root / policy / task / feature_set / model_name / f"seed_{seed}"
                existing_wtmc_dir = cfg.paths["models_dir"] / task / feature_set / model_name / f"seed_{seed}"

                t0 = time.perf_counter()
                if (bdir / "bundle_manifest.json").exists():
                    bundle = load_model_bundle(bdir)
                    print(f"[RELOAD-PILOT] {policy}/{task}/{model_name}", flush=True)
                elif policy == "P1-WTMC2021" and (existing_wtmc_dir / "bundle_manifest.json").exists():
                    # Reuse the exact trained WTMC2021 estimator & preprocessor (no refit needed), re-evaluate calibrators on val_calib OOF
                    bundle = load_model_bundle(existing_wtmc_dir)
                    print(f"[REUSE-WTMC-BASE] {policy}/{task}/{model_name}", flush=True)
                else:
                    provenance = {
                        "label_policy": policy,
                        "label_source": (
                            "distrinet_cns2022_exact"
                            if policy == "P1-CNS2022"
                            else "ip1_wtmc2021_deterministic"
                        ),
                        "extractor_version": cfg.extractor_version,
                        "dataset_version": cfg.dataset_version,
                        "config_hash": cfg.config_hash,
                    }
                    bundle = train_reference_model(
                        model_name=model_name,
                        task=task,
                        feature_set=feature_set,
                        feature_names=feat_cols,
                        class_names=class_names,
                        train_df=tr,
                        val_select_df=vs,
                        val_calib_df=vc,
                        seed=seed,
                        provenance=provenance,
                        label_policy=policy,
                        n_jobs=n_jobs,
                    )
                    save_model_bundle(bundle, bdir)
                    print(
                        f"[TRAINED-PILOT] {policy}/{task}/{model_name} "
                        f"({bundle.manifest['train_seconds']:.1f}s, params={bundle.manifest['hyperparameters']})",
                        flush=True,
                    )

                # Raw predictions strictly on val_select and val_calib
                X_vs = bundle.preprocessor.transform(vs)
                raw_vs = bundle.model.predict_proba(X_vs)
                X_vc = bundle.preprocessor.transform(vc)
                raw_vc = bundle.model.predict_proba(X_vc)

                if task == "binary":
                    vs_m = compute_binary_metrics(y_vs, (raw_vs[:, 1] >= 0.5).astype(int), raw_vs[:, 1])
                    vs_primary = vs_m["macro_f1"]
                else:
                    vs_m = compute_multiclass_metrics(y_vs, np.argmax(raw_vs, axis=1), raw_vs, class_names=class_names)
                    vs_primary = vs_m["macro_f1_supported"]

                cal_wrapper, cand_rows, rel_bins = evaluate_calibration_candidates_cv(
                    raw_proba_val_calib=raw_vc,
                    y_val_calib=y_vc,
                    task=task,
                    class_names=class_names,
                    groups=vc_groups,
                    n_splits=5,
                )

                key = f"{policy}__{task}__{model_name}__seed{seed}"
                rel_diagrams[key] = rel_bins

                for r in cand_rows:
                    row = {
                        "label_policy": policy,
                        "task": task,
                        "feature_set": feature_set,
                        "model_name": model_name,
                        "seed": seed,
                        "val_select_raw_primary_f1": vs_primary,
                        "val_select_raw_log_loss": vs_m["log_loss"],
                        **r,
                    }
                    cal_rows.append(row)

                model_summaries.append(
                    {
                        "label_policy": policy,
                        "task": task,
                        "model_name": model_name,
                        "seed": seed,
                        "hyperparameters": bundle.manifest.get("hyperparameters", {}),
                        "val_select_raw_primary_f1": vs_primary,
                        "selected_calibration_method": cal_wrapper.method,
                        "is_calibrated": cal_wrapper.is_calibrated,
                        "calibration_status": cal_wrapper.calibration_status,
                        "decision_preserving_threshold": cal_wrapper.decision_preserving_threshold(0.5),
                        "uncalibratable_classes": cal_wrapper.uncalibratable_classes,
                        "eval_seconds": float(time.perf_counter() - t0),
                    }
                )
                print(
                    f"[CAL-EVAL] {policy}/{task}/{model_name}: "
                    f"val_select_raw_f1={vs_primary:.4f}, selected={cal_wrapper.method} "
                    f"(is_calibrated={cal_wrapper.is_calibrated})",
                    flush=True,
                )

    cal_df = pd.DataFrame(cal_rows)
    cal_df.to_csv(reports_dir / "ip2_calibration_comparison.csv", index=False)
    (reports_dir / "ip2_calibration_reliability_bins.json").write_text(
        json.dumps(rel_diagrams, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    summary_payload = {
        "protocol": "dev_only_val_calib_session_disjoint_5fold_oof",
        "test_set_accessed": False,
        "seed": seed,
        "feature_set": feature_set,
        "models": model_summaries,
    }
    (reports_dir / "ip2_revised_pilot_summary.json").write_text(
        json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return cal_df, summary_payload
