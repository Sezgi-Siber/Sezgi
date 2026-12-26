"""IP2 experiment orchestration: splits, 60 CNS2022 + 30 WTMC2021 reference models, 30x960 EXP-2D, EXP-2E, and E2/E6."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from sezgi.ip2.config import IP2Config
from sezgi.ip2.features import (
    build_feature_allowlist_spec,
    build_feature_reliability_masks,
    get_feature_allowlist,
    summarize_feature_mask_availability,
)
from sezgi.ip2.injection.engine import generate_scenario_grid, run_injection
from sezgi.ip2.labels import (
    apply_label_contract,
    attach_cns2022_labels,
    compare_wtmc2021_vs_cns2022_labels,
    load_cns2022_reference_labels,
    load_label_contract,
)
from sezgi.ip2.models.bundle import ModelBundle, load_model_bundle, save_model_bundle
from sezgi.ip2.models.metrics import compute_binary_metrics, compute_multiclass_metrics
from sezgi.ip2.models.train import _encode_targets, train_reference_model
from sezgi.ip2.splits import attach_four_way_split, partition_val_split, summarize_four_way_splits


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fast_binary_cm_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    """Vectorized O(N) binary macro-F1, FPR, and FNR via bincount (100x faster than sklearn for 28.8k evals)."""
    idx = (y_true.astype(np.int64) << 1) | y_pred.astype(np.int64)
    c = np.bincount(idx, minlength=4)
    tn, fp, fn, tp = int(c[0]), int(c[1]), int(c[2]), int(c[3])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    f1_0 = float(2 * tn / (2 * tn + fp + fn)) if (2 * tn + fp + fn) > 0 else 0.0
    f1_1 = float(2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else 0.0
    return {"macro_f1": 0.5 * (f1_0 + f1_1), "fpr": fpr, "fnr": fnr}


def _fast_multiclass_cm_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    n_classes: int,
) -> dict[str, float]:
    """Vectorized O(N) multiclass macro_f1_supported and macro_f1_all9 via bincount."""
    idx = y_true.astype(np.int64) * n_classes + y_pred.astype(np.int64)
    cm = np.bincount(idx, minlength=n_classes * n_classes).reshape(n_classes, n_classes)
    tp = np.diag(cm).astype(np.float64)
    sup = cm.sum(axis=1).astype(np.float64)
    pred_cnt = cm.sum(axis=0).astype(np.float64)
    denom = sup + pred_cnt
    f1s = np.where(denom > 0, (2.0 * tp) / np.maximum(denom, 1.0), 0.0)
    sup_mask = sup > 0
    macro_supported = float(f1s[sup_mask].mean()) if np.any(sup_mask) else 0.0
    macro_all9 = float(f1s.mean())
    return {"macro_f1_supported": macro_supported, "macro_f1_all9": macro_all9}


def prepare_ip2_artifacts(cfg: IP2Config) -> dict[str, Any]:
    """Generate/audit allowlist spec, 4-way split class audit, Karar 1 availability, and CNS2022 comparison."""
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)

    feat_contract = cfg.paths["feature_contract"]
    label_contract = load_label_contract(cfg.paths["label_contract"])

    spec_df = build_feature_allowlist_spec(feat_contract)
    spec_df.to_csv(reports_dir / "ip2_feature_allowlist_spec.csv", index=False)

    ds_path = cfg.paths["weekly_dataset"]
    meta_cols = [
        "weekly_pair_id",
        "weekly_group_id",
        "day",
        "start_epoch_us",
        "weekly_split",
        "label_multiclass",
        "s3_verified",
        "flow_id",
    ]
    meta_df = pd.read_parquet(ds_path, columns=meta_cols)
    cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])
    attached = attach_cns2022_labels(meta_df, cns_df, label_contract, wtmc_col="label_multiclass")
    labeled_meta = apply_label_contract(attached, label_contract, policy=cfg.label_policy)

    val_part_path = cfg.paths["val_partition"]
    if val_part_path.exists():
        # D-IP2-8 (K2): preserve existing ip2_val_partition.parquet without overwriting
        val_part = pd.read_parquet(val_part_path)
    else:
        val_only = labeled_meta[labeled_meta["weekly_split"] == "val"]
        val_part = partition_val_split(
            val_only,
            group_col=cfg.val_group_col,
            time_col=cfg.val_time_col,
            select_ratio=cfg.val_select_ratio,
        )
        val_part_path.parent.mkdir(parents=True, exist_ok=True)
        val_part.to_parquet(val_part_path, index=False)

    four_way_df = attach_four_way_split(labeled_meta, val_part)

    split_dist = summarize_four_way_splits(
        four_way_df, class_names=label_contract.canonical_attack_families
    )
    split_dist.to_csv(reports_dir / "ip2_split_class_distribution.csv", index=False)

    ve_df = pd.read_parquet(cfg.paths["verified_errors"])
    avail_df = summarize_feature_mask_availability(
        four_way_df, ve_df, feat_contract, split_col="four_way_split"
    )
    avail_df.to_csv(reports_dir / "ip2_feature_mask_availability.csv", index=False)

    dis_tbl, cns_summary = compare_wtmc2021_vs_cns2022_labels(meta_df, cns_df, label_contract)
    dis_tbl.to_csv(reports_dir / "ip2_label_disagreement_audit.csv", index=False)
    (reports_dir / "ip2_label_disagreement_audit_summary.json").write_text(
        json.dumps(cns_summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    return {
        "val_select_rows": int((four_way_df["four_way_split"] == "val_select").sum()),
        "val_calib_rows": int((four_way_df["four_way_split"] == "val_calib").sum()),
        "cns_comparison": cns_summary,
    }


def _load_prepared_splits(
    cfg: IP2Config,
    feature_cols: list[str],
    label_policy: str | None = None,
    matched_cns_only: bool = True,
    sample_limit: int | None = None,
    cns_df_cache: pd.DataFrame | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, tuple[str, ...]]:
    """Load 4-way splits under the requested label policy (D-IP2-7: identical 2,099,109 matched rows when matched_cns_only=True)."""
    policy = label_policy or cfg.label_policy
    label_contract = load_label_contract(cfg.paths["label_contract"])
    val_part = pd.read_parquet(cfg.paths["val_partition"])

    read_cols = sorted(
        set(feature_cols)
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
    df = pd.read_parquet(cfg.paths["weekly_dataset"], columns=read_cols)
    cns_df = cns_df_cache if cns_df_cache is not None else load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])
    df = attach_cns2022_labels(df, cns_df, label_contract, wtmc_col="label_multiclass")

    if matched_cns_only:
        df = df[df["label_match_status"].isin(["matched_exact", "matched_multi_consistent"])].copy()

    df = apply_label_contract(df, label_contract, policy=policy)
    df = attach_four_way_split(df, val_part)

    tr = df[df["four_way_split"] == "train"]
    vs = df[df["four_way_split"] == "val_select"]
    vc = df[df["four_way_split"] == "val_calib"]
    te = df[df["four_way_split"] == "test"]

    if sample_limit is not None:
        # Deterministic slice across all days/classes preserving rare classes for smoke runs
        def _smoke_slice(part: pd.DataFrame, lim: int) -> pd.DataFrame:
            if len(part) <= lim:
                return part.copy()
            rare_idx = part.groupby("label_multiclass", observed=True).head(2).index
            rest = part.drop(index=rare_idx)
            take = max(lim - len(rare_idx), 0)
            sampled = rest.sample(n=min(take, len(rest)), random_state=42)
            return pd.concat([part.loc[rare_idx], sampled], axis=0).copy()

        tr = _smoke_slice(tr, sample_limit)
        vs = _smoke_slice(vs, max(sample_limit // 3, 500))
        vc = _smoke_slice(vc, max(sample_limit // 3, 500))
        te = _smoke_slice(te, max(sample_limit // 3, 500))

    return tr, vs, vc, te, label_contract.canonical_attack_families


def evaluate_bundle_on_split(
    bundle: ModelBundle,
    df: pd.DataFrame,
    zero_test_support_classes: tuple[str, ...] = ("Heartbleed",),
) -> dict[str, Any]:
    """Evaluate a saved/fixed ModelBundle on a DataFrame and return standardized metrics."""
    y_true = _encode_targets(df, bundle.task, bundle.class_names)
    probs = bundle.predict_proba(df)
    if bundle.task == "binary":
        y_pred = (probs[:, 1] >= bundle.decision_threshold).astype(int)
        return compute_binary_metrics(y_true, y_pred, probs[:, 1])
    y_pred = np.argmax(probs, axis=1).astype(int)
    return compute_multiclass_metrics(
        y_true,
        y_pred,
        probs,
        class_names=bundle.class_names,
        zero_test_support_classes=zero_test_support_classes,
    )


def run_reference_training(
    cfg: IP2Config,
    label_policy: str | None = None,
    tasks: list[str] | None = None,
    feature_sets: list[str] | None = None,
    models: list[str] | None = None,
    seeds: list[int] | None = None,
    matched_cns_only: bool = True,
    fast_smoke: bool = False,
    sample_limit: int | None = None,
    n_jobs: int = 6,
    output_filename: str | None = None,
) -> pd.DataFrame:
    """Train, calibrate (D-IP2-8 K2), bundle, and evaluate reference models on test (D-IP2-7)."""
    policy = label_policy or cfg.label_policy
    tasks = tasks or cfg.tasks
    feature_sets = feature_sets or (
        cfg.comparison_feature_sets if policy == cfg.comparison_label_policy else cfg.feature_sets
    )
    models = models or cfg.models
    seeds = seeds or cfg.seeds

    reports_dir = cfg.paths["reports_dir"]
    cm_dir = reports_dir / "confusion_matrices" / policy
    cm_dir.mkdir(parents=True, exist_ok=True)
    models_dir = cfg.paths["models_dir"] / policy
    split_sha = _file_sha256(cfg.paths["split_manifest"])
    dataset_sha = _file_sha256(cfg.paths["weekly_dataset"])
    cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])

    label_src = cfg.label_source if policy == "P1-CNS2022" else cfg.comparison_label_source
    rows: list[dict[str, Any]] = []
    t_all_start = time.perf_counter()

    for fset in feature_sets:
        feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], fset)
        tr, vs, vc, te, mc_families = _load_prepared_splits(
            cfg,
            feat_cols,
            label_policy=policy,
            matched_cns_only=matched_cns_only,
            sample_limit=sample_limit,
            cns_df_cache=cns_df,
        )

        for task in tasks:
            class_names = ("Benign", "Attack") if task == "binary" else mc_families
            for model_name in models:
                force_id = model_name in cfg.force_identity_models
                tuned_params: dict[str, Any] | None = None
                for seed in seeds:
                    bundle_dir = models_dir / task / fset / model_name / f"seed_{seed}"
                    manifest_path = bundle_dir / "bundle_manifest.json"
                    if manifest_path.exists():
                        reloaded = load_model_bundle(bundle_dir)
                        if tuned_params is None:
                            tuned_params = dict(reloaded.manifest["hyperparameters"])
                        print(f"[SKIP-RELOAD] {policy}/{task}/{fset}/{model_name}/seed_{seed}", flush=True)
                    else:
                        provenance = {
                            "label_policy": policy,
                            "label_source": label_src,
                            "matched_cns_only": bool(matched_cns_only),
                            "extractor_version": cfg.extractor_version,
                            "dataset_version": cfg.dataset_version,
                            "dataset_sha256": dataset_sha,
                            "config_hash": cfg.config_hash,
                            "split_manifest_sha256": split_sha,
                        }
                        bundle = train_reference_model(
                            model_name=model_name,
                            task=task,
                            feature_set=fset,
                            feature_names=feat_cols,
                            class_names=class_names,
                            train_df=tr,
                            val_select_df=vs,
                            val_calib_df=vc,
                            seed=seed,
                            provenance=provenance,
                            label_policy=policy,
                            n_jobs=n_jobs,
                            fast_smoke=fast_smoke,
                            fixed_params=tuned_params,
                            force_identity_calibration=force_id,
                            transfer_max_ece=cfg.val_select_transfer_max_ece,
                            transfer_max_f1_drop=cfg.val_select_transfer_max_f1_drop,
                        )
                        save_model_bundle(bundle, bundle_dir)
                        reloaded = load_model_bundle(bundle_dir)
                        if tuned_params is None:
                            tuned_params = dict(reloaded.manifest["hyperparameters"])
                        print(
                            f"[TRAINED] {policy}/{task}/{fset}/{model_name}/seed_{seed} "
                            f"({reloaded.manifest['train_seconds']:.1f}s, cal={reloaded.manifest['calibration_method']}, "
                            f"is_cal={reloaded.manifest['is_calibrated']})",
                            flush=True,
                        )

                    t_eval = time.perf_counter()
                    test_m = evaluate_bundle_on_split(reloaded, te)
                    eval_s = float(time.perf_counter() - t_eval)

                    cm_path = cm_dir / f"{task}_{fset}_{model_name}_seed{seed}.json"
                    cm_path.write_text(json.dumps(test_m, indent=2, ensure_ascii=False), encoding="utf-8")

                    row: dict[str, Any] = {
                        "label_policy": policy,
                        "matched_cns_only": bool(matched_cns_only),
                        "task": task,
                        "feature_set": fset,
                        "model_name": model_name,
                        "seed": seed,
                        "calibration_policy": reloaded.manifest.get("calibration_policy", "K2"),
                        "calibration_method": reloaded.manifest["calibration_method"],
                        "is_calibrated": bool(reloaded.manifest.get("is_calibrated", False)),
                        "calibration_status": reloaded.manifest.get("calibration_status", ""),
                        "uncalibratable_classes": ",".join(reloaded.manifest["uncalibratable_classes"]),
                        "train_seconds": float(reloaded.manifest["train_seconds"]),
                        "test_eval_seconds": eval_s,
                        "val_select_raw_primary_metric": float(reloaded.manifest["val_select_primary_metric"]),
                        "val_select_cal_primary_metric": float(reloaded.manifest.get("val_select_cal_primary_metric", np.nan)),
                        "val_select_cal_ece": float(reloaded.manifest.get("val_select_cal_ece", np.nan)),
                        "val_calib_brier_before": float(reloaded.manifest["val_calib_brier_before"]),
                        "val_calib_brier_after": float(reloaded.manifest["val_calib_brier_after"]),
                        "val_calib_ece": float(reloaded.manifest["val_calib_ece"]),
                        "test_weighted_f1": float(test_m["weighted_f1"]),
                        "test_ece": float(test_m["ece"]),
                        "test_log_loss": float(test_m["log_loss"]),
                        "dataset_sha256": dataset_sha,
                        "config_hash": cfg.config_hash,
                    }
                    if task == "binary":
                        row.update(
                            {
                                "test_macro_f1_primary": float(test_m["macro_f1"]),
                                "test_macro_f1_all9": np.nan,
                                "test_fpr": float(test_m["fpr"]),
                                "test_fnr": float(test_m["fnr"]),
                                "test_auroc": float(test_m["auroc"]),
                                "test_auprc": float(test_m["auprc"]),
                                "test_brier": float(test_m["brier"]),
                            }
                        )
                    else:
                        row.update(
                            {
                                "test_macro_f1_primary": float(test_m["macro_f1_supported"]),
                                "test_macro_f1_all9": float(test_m["macro_f1_all9"]),
                                "test_fpr": np.nan,
                                "test_fnr": np.nan,
                                "test_auroc": np.nan,
                                "test_auprc": np.nan,
                                "test_brier": float(test_m["brier_multiclass"]),
                            }
                        )
                    rows.append(row)

    res_df = pd.DataFrame(rows)
    if output_filename is None:
        tag = "cns2022" if policy == "P1-CNS2022" else "wtmc2021"
        output_filename = (
            f"ip2_reference_models_{tag}_smoke.csv"
            if (sample_limit or fast_smoke)
            else f"ip2_reference_models_{tag}.csv"
        )
    res_df.to_csv(reports_dir / output_filename, index=False)
    print(
        f"[DONE-TRAIN] {policy}: {len(res_df)} models in {time.perf_counter() - t_all_start:.1f}s -> {output_filename}",
        flush=True,
    )
    return res_df


def run_injection_evaluation(
    cfg: IP2Config,
    label_policy: str | None = None,
    tasks: list[str] | None = None,
    seeds: list[int] | None = None,
    max_scenarios: int | None = None,
    eval_df_override: pd.DataFrame | None = None,
    output_filename: str = "ip2_exp2d_injection_summary.csv",
) -> pd.DataFrame:
    """Evaluate fixed P1-CNS2022 without_ports models across 960 deterministic scenarios (D-IP2-9: 30 models x 960 = 28,800 inferences).

    Generates each corrupted scenario ONCE and shares the corrupted slice across all loaded models,
    separately recording injection generation time, model inference time, decision flips, and true
    performance degradation (IP4 safety contract).
    """
    policy = label_policy or cfg.exp2d_policy
    tasks = tasks or cfg.exp2d_tasks
    seeds = seeds or cfg.seeds
    fset = "without_ports"

    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], fset)
    label_contract = load_label_contract(cfg.paths["label_contract"])

    if eval_df_override is not None:
        eval_df = eval_df_override.reset_index(drop=True)
        ds_sha = "override_control_subset"
    else:
        ds_path = cfg.paths["weekly_dataset"]
        ds_sha = _file_sha256(ds_path)
        read_cols = sorted(
            set(feat_cols)
            | {"weekly_pair_id", "day", "flow_id", "start_epoch_us", "weekly_split", "label_multiclass", "s3_verified"}
        )
        full_df = pd.read_parquet(ds_path, columns=read_cols)
        test_raw = full_df[full_df["weekly_split"] == "test"].copy()
        del full_df
        cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])
        test_att = attach_cns2022_labels(test_raw, cns_df, label_contract, wtmc_col="label_multiclass")
        del test_raw, cns_df
        eval_df = apply_label_contract(test_att, label_contract, policy=policy).reset_index(drop=True)
        del test_att

    ve_df = pd.read_parquet(cfg.paths["verified_errors"])
    reliability_masks = build_feature_reliability_masks(eval_df, ve_df, cfg.paths["feature_contract"])
    del ve_df

    # Pre-encode binary and multiclass targets once
    y_true_by_task: dict[str, np.ndarray] = {}
    if "binary" in tasks:
        y_true_by_task["binary"] = _encode_targets(eval_df, "binary", ("Benign", "Attack"))
    if "multiclass" in tasks:
        y_true_by_task["multiclass"] = _encode_targets(
            eval_df, "multiclass", label_contract.canonical_attack_families
        )

    # Load all fixed models (up to 30: 2 tasks x 3 algorithms x 5 seeds) and compute clean baseline once
    loaded_models: list[tuple[str, str, int, ModelBundle, np.ndarray, dict[str, float]]] = []
    models_root = cfg.paths["models_dir"] / policy
    t_clean_start = time.perf_counter()
    for task in tasks:
        y_t = y_true_by_task[task]
        n_cls = 2 if task == "binary" else len(label_contract.canonical_attack_families)
        for mname in cfg.models:
            for mseed in seeds:
                bdir = models_root / task / fset / mname / f"seed_{mseed}"
                if not (bdir / "bundle_manifest.json").exists():
                    continue
                bundle = load_model_bundle(bdir)
                yhat_clean = bundle.predict(eval_df)
                cm_clean = (
                    _fast_binary_cm_metrics(y_t, yhat_clean)
                    if task == "binary"
                    else _fast_multiclass_cm_metrics(y_t, yhat_clean, n_classes=n_cls)
                )
                loaded_models.append((task, mname, mseed, bundle, yhat_clean, cm_clean))

    print(
        f"[EXP-2D-INIT] Loaded {len(loaded_models)} fixed models ({policy}/{fset}) "
        f"on {len(eval_df):,} test flows in {time.perf_counter() - t_clean_start:.1f}s",
        flush=True,
    )

    specs = generate_scenario_grid(
        cfg.error_types, cfg.injection_rates, cfg.severities, cfg.modes, cfg.arities, cfg.seeds
    )
    if max_scenarios is not None:
        specs = specs[:max_scenarios]

    total_inj_gen_s = 0.0
    total_inf_s = 0.0
    rows: list[dict[str, Any]] = []
    n_specs = len(specs)
    t_loop_start = time.perf_counter()

    for s_idx, spec in enumerate(specs, start=1):
        t0 = time.perf_counter()
        res = run_injection(eval_df, spec, reliability_masks=reliability_masks)
        inj_gen_s = float(time.perf_counter() - t0)
        total_inj_gen_s += inj_gen_s

        inj_idx = np.where(res.is_injected_row)[0]
        base_meta = {
            "label_policy": policy,
            "dataset_version": cfg.dataset_version,
            "dataset_sha256": ds_sha,
            "config_hash": cfg.config_hash,
            "scenario_id": spec.scenario_id,
            "seed": spec.seed,
            "error_type": spec.error_type,
            "target_rate": res.target_rate,
            "realized_rate": res.realized_rate,
            "target_count": res.target_count,
            "realized_count": res.realized_count,
            "eligible_pool_size": res.eligible_pool_size,
            "eligible_pool_insufficient": res.eligible_pool_insufficient,
            "severity": spec.severity,
            "mode": spec.mode,
            "arity": spec.arity,
            "root_cause_features": "|".join(res.root_cause_features),
            "propagated_features": "|".join(res.propagated_features),
            "unrecomputable_features": "|".join(res.unrecomputable_features),
            "natural_b_error_excluded_rows": res.natural_b_error_row_count,
            "needs_review_excluded_rows": res.needs_review_row_count,
            "injection_gen_seconds": inj_gen_s,
        }

        if not loaded_models:
            rows.append(base_meta)
            continue

        corrupted_slice = res.corrupted_df.iloc[inj_idx]
        n_inj = len(inj_idx)
        n_total = max(len(eval_df), 1)

        for task, mname, mseed, bundle, clean_pred, cm_clean in loaded_models:
            t_inf0 = time.perf_counter()
            full_pred = clean_pred.copy()
            if n_inj > 0:
                yhat_sub = bundle.predict(corrupted_slice)
                full_pred[inj_idx] = yhat_sub
                flips = int(np.sum(yhat_sub != clean_pred[inj_idx]))
                flip_rate_inj = float(flips / n_inj)
            else:
                flips = 0
                flip_rate_inj = 0.0
            inf_s = float(time.perf_counter() - t_inf0)
            total_inf_s += inf_s

            y_t = y_true_by_task[task]
            row = dict(base_meta)
            row.update(
                {
                    "task": task,
                    "model_name": mname,
                    "model_seed": mseed,
                    "calibration_method": bundle.manifest.get("calibration_method", ""),
                    "is_calibrated": bool(bundle.manifest.get("is_calibrated", False)),
                    "inference_seconds": inf_s,
                    "decision_flip_count": flips,
                    "decision_flip_rate_on_injected": flip_rate_inj,
                    "decision_flip_rate_overall": float(flips / n_total),
                }
            )
            if task == "binary":
                corr_m = _fast_binary_cm_metrics(y_t, full_pred)
                row.update(
                    {
                        "clean_macro_f1": cm_clean["macro_f1"],
                        "corrupted_macro_f1": corr_m["macro_f1"],
                        "delta_macro_f1": corr_m["macro_f1"] - cm_clean["macro_f1"],
                        "clean_fpr": cm_clean["fpr"],
                        "corrupted_fpr": corr_m["fpr"],
                        "clean_fnr": cm_clean["fnr"],
                        "corrupted_fnr": corr_m["fnr"],
                    }
                )
            else:
                corr_m = _fast_multiclass_cm_metrics(
                    y_t, full_pred, n_classes=len(label_contract.canonical_attack_families)
                )
                row.update(
                    {
                        "clean_macro_f1": cm_clean["macro_f1_supported"],
                        "corrupted_macro_f1": corr_m["macro_f1_supported"],
                        "delta_macro_f1": corr_m["macro_f1_supported"] - cm_clean["macro_f1_supported"],
                        "clean_fpr": np.nan,
                        "corrupted_fpr": np.nan,
                        "clean_fnr": np.nan,
                        "corrupted_fnr": np.nan,
                    }
                )
            rows.append(row)

        del res, corrupted_slice
        if s_idx % 60 == 0 or s_idx == n_specs:
            elapsed = time.perf_counter() - t_loop_start
            eta = (elapsed / s_idx) * (n_specs - s_idx)
            print(
                f"[EXP-2D] {s_idx}/{n_specs} scenarios ({len(rows):,} inferences) | "
                f"elapsed={elapsed/60:.1f}m | inj_gen={total_inj_gen_s/60:.1f}m | "
                f"model_inf={total_inf_s/60:.1f}m | ETA={eta/60:.1f}m",
                flush=True,
            )

    out_df = pd.DataFrame(rows)
    out_df.to_csv(reports_dir / output_filename, index=False)

    timing_summary = {
        "label_policy": policy,
        "feature_set": fset,
        "models_evaluated": len(loaded_models),
        "unique_scenarios": n_specs,
        "total_inferences": int(len(out_df)),
        "total_injection_gen_seconds": float(total_inj_gen_s),
        "total_model_inference_seconds": float(total_inf_s),
        "wall_clock_seconds": float(time.perf_counter() - t_loop_start),
        "output_csv": str(reports_dir / output_filename),
    }
    timing_name = output_filename.replace(".csv", "_timing.json")
    (reports_dir / timing_name).write_text(
        json.dumps(timing_summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return out_df


def run_verified_clean_control_audit(
    cfg: IP2Config,
    seeds: list[int] | None = None,
    max_scenarios: int | None = None,
) -> pd.DataFrame:
    """Evaluate the 567 verified_clean high-confidence control subset separately (Karar 1 & EXP-2E)."""
    feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], "without_ports")
    label_contract = load_label_contract(cfg.paths["label_contract"])
    read_cols = sorted(
        set(feat_cols)
        | {"weekly_pair_id", "day", "flow_id", "start_epoch_us", "weekly_split", "label_multiclass", "s3_verified"}
    )
    ctrl_raw = pd.read_parquet(cfg.paths["verified_clean_reference"], columns=read_cols)
    cns_df = load_cns2022_reference_labels(cfg.paths["raw_cns2022_glob"])
    ctrl_att = attach_cns2022_labels(ctrl_raw, cns_df, label_contract, wtmc_col="label_multiclass")
    ctrl_df = apply_label_contract(ctrl_att, label_contract, policy=cfg.exp2d_policy)
    return run_injection_evaluation(
        cfg,
        label_policy=cfg.exp2d_policy,
        tasks=cfg.exp2d_tasks,
        seeds=seeds or [42],
        max_scenarios=max_scenarios,
        eval_df_override=ctrl_df,
        output_filename="ip2_verified_clean_control_report.csv",
    )


def generate_observational_e2_e6_report(cfg: IP2Config) -> Path:
    """Generate observational-only report for E2 (unmatched A fragments) and E6/real A-vs-B discrepancies."""
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)

    e2_df = pd.read_parquet(cfg.paths["unmatched_a_e2"])
    by_day_reason = e2_df.groupby(["day", "unmatched_reason"]).size().unstack(fill_value=0)
    by_split = e2_df.groupby(["weekly_split", "unmatched_reason"]).size().unstack(fill_value=0)

    ve_df = pd.read_parquet(cfg.paths["verified_errors"])
    a_ve = ve_df[ve_df["extractor"] == "extractor_a"]
    top_a_err = (
        a_ve[a_ve["adjudication"] == "a_error"]
        .groupby("feature")
        .size()
        .sort_values(ascending=False)
        .head(10)
    )

    lines = [
        "# İP2 Gözlemsel E2 ve E6 Raporu (`ip2_observational_e2_e6_report.md`)",
        "",
        "Bu rapor, `2209A_SON_YUKLENECEK.pdf` Bölüm 2.4 gereği sentetik olarak **enjekte edilmeyen** "
        "`E2` (akış sınırı bölünme/birleşme) ve `E6` (yakalama kaynaklı bozulma) hata türlerinin "
        "İP1 çoklu-çıkarıcı çıktılarındaki gözlemsel özetini sunar.",
        "",
        "## 1. E2 — Akış Sınırı Parçalanması (`weekly_unmatched_a_e2.parquet`)",
        f"- Toplam eşleşmeyen A akış parçası: **{len(e2_df):,}**",
        "",
        "### Gün Bazında Dağılım",
        "```",
        by_day_reason.to_string(),
        "```",
        "",
        "### Haftalık Bölme Bazında Dağılım",
        "```",
        by_split.to_string(),
        "```",
        "",
        "## 2. Gerçek Çıkarıcı Uyumsuzlukları (A vs B — En Sık Doğrulanmış `a_error` Özellikleri)",
        "```",
        top_a_err.to_string(),
        "```",
        "",
        "## 3. Bilimsel Not (E6)",
        "- CIC-IDS2017 ham PCAP kayıtları üzerinde sentetik paket kaybı veya kesik yakalama (E6) "
        "enjekte edilmemiştir; gerçek PCAP zaman damgası geri gitmeleri (`flow_duration < 0`: 31 akış, "
        "`flow_iat_min < 0`: 2.922 akış) gözlemsel yakalama artefaktı olarak belgelenmiştir.",
    ]
    out_path = reports_dir / "ip2_observational_e2_e6_report.md"
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path
