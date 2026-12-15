"""IP2 experiment orchestration: splits, label audit, reference models, 960 injections, control subset, and E2/E6."""

from __future__ import annotations

import glob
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
    compare_wtmc2021_vs_cns2022_labels,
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


def prepare_ip2_artifacts(cfg: IP2Config) -> dict[str, Any]:
    """Generate val_select/val_calib partition, allowlist spec, 4-way split class audit, and Karar 1 availability."""
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)

    feat_contract = cfg.paths["feature_contract"]
    label_contract = load_label_contract(cfg.paths["label_contract"])

    # 1. Column-by-column 76 -> 77 -> 79 allowlist spec (D-IP2-2)
    spec_df = build_feature_allowlist_spec(feat_contract)
    spec_df.to_csv(reports_dir / "ip2_feature_allowlist_spec.csv", index=False)

    # 2. Load minimal columns from weekly dataset to partition val and audit splits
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
    labeled_meta = apply_label_contract(meta_df, label_contract, policy=cfg.label_policy)

    val_only = labeled_meta[labeled_meta["weekly_split"] == "val"]
    val_part = partition_val_split(
        val_only,
        group_col=cfg.val_group_col,
        time_col=cfg.val_time_col,
        select_ratio=cfg.val_select_ratio,
    )
    val_part_path = cfg.paths["val_partition"]
    val_part_path.parent.mkdir(parents=True, exist_ok=True)
    val_part.to_parquet(val_part_path, index=False)

    four_way_df = attach_four_way_split(labeled_meta, val_part)

    # 3. 4-way split class & session distribution (D-IP2-3)
    split_dist = summarize_four_way_splits(
        four_way_df, class_names=label_contract.canonical_attack_families
    )
    split_dist.to_csv(reports_dir / "ip2_split_class_distribution.csv", index=False)

    # 4. Karar 1 per-feature mask availability across all 4 splits
    ve_df = pd.read_parquet(cfg.paths["verified_errors"])
    avail_df = summarize_feature_mask_availability(
        four_way_df, ve_df, feat_contract, split_col="four_way_split"
    )
    avail_df.to_csv(reports_dir / "ip2_feature_mask_availability.csv", index=False)

    # 5. D-IP2-1 matched-flow WTMC2021 vs CNS2022 label source comparison
    cns_files = sorted(glob.glob(str(cfg.paths["raw_cns2022_glob"])))
    cns_summary: dict[str, Any] = {}
    if cns_files:
        cns_parts = []
        for p in cns_files:
            day_name = Path(p).parent.name.lower()
            cdf = pd.read_csv(p, usecols=["Flow ID", "Label", "Attempted Category"], low_memory=False)
            cdf["day"] = day_name
            cns_parts.append(cdf)
        cns_all = pd.concat(cns_parts, ignore_index=True)
        dis_tbl, cns_summary = compare_wtmc2021_vs_cns2022_labels(meta_df, cns_all, label_contract)
        dis_tbl.to_csv(reports_dir / "ip2_label_source_comparison.csv", index=False)
        (reports_dir / "ip2_label_source_comparison_summary.json").write_text(
            json.dumps(cns_summary, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    return {
        "val_select_rows": int((val_part["val_subsplit"] == "val_select").sum()),
        "val_calib_rows": int((val_part["val_subsplit"] == "val_calib").sum()),
        "cns_comparison": cns_summary,
    }


def _load_prepared_splits(
    cfg: IP2Config,
    feature_cols: list[str],
    sample_limit: int | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, tuple[str, ...]]:
    label_contract = load_label_contract(cfg.paths["label_contract"])
    val_part = pd.read_parquet(cfg.paths["val_partition"])

    read_cols = sorted(
        set(feature_cols)
        | {"weekly_pair_id", "weekly_group_id", "weekly_split", "label_multiclass", "s3_verified"}
    )
    df = pd.read_parquet(cfg.paths["weekly_dataset"], columns=read_cols)
    df = apply_label_contract(df, label_contract, policy=cfg.label_policy)
    df = attach_four_way_split(df, val_part)

    tr = df[df["four_way_split"] == "train"]
    vs = df[df["four_way_split"] == "val_select"]
    vc = df[df["four_way_split"] == "val_calib"]
    te = df[df["four_way_split"] == "test"]

    if sample_limit is not None:
        tr = tr.iloc[:sample_limit].copy()
        vs = vs.iloc[: max(sample_limit // 3, 200)].copy()
        vc = vc.iloc[: max(sample_limit // 3, 200)].copy()
        te = te.iloc[: max(sample_limit // 3, 200)].copy()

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
    tasks: list[str] | None = None,
    feature_sets: list[str] | None = None,
    models: list[str] | None = None,
    seeds: list[int] | None = None,
    fast_smoke: bool = False,
    sample_limit: int | None = None,
    n_jobs: int = 6,
) -> pd.DataFrame:
    """Train, calibrate, bundle, and evaluate reference models on test (EXP-2A, 2B, 2C)."""
    tasks = tasks or cfg.tasks
    feature_sets = feature_sets or cfg.feature_sets
    models = models or cfg.models
    seeds = seeds or cfg.seeds

    reports_dir = cfg.paths["reports_dir"]
    cm_dir = reports_dir / "confusion_matrices"
    cm_dir.mkdir(parents=True, exist_ok=True)
    models_dir = cfg.paths["models_dir"]
    split_sha = _file_sha256(cfg.paths["split_manifest"])

    rows: list[dict[str, Any]] = []
    for fset in feature_sets:
        feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], fset)
        tr, vs, vc, te, mc_families = _load_prepared_splits(cfg, feat_cols, sample_limit=sample_limit)

        for task in tasks:
            class_names = ("Benign", "Attack") if task == "binary" else mc_families
            for model_name in models:
                tuned_params: dict[str, Any] | None = None
                for seed in seeds:
                    bundle_dir = models_dir / task / fset / model_name / f"seed_{seed}"
                    manifest_path = bundle_dir / "bundle_manifest.json"
                    if manifest_path.exists():
                        reloaded = load_model_bundle(bundle_dir)
                        if tuned_params is None:
                            tuned_params = dict(reloaded.manifest["hyperparameters"])
                        print(f"[SKIP-RELOAD] {task}/{fset}/{model_name}/seed_{seed}", flush=True)
                    else:
                        provenance = {
                            "label_source": cfg.label_source,
                            "extractor_version": cfg.extractor_version,
                            "dataset_version": cfg.dataset_version,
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
                            label_policy=cfg.label_policy,
                            n_jobs=n_jobs,
                            fast_smoke=fast_smoke,
                            fixed_params=tuned_params,
                        )
                        save_model_bundle(bundle, bundle_dir)
                        reloaded = load_model_bundle(bundle_dir)
                        if tuned_params is None:
                            tuned_params = dict(reloaded.manifest["hyperparameters"])
                        print(
                            f"[TRAINED] {task}/{fset}/{model_name}/seed_{seed} "
                            f"({reloaded.manifest['train_seconds']:.1f}s, params={tuned_params})",
                            flush=True,
                        )
                    test_m = evaluate_bundle_on_split(reloaded, te)

                    cm_path = cm_dir / f"{task}_{fset}_{model_name}_seed{seed}.json"
                    cm_path.write_text(json.dumps(test_m, indent=2, ensure_ascii=False), encoding="utf-8")

                    row: dict[str, Any] = {
                        "task": task,
                        "feature_set": fset,
                        "model_name": model_name,
                        "seed": seed,
                        "label_policy": cfg.label_policy,
                        "calibration_method": reloaded.manifest["calibration_method"],
                        "uncalibratable_classes": ",".join(reloaded.manifest["uncalibratable_classes"]),
                        "train_seconds": reloaded.manifest["train_seconds"],
                        "val_select_primary_metric": reloaded.manifest["val_select_primary_metric"],
                        "val_calib_brier_before": reloaded.manifest["val_calib_brier_before"],
                        "val_calib_brier_after": reloaded.manifest["val_calib_brier_after"],
                        "test_weighted_f1": test_m["weighted_f1"],
                        "test_ece": test_m["ece"],
                    }
                    if task == "binary":
                        row.update(
                            {
                                "test_macro_f1_primary": test_m["macro_f1"],
                                "test_macro_f1_all9": np.nan,
                                "test_fpr": test_m["fpr"],
                                "test_fnr": test_m["fnr"],
                                "test_auroc": test_m["auroc"],
                                "test_auprc": test_m["auprc"],
                                "test_brier": test_m["brier"],
                            }
                        )
                    else:
                        row.update(
                            {
                                "test_macro_f1_primary": test_m["macro_f1_supported"],
                                "test_macro_f1_all9": test_m["macro_f1_all9"],
                                "test_fpr": np.nan,
                                "test_fnr": np.nan,
                                "test_auroc": np.nan,
                                "test_auprc": np.nan,
                                "test_brier": test_m["brier_multiclass"],
                            }
                        )
                    rows.append(row)

    res_df = pd.DataFrame(rows)
    out_name = "ip2_reference_model_results_pilot.csv" if sample_limit else "ip2_reference_model_results.csv"
    res_df.to_csv(reports_dir / out_name, index=False)
    return res_df


def run_injection_evaluation(
    cfg: IP2Config,
    model_seed: int = 42,
    max_scenarios: int | None = None,
    eval_df_override: pd.DataFrame | None = None,
    output_filename: str = "ip2_injection_summary.csv",
) -> pd.DataFrame:
    """Evaluate fixed binary reference models across the deterministic 960-scenario injection grid (EXP-2D / 2E)."""
    reports_dir = cfg.paths["reports_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], "without_ports")
    label_contract = load_label_contract(cfg.paths["label_contract"])

    if eval_df_override is not None:
        eval_df = eval_df_override.copy()
        ds_sha = "override_control_subset"
    else:
        ds_path = cfg.paths["weekly_dataset"]
        ds_sha = _file_sha256(ds_path)
        read_cols = sorted(
            set(feat_cols)
            | {"weekly_pair_id", "weekly_split", "label_multiclass", "s3_verified"}
        )
        full_df = pd.read_parquet(ds_path, columns=read_cols)
        full_df = apply_label_contract(full_df, label_contract, policy=cfg.label_policy)
        eval_df = full_df[full_df["weekly_split"] == "test"].reset_index(drop=True)

    ve_df = pd.read_parquet(cfg.paths["verified_errors"])
    reliability_masks = build_feature_reliability_masks(eval_df, ve_df, cfg.paths["feature_contract"])

    # Load fixed binary reference models (without_ports, seed=model_seed)
    bundles: dict[str, ModelBundle] = {}
    clean_preds: dict[str, np.ndarray] = {}
    clean_metrics: dict[str, dict[str, Any]] = {}
    y_true = _encode_targets(eval_df, "binary", ("Benign", "Attack"))

    for mname in cfg.models:
        bdir = cfg.paths["models_dir"] / "binary" / "without_ports" / mname / f"seed_{model_seed}"
        if bdir.exists():
            b = load_model_bundle(bdir)
            bundles[mname] = b
            p = b.predict_proba(eval_df)
            yhat = (p[:, 1] >= b.decision_threshold).astype(int)
            clean_preds[mname] = yhat
            clean_metrics[mname] = compute_binary_metrics(y_true, yhat, p[:, 1])

    specs = generate_scenario_grid(
        cfg.error_types, cfg.injection_rates, cfg.severities, cfg.modes, cfg.arities, cfg.seeds
    )
    if max_scenarios is not None:
        specs = specs[:max_scenarios]

    rows: list[dict[str, Any]] = []
    for spec in specs:
        res = run_injection(eval_df, spec, reliability_masks=reliability_masks)
        inj_idx = np.where(res.is_injected_row)[0]
        base_meta = {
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
        }

        if not bundles:
            rows.append(base_meta)
            continue

        # Predict ONLY on injected rows for speed (uninjected rows are guaranteed bit-identical)
        corrupted_slice = res.corrupted_df.iloc[inj_idx]
        for mname, bundle in bundles.items():
            full_pred = clean_preds[mname].copy()
            if len(inj_idx) > 0:
                p_sub = bundle.predict_proba(corrupted_slice)
                yhat_sub = (p_sub[:, 1] >= bundle.decision_threshold).astype(int)
                full_pred[inj_idx] = yhat_sub
                flips = int(np.sum(yhat_sub != clean_preds[mname][inj_idx]))
                flip_rate_on_injected = float(flips / len(inj_idx))
            else:
                flips = 0
                flip_rate_on_injected = 0.0

            cm = clean_metrics[mname]
            # Fast corrupted F1/FPR/FNR from full_pred
            corr_m = compute_binary_metrics(y_true, full_pred, full_pred.astype(float))
            row = dict(base_meta)
            row.update(
                {
                    "model_name": mname,
                    "model_seed": model_seed,
                    "decision_flip_count": flips,
                    "decision_flip_rate_on_injected": flip_rate_on_injected,
                    "decision_flip_rate_overall": float(flips / max(len(eval_df), 1)),
                    "clean_macro_f1": cm["macro_f1"],
                    "corrupted_macro_f1": corr_m["macro_f1"],
                    "delta_macro_f1": corr_m["macro_f1"] - cm["macro_f1"],
                    "clean_fpr": cm["fpr"],
                    "corrupted_fpr": corr_m["fpr"],
                    "clean_fnr": cm["fnr"],
                    "corrupted_fnr": corr_m["fnr"],
                }
            )
            rows.append(row)

    out_df = pd.DataFrame(rows)
    out_df.to_csv(reports_dir / output_filename, index=False)
    return out_df


def run_verified_clean_control_audit(cfg: IP2Config, model_seed: int = 42) -> pd.DataFrame:
    """Evaluate the 567 verified_clean high-confidence control subset separately (Karar 1 & EXP-2E)."""
    feat_cols = get_feature_allowlist(cfg.paths["feature_contract"], "without_ports")
    label_contract = load_label_contract(cfg.paths["label_contract"])
    read_cols = sorted(
        set(feat_cols) | {"weekly_pair_id", "weekly_split", "label_multiclass", "s3_verified"}
    )
    ctrl_df = pd.read_parquet(cfg.paths["verified_clean_reference"], columns=read_cols)
    ctrl_df = apply_label_contract(ctrl_df, label_contract, policy=cfg.label_policy)
    return run_injection_evaluation(
        cfg,
        model_seed=model_seed,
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
