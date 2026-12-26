"""Three-arm RAW / CAL-DEFAULT / CAL-MAPPED control experiment for IP2 (Option A).

Evaluates existing fixed P1-CNS2022 without_ports ModelBundles across the exact 960
deterministic injection scenarios WITHOUT retraining models and WITHOUT overwriting
any existing EXP-2D outputs.

Terminology note:
- ``CAL-MAPPED`` applies the threshold mapping ``p_cal >= g(0.50)`` in binary tasks.
  Because ``IsotonicRegression`` is piecewise-constant, ``g(0.50)`` can lie on a flat
  plateau so flows with ``p_raw < 0.50`` on the same plateau tie at ``g(0.50)``.
- When exact RAW decision-boundary preservation is required over piecewise-constant
  calibrators, use :func:`predict_binary_cal_preserved_tiebreak`, which enforces
  ``(p_cal > g(0.50)) or (p_cal == g(0.50) and p_raw >= 0.50)``.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from sezgi.ip2.config import IP2Config
from sezgi.ip2.features import build_feature_reliability_masks, get_feature_allowlist
from sezgi.ip2.injection.engine import generate_scenario_grid, run_injection
from sezgi.ip2.labels import (
    apply_label_contract,
    attach_cns2022_labels,
    load_cns2022_reference_labels,
    load_label_contract,
)
from sezgi.ip2.models.bundle import ModelBundle, load_model_bundle
from sezgi.ip2.models.train import _encode_targets


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fast_binary_full_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    """Vectorized O(N) binary macro-F1, precision, recall, FPR, and FNR via bincount."""
    idx = (y_true.astype(np.int64) << 1) | y_pred.astype(np.int64)
    c = np.bincount(idx, minlength=4)
    tn, fp, fn, tp = int(c[0]), int(c[1]), int(c[2]), int(c[3])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    prec_pos = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    rec_pos = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1_0 = float(2 * tn / (2 * tn + fp + fn)) if (2 * tn + fp + fn) > 0 else 0.0
    f1_1 = float(2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else 0.0
    return {
        "macro_f1": 0.5 * (f1_0 + f1_1),
        "precision": prec_pos,
        "recall": rec_pos,
        "fpr": fpr,
        "fnr": fnr,
    }


def fast_multiclass_full_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    n_classes: int,
) -> dict[str, float]:
    """Vectorized O(N) multiclass supported macro-F1, macro precision, macro recall, and all9 macro-F1."""
    idx = y_true.astype(np.int64) * n_classes + y_pred.astype(np.int64)
    cm = np.bincount(idx, minlength=n_classes * n_classes).reshape(n_classes, n_classes)
    tp = np.diag(cm).astype(np.float64)
    sup = cm.sum(axis=1).astype(np.float64)
    pred_cnt = cm.sum(axis=0).astype(np.float64)
    prec = np.where(pred_cnt > 0, tp / np.maximum(pred_cnt, 1.0), 0.0)
    rec = np.where(sup > 0, tp / np.maximum(sup, 1.0), 0.0)
    denom = sup + pred_cnt
    f1s = np.where(denom > 0, (2.0 * tp) / np.maximum(denom, 1.0), 0.0)
    sup_mask = sup > 0
    return {
        "macro_f1_supported": float(f1s[sup_mask].mean()) if np.any(sup_mask) else 0.0,
        "macro_f1_all9": float(f1s.mean()),
        "precision": float(prec[sup_mask].mean()) if np.any(sup_mask) else 0.0,
        "recall": float(rec[sup_mask].mean()) if np.any(sup_mask) else 0.0,
    }


def predict_binary_cal_preserved_tiebreak(
    p_raw: np.ndarray,
    p_cal: np.ndarray,
    t_cal: float,
    raw_threshold: float = 0.5,
    atol: float = 1e-12,
) -> np.ndarray:
    """Exact decision-boundary-preserving binary rule with isotonic plateau tie-break.

    Predicts class 1 iff:
        (p_cal > t_cal)  OR  (p_cal == t_cal AND p_raw >= raw_threshold)

    where ``t_cal = g(raw_threshold)``. For any monotonically non-decreasing calibrator ``g``
    (including piecewise-constant ``IsotonicRegression``), this tie-break resolves flat-plateau
    equalities and reproduces ``(p_raw >= raw_threshold)`` identically.
    """
    p_r = np.asarray(p_raw, dtype=np.float64)
    p_c = np.asarray(p_cal, dtype=np.float64)
    on_plateau = np.isclose(p_c, float(t_cal), atol=atol, rtol=0.0)
    strictly_above = (p_c > float(t_cal)) & (~on_plateau)
    return (strictly_above | (on_plateau & (p_r >= float(raw_threshold)))).astype(np.int64)


def compute_three_arm_predictions(
    raw_probs: np.ndarray,
    bundle: ModelBundle,
    raw_threshold: float = 0.5,
) -> dict[str, tuple[np.ndarray, float, int]]:
    """Derive RAW, CAL-DEFAULT, and CAL-MAPPED predictions from a single raw_probs matrix.

    Returns dict mapping arm name -> (y_pred, threshold_used, plateau_tie_count).
    For binary isotonic calibration, CAL-MAPPED uses ``p_cal >= t_cal`` where ``t_cal = g(0.50)``;
    exact equality (``p_cal == t_cal``) is explicitly counted so isotonic flat-plateau tie
    effects are transparent. For strict RAW boundary preservation on isotonic plateaus, see
    :func:`predict_binary_cal_preserved_tiebreak`.
    For multiclass:
      - RAW: argmax(raw_probs)
      - CAL-DEFAULT: argmax(cal_probs)
      - CAL-MAPPED: argmax(raw_probs) for non-order-preserving OvR calibrators (and
        identical to CAL-DEFAULT for argmax-preserving temperature_scaling / identity),
        making argmax-preservation drift explicit.
    """
    cal_probs = bundle.calibrator.transform_proba(raw_probs)
    if bundle.task == "binary":
        p_raw = raw_probs[:, 1]
        p_cal = cal_probs[:, 1]
        t_mapped = float(bundle.calibrator.decision_preserving_threshold(raw_threshold))
        tie_cnt = int(np.sum(np.isclose(p_cal, t_mapped, atol=1e-12, rtol=0.0)))
        pred_raw = (p_raw >= raw_threshold).astype(np.int64)
        pred_cal_def = (p_cal >= raw_threshold).astype(np.int64)
        pred_cal_mapped = (p_cal >= t_mapped).astype(np.int64)
        return {
            "RAW": (pred_raw, float(raw_threshold), 0),
            "CAL-DEFAULT": (pred_cal_def, float(raw_threshold), 0),
            "CAL-MAPPED": (pred_cal_mapped, t_mapped, tie_cnt),
        }

    pred_raw = np.argmax(raw_probs, axis=1).astype(np.int64)
    pred_cal_def = np.argmax(cal_probs, axis=1).astype(np.int64)
    # Temperature scaling and identity preserve argmax exactly; OvR Platt may alter argmax
    if bundle.calibrator.method in {"identity", "temperature_scaling"}:
        pred_cal_mapped = pred_cal_def
    else:
        pred_cal_mapped = pred_raw
    return {
        "RAW": (pred_raw, float("nan"), 0),
        "CAL-DEFAULT": (pred_cal_def, float("nan"), 0),
        "CAL-MAPPED": (pred_cal_mapped, float("nan"), 0),
    }


def inspect_calibrator_thresholds(
    models_root: Path,
    models: list[str],
    seeds: list[int],
    feature_set: str = "without_ports",
) -> list[dict[str, Any]]:
    """Inspect binary calibrator threshold mapping g(0.50), plateau bounds, and effective raw threshold."""
    grid = np.linspace(0.0, 1.0, 10001)
    probe = np.column_stack([1.0 - grid, grid])
    rows: list[dict[str, Any]] = []
    for mname in models:
        for s in seeds:
            bdir = models_root / "binary" / feature_set / mname / f"seed_{s}"
            if not (bdir / "bundle_manifest.json").exists():
                continue
            b = load_model_bundle(bdir)
            cal_grid = b.calibrator.transform_proba(probe)[:, 1]
            t_pres = float(b.calibrator.decision_preserving_threshold(0.5))
            idx_def = np.where(cal_grid >= 0.5)[0]
            eff_raw_def = float(grid[idx_def[0]]) if len(idx_def) > 0 else float("nan")
            idx_tie = np.where(np.isclose(cal_grid, t_pres, atol=1e-12, rtol=0.0))[0]
            plateau_lo = float(grid[idx_tie[0]]) if len(idx_tie) > 0 else 0.5
            plateau_hi = float(grid[idx_tie[-1]]) if len(idx_tie) > 0 else 0.5
            rows.append(
                {
                    "model_name": mname,
                    "seed": int(s),
                    "calibration_method": b.calibrator.method,
                    "is_calibrated": bool(b.calibrator.is_calibrated),
                    "t_cal_g_of_050": t_pres,
                    "effective_raw_threshold_for_cal_050": eff_raw_def,
                    "isotonic_plateau_raw_min_at_t_cal": plateau_lo,
                    "isotonic_plateau_raw_max_at_t_cal": plateau_hi,
                    "plateau_width_raw": plateau_hi - plateau_lo,
                }
            )
    return rows


def run_raw_cal_control_experiment(
    cfg: IP2Config,
    label_policy: str | None = None,
    tasks: list[str] | None = None,
    seeds: list[int] | None = None,
    max_scenarios: int | None = None,
    eval_df_override: pd.DataFrame | None = None,
    output_filename: str = "ip2_raw_calibration_control.csv",
    also_write_gzip: bool = True,
) -> pd.DataFrame:
    """Run three-arm (RAW, CAL-DEFAULT, CAL-MAPPED) control across fixed models and 960 scenarios.

    Computes raw_probs ONCE per (scenario, model) and derives all three decision arms simultaneously,
    guaranteeing identical models, seeds, scenarios, flow IDs, and corrupted feature matrices.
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
        ds_sha = "override_subset"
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

    y_true_by_task: dict[str, np.ndarray] = {}
    if "binary" in tasks:
        y_true_by_task["binary"] = _encode_targets(eval_df, "binary", ("Benign", "Attack"))
    if "multiclass" in tasks:
        y_true_by_task["multiclass"] = _encode_targets(
            eval_df, "multiclass", label_contract.canonical_attack_families
        )

    n_mc = len(label_contract.canonical_attack_families)
    models_root = cfg.paths["models_dir"] / policy

    # Load all fixed models and compute clean baselines for all 3 arms once
    loaded_models: list[dict[str, Any]] = []
    t_init = time.perf_counter()
    for task in tasks:
        y_t = y_true_by_task[task]
        for mname in cfg.models:
            for mseed in seeds:
                bdir = models_root / task / fset / mname / f"seed_{mseed}"
                if not (bdir / "bundle_manifest.json").exists():
                    continue
                bundle = load_model_bundle(bdir)
                X_clean = bundle.preprocessor.transform(eval_df)
                raw_clean_p = bundle.model.predict_proba(X_clean)
                clean_arms = compute_three_arm_predictions(raw_clean_p, bundle, raw_threshold=0.5)
                clean_metrics: dict[str, dict[str, float]] = {}
                for arm_name, (yhat_c, _, _) in clean_arms.items():
                    clean_metrics[arm_name] = (
                        fast_binary_full_metrics(y_t, yhat_c)
                        if task == "binary"
                        else fast_multiclass_full_metrics(y_t, yhat_c, n_classes=n_mc)
                    )
                loaded_models.append(
                    {
                        "task": task,
                        "model_name": mname,
                        "model_seed": int(mseed),
                        "bundle": bundle,
                        "clean_arms": clean_arms,
                        "clean_metrics": clean_metrics,
                    }
                )

    print(
        f"[RAW-CAL-INIT] Loaded {len(loaded_models)} fixed models ({policy}/{fset}) "
        f"on {len(eval_df):,} flows in {time.perf_counter() - t_init:.1f}s",
        flush=True,
    )

    specs = generate_scenario_grid(
        cfg.error_types, cfg.injection_rates, cfg.severities, cfg.modes, cfg.arities, cfg.seeds
    )
    if max_scenarios is not None:
        specs = specs[:max_scenarios]

    n_specs = len(specs)
    n_total = max(len(eval_df), 1)
    total_inj_s = 0.0
    total_inf_s = 0.0
    rows: list[dict[str, Any]] = []
    t_loop = time.perf_counter()

    for s_idx, spec in enumerate(specs, start=1):
        t0 = time.perf_counter()
        res = run_injection(eval_df, spec, reliability_masks=reliability_masks)
        inj_s = float(time.perf_counter() - t0)
        total_inj_s += inj_s

        inj_idx = np.where(res.is_injected_row)[0]
        n_inj = len(inj_idx)
        corrupted_slice = res.corrupted_df.iloc[inj_idx]

        base_meta = {
            "label_policy": policy,
            "dataset_version": cfg.dataset_version,
            "dataset_sha256": ds_sha,
            "config_hash": cfg.config_hash,
            "scenario_id": spec.scenario_id,
            "seed": int(spec.seed),
            "error_type": spec.error_type,
            "target_rate": float(res.target_rate),
            "realized_rate": float(res.realized_rate),
            "target_count": int(res.target_count),
            "realized_count": int(res.realized_count),
            "eligible_pool_size": int(res.eligible_pool_size),
            "eligible_pool_insufficient": bool(res.eligible_pool_insufficient),
            "severity": spec.severity,
            "mode": spec.mode,
            "arity": spec.arity,
            "injection_gen_seconds": inj_s,
        }

        for entry in loaded_models:
            task = entry["task"]
            mname = entry["model_name"]
            mseed = entry["model_seed"]
            bundle: ModelBundle = entry["bundle"]
            y_t = y_true_by_task[task]

            t_inf0 = time.perf_counter()
            if n_inj > 0:
                X_sub = bundle.preprocessor.transform(corrupted_slice)
                raw_sub_p = bundle.model.predict_proba(X_sub)
                sub_arms = compute_three_arm_predictions(raw_sub_p, bundle, raw_threshold=0.5)
            else:
                sub_arms = None
            inf_s = float(time.perf_counter() - t_inf0)
            total_inf_s += inf_s

            for arm_name in ("RAW", "CAL-DEFAULT", "CAL-MAPPED"):
                clean_pred, t_used, clean_ties = entry["clean_arms"][arm_name]
                cm_clean = entry["clean_metrics"][arm_name]

                full_pred = clean_pred.copy()
                if sub_arms is not None and n_inj > 0:
                    yhat_sub, t_used, inj_ties = sub_arms[arm_name]
                    full_pred[inj_idx] = yhat_sub
                    flips = int(np.sum(yhat_sub != clean_pred[inj_idx]))
                    flip_inj = float(flips / n_inj)
                else:
                    flips = 0
                    flip_inj = 0.0
                    inj_ties = 0

                row = dict(base_meta)
                row.update(
                    {
                        "task": task,
                        "model_name": mname,
                        "model_seed": mseed,
                        "calibration_method": bundle.manifest.get("calibration_method", ""),
                        "is_calibrated": bool(bundle.manifest.get("is_calibrated", False)),
                        "decision_arm": arm_name,
                        "decision_threshold_used": t_used,
                        "isotonic_tie_count_on_clean": int(clean_ties),
                        "isotonic_tie_count_on_injected": int(inj_ties),
                        "inference_seconds": inf_s,
                        "decision_flip_count": flips,
                        "decision_flip_rate_on_injected": flip_inj,
                        "decision_flip_rate_overall": float(flips / n_total),
                    }
                )
                if task == "binary":
                    corr_m = fast_binary_full_metrics(y_t, full_pred)
                    row.update(
                        {
                            "clean_macro_f1": cm_clean["macro_f1"],
                            "corrupted_macro_f1": corr_m["macro_f1"],
                            "delta_macro_f1": corr_m["macro_f1"] - cm_clean["macro_f1"],
                            "clean_precision": cm_clean["precision"],
                            "corrupted_precision": corr_m["precision"],
                            "delta_precision": corr_m["precision"] - cm_clean["precision"],
                            "clean_recall": cm_clean["recall"],
                            "corrupted_recall": corr_m["recall"],
                            "delta_recall": corr_m["recall"] - cm_clean["recall"],
                            "clean_fpr": cm_clean["fpr"],
                            "corrupted_fpr": corr_m["fpr"],
                            "delta_fpr": corr_m["fpr"] - cm_clean["fpr"],
                            "clean_fnr": cm_clean["fnr"],
                            "corrupted_fnr": corr_m["fnr"],
                            "delta_fnr": corr_m["fnr"] - cm_clean["fnr"],
                        }
                    )
                else:
                    corr_m = fast_multiclass_full_metrics(y_t, full_pred, n_classes=n_mc)
                    row.update(
                        {
                            "clean_macro_f1": cm_clean["macro_f1_supported"],
                            "corrupted_macro_f1": corr_m["macro_f1_supported"],
                            "delta_macro_f1": corr_m["macro_f1_supported"] - cm_clean["macro_f1_supported"],
                            "clean_precision": cm_clean["precision"],
                            "corrupted_precision": corr_m["precision"],
                            "delta_precision": corr_m["precision"] - cm_clean["precision"],
                            "clean_recall": cm_clean["recall"],
                            "corrupted_recall": corr_m["recall"],
                            "delta_recall": corr_m["recall"] - cm_clean["recall"],
                            "clean_fpr": np.nan,
                            "corrupted_fpr": np.nan,
                            "delta_fpr": np.nan,
                            "clean_fnr": np.nan,
                            "corrupted_fnr": np.nan,
                            "delta_fnr": np.nan,
                        }
                    )
                rows.append(row)

        del res, corrupted_slice
        if s_idx % 60 == 0 or s_idx == n_specs:
            elapsed = time.perf_counter() - t_loop
            eta = (elapsed / s_idx) * (n_specs - s_idx)
            print(
                f"[RAW-CAL] {s_idx}/{n_specs} scenarios ({len(rows):,} arm-rows) | "
                f"elapsed={elapsed/60:.1f}m | inj_gen={total_inj_s/60:.1f}m | "
                f"model_inf={total_inf_s/60:.1f}m | ETA={eta/60:.1f}m",
                flush=True,
            )

    out_df = pd.DataFrame(rows)
    out_path = reports_dir / output_filename
    out_df.to_csv(out_path, index=False)

    if also_write_gzip:
        gz_path = reports_dir / f"{output_filename}.gz"
        with out_path.open("rb") as f_in, gzip.open(gz_path, "wb", compresslevel=9) as f_out:
            shutil.copyfileobj(f_in, f_out)

    timing_payload = {
        "label_policy": policy,
        "feature_set": fset,
        "models_evaluated": len(loaded_models),
        "decision_arms": ["RAW", "CAL-DEFAULT", "CAL-MAPPED"],
        "unique_scenarios": n_specs,
        "total_arm_rows": int(len(out_df)),
        "total_injection_gen_seconds": float(total_inj_s),
        "total_model_inference_seconds": float(total_inf_s),
        "wall_clock_seconds": float(time.perf_counter() - t_loop),
        "calibrator_threshold_inspection": inspect_calibrator_thresholds(
            models_root, cfg.models, seeds, feature_set=fset
        ),
    }
    timing_path = reports_dir / output_filename.replace(".csv", "_timing.json")
    timing_path.write_text(json.dumps(timing_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_df
