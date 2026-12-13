"""Weekly IP1 reference dataset unification, fresh leakage-free split, and closure reporting."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from sezgi.ip1.config import IP1Config
from sezgi.ip1.split import create_split_manifest, save_split_manifest, verify_no_group_leakage

WEEK_DAYS: tuple[str, ...] = ("monday", "tuesday", "wednesday", "thursday", "friday")


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def aggregate_match_reports(
    per_day_reports: dict[str, dict[str, Any]],
    min_match_rate: float = 0.90,
) -> dict[str, Any]:
    """Combine per-day directional match reports into a weekly summary preserving exact numerators."""
    total_a = 0
    total_b = 0
    matched_pairs = 0
    direction_flip = 0
    unmatched_a_count = 0
    unmatched_b_count = 0
    reasons_a: Counter[str] = Counter()
    reasons_b: Counter[str] = Counter()
    card: Counter[str] = Counter()

    for day, rep in per_day_reports.items():
        total_a += int(rep["total_a"])
        total_b += int(rep["total_b"])
        matched_pairs += int(rep["matched_pairs"])
        direction_flip += int(rep["direction_flip_count"])
        unmatched_a_count += int(rep["unmatched_a_count"])
        unmatched_b_count += int(rep["unmatched_b_count"])
        for k, v in rep.get("unmatched_a_reasons", {}).items():
            reasons_a[k] += int(v)
        for k, v in rep.get("unmatched_b_reasons", {}).items():
            reasons_b[k] += int(v)
        for k, v in rep.get("cardinality", {}).items():
            card[k] += int(v)

    match_rate_a = (matched_pairs / total_a) if total_a > 0 else 0.0
    match_rate_b = (matched_pairs / total_b) if total_b > 0 else 0.0
    return {
        "per_day": per_day_reports,
        "weekly_total": {
            "total_a": total_a,
            "total_b": total_b,
            "matched_pairs": matched_pairs,
            "direction_flip_count": direction_flip,
            "match_rate_a": float(match_rate_a),
            "match_rate_b": float(match_rate_b),
            "min_match_rate_threshold": min_match_rate,
            "passes_s2": bool(match_rate_b >= min_match_rate),
            "unmatched_a_count": unmatched_a_count,
            "unmatched_b_count": unmatched_b_count,
            "unmatched_a_reasons": dict(reasons_a),
            "unmatched_b_reasons": dict(reasons_b),
            "cardinality": dict(card),
        },
    }


def build_weekly_class_distribution(weekly_b_df: pd.DataFrame) -> pd.DataFrame:
    """Compute per-day and ALL_WEEK class distribution across weekly splits with session counts."""
    frames: list[pd.DataFrame] = []
    for scope_name, sub_df in [
        *[(day, weekly_b_df[weekly_b_df["day"] == day]) for day in sorted(weekly_b_df["day"].unique())],
        ("ALL_WEEK", weekly_b_df),
    ]:
        grouped = (
            sub_df.groupby(["weekly_split", "label_multiclass", "label_binary"], sort=True)
            .agg(
                flow_count=("weekly_group_id", "size"),
                unique_sessions=("weekly_group_id", "nunique"),
                pilot_inspected_flows=("pilot_inspected_session", "sum"),
                verified_clean_count=("verification_status", lambda s: int((s == "verified_clean").sum())),
                verified_b_error_count=("verification_status", lambda s: int((s == "verified_b_error").sum())),
                verified_needs_review_count=(
                    "verification_status",
                    lambda s: int((s == "verified_needs_review").sum()),
                ),
            )
            .reset_index()
        )
        grouped.insert(0, "day", scope_name)
        grouped = grouped.rename(columns={"weekly_split": "split"})
        frames.append(grouped)
    return pd.concat(frames, ignore_index=True)


def build_weekly_ip1_artifacts(
    cfg: IP1Config,
    days: tuple[str, ...] = WEEK_DAYS,
) -> dict[str, Any]:
    """Assemble unified 5-day dataset, fresh 60/20/20 weekly split, and all JSON/CSV closure reports."""
    proc_root = cfg.data_root / "processed"
    rep_dir = cfg.reports_dir
    spl_dir = cfg.data_root / "splits"
    weekly_out = proc_root / "weekly"
    weekly_out.mkdir(parents=True, exist_ok=True)

    # 1. Load per-day processed B-centric datasets, matched pairs, unmatched A, verified errors, appendixes.
    b_parts: list[pd.DataFrame] = []
    mp_parts: list[pd.DataFrame] = []
    ua_parts: list[pd.DataFrame] = []
    ve_parts: list[pd.DataFrame] = []
    app_parts: list[pd.DataFrame] = []

    per_day_gates: dict[str, dict[str, Any]] = {}
    per_day_match: dict[str, dict[str, Any]] = {}
    per_day_distrinet: dict[str, dict[str, Any]] = {}
    per_day_provenance: dict[str, list[dict[str, Any]]] = {}
    per_day_verif_tables: list[pd.DataFrame] = []

    for day in days:
        d_dir = proc_root / day
        b_df = pd.read_parquet(d_dir / "b_centric_dataset.parquet")
        b_df["day"] = day
        b_df["weekly_pair_id"] = b_df["pair_id"].map(
            lambda pid: f"{day}_{pid}" if pd.notna(pid) else pd.NA
        )
        b_parts.append(b_df)

        mp_df = pd.read_parquet(d_dir / "matched_pairs.parquet")
        mp_df["day"] = day
        mp_df["weekly_pair_id"] = mp_df["pair_id"].map(lambda pid: f"{day}_{pid}")
        mp_parts.append(mp_df)

        ua_df = pd.read_parquet(d_dir / "unmatched_a_e2.parquet")
        ua_df["day"] = day
        ua_parts.append(ua_df)

        ve_df = pd.read_parquet(d_dir / "verified_errors.parquet")
        ve_df["day"] = day
        ve_df["weekly_pair_id"] = ve_df["pair_id"].map(lambda pid: f"{day}_{pid}")
        ve_parts.append(ve_df)

        app_df = pd.read_parquet(d_dir / "unmatched_a_appendix_audit.parquet")
        app_df["day"] = day
        app_parts.append(app_df)

        per_day_gates[day] = json.loads((rep_dir / f"{day}_pilot_gate_report.json").read_text(encoding="utf-8"))
        per_day_match[day] = json.loads((rep_dir / f"{day}_match_report.json").read_text(encoding="utf-8"))
        per_day_distrinet[day] = json.loads(
            (rep_dir / f"{day}_distrinet_consistency.json").read_text(encoding="utf-8")
        )
        per_day_provenance[day] = json.loads(
            (rep_dir / f"{day}_extractor_provenance.json").read_text(encoding="utf-8")
        )
        vf_df = pd.read_csv(rep_dir / f"{day}_verification_feature_report.csv")
        vf_df.insert(0, "day", day)
        per_day_verif_tables.append(vf_df)

    weekly_b = pd.concat(b_parts, ignore_index=True)
    weekly_mp = pd.concat(mp_parts, ignore_index=True)
    weekly_ua = pd.concat(ua_parts, ignore_index=True)
    weekly_ve = pd.concat(ve_parts, ignore_index=True)
    weekly_app = pd.concat(app_parts, ignore_index=True)

    # 2. Identify Wednesday pilot-inspected flow UIDs (Item 18: strictly isolated from final test split).
    wed_b = weekly_b[weekly_b["day"] == "wednesday"]
    pilot_inspected_b_uids = set(
        wed_b[wed_b["sample_kind"] != "not_sampled"]["flow_uid"].astype(str)
    )
    # Include Wednesday audited appendixes + pair_0349258 (wednesday_b_0365061) inspected during pilot run 1.
    pilot_inspected_uids = set(pilot_inspected_b_uids) | {"wednesday_b_0365061", "wednesday_a_0589337"}
    wed_app_uids = set(weekly_app[weekly_app["day"] == "wednesday"]["flow_uid"].astype(str))
    pilot_inspected_uids |= wed_app_uids

    # 3. Fresh unified 60/20/20 weekly split preserving session + temporal integrity (Items 17 & 18).
    weekly_manifest, weekly_split_meta = create_split_manifest(
        df_b=weekly_b,
        matched_pairs=weekly_mp,
        unmatched_a=weekly_ua,
        split_ratios=cfg.split_ratios,
        session_gap_s=cfg.session_gap_s,
        random_seed=cfg.random_seed,
        exclude_from_test_uids=pilot_inspected_uids,
    )
    verify_no_group_leakage(weekly_manifest)
    save_split_manifest(
        weekly_manifest,
        weekly_split_meta,
        csv_gz_path=spl_dir / "weekly_split_manifest.csv.gz",
        meta_json_path=rep_dir / "weekly_split_metadata.json",
    )

    # 4. Attach fresh weekly_group_id, weekly_split, pilot_inspected_session, independent_test_eligible.
    b_man = weekly_manifest[weekly_manifest["extractor"] == "extractor_b"].rename(
        columns={
            "group_id": "weekly_group_id",
            "split": "weekly_split",
            "pilot_seen_session": "pilot_inspected_session",
        }
    )[["flow_uid", "weekly_group_id", "weekly_split", "pilot_inspected_session"]]

    weekly_b = weekly_b.rename(
        columns={"group_id": "per_day_group_id", "split": "per_day_split"}
    ).merge(b_man, on="flow_uid", how="left")
    weekly_b["pilot_day_session"] = weekly_b["day"] == "wednesday"
    weekly_b["independent_test_eligible"] = (
        (weekly_b["weekly_split"] == "test") & (~weekly_b["pilot_inspected_session"])
    )

    # Save unified B-centric dataset AND explicitly separated verified clean reference (Item 20).
    weekly_b.to_parquet(weekly_out / "weekly_b_centric_dataset.parquet", index=False)
    clean_ref = weekly_b[weekly_b["verification_status"] == "verified_clean"].copy()
    clean_ref.to_parquet(weekly_out / "weekly_verified_clean_reference.parquet", index=False)

    # Attach weekly split to verified_errors and unmatched_a_e2.
    pair_split_map = weekly_b[weekly_b["weekly_pair_id"].notna()][
        ["weekly_pair_id", "weekly_split", "sample_kind", "pilot_inspected_session"]
    ]
    weekly_ve = weekly_ve.merge(pair_split_map, on="weekly_pair_id", how="left")
    weekly_ve.to_parquet(weekly_out / "weekly_verified_errors.parquet", index=False)

    a_man = weekly_manifest[weekly_manifest["extractor"] == "extractor_a"].rename(
        columns={"group_id": "weekly_group_id", "split": "weekly_split"}
    )[["flow_uid", "weekly_group_id", "weekly_split"]]
    weekly_ua = weekly_ua.rename(
        columns={"group_id": "per_day_group_id", "split": "per_day_split"}
    ).merge(a_man, on="flow_uid", how="left")
    weekly_ua.to_parquet(weekly_out / "weekly_unmatched_a_e2.parquet", index=False)
    weekly_app.to_parquet(weekly_out / "weekly_unmatched_a_appendix_audit.parquet", index=False)

    # 5. Generate weekly JSON & CSV closure reports (Section D).
    weekly_match = aggregate_match_reports(per_day_match, min_match_rate=cfg.min_match_rate)
    _write_json(rep_dir / "weekly_match_report.json", weekly_match)
    _write_json(rep_dir / "weekly_extractor_provenance.json", {"days": per_day_provenance})

    # Weekly verification feature report (per-day + ALL_WEEK totals).
    all_vf = pd.concat(per_day_verif_tables, ignore_index=True)
    agg_vf = (
        all_vf.groupby(["feature", "group"], sort=False)
        .agg(
            n_verified_pairs=("n_verified_pairs", "sum"),
            both_correct=("both_correct", "sum"),
            a_error=("a_error", "sum"),
            b_error=("b_error", "sum"),
            both_error_agree=("both_error_agree", "sum"),
            three_way_disagree=("three_way_disagree", "sum"),
        )
        .reset_index()
    )
    agg_vf.insert(0, "day", "ALL_WEEK")
    agg_vf["needs_review_rate"] = (
        (agg_vf["both_error_agree"] + agg_vf["three_way_disagree"]) / agg_vf["n_verified_pairs"]
    )
    agg_vf["exceeds_review_threshold"] = agg_vf["needs_review_rate"] > cfg.needs_review_threshold
    weekly_verif_csv = pd.concat([all_vf, agg_vf], ignore_index=True)
    weekly_verif_csv.to_csv(rep_dir / "weekly_verification_report.csv", index=False)

    # Weekly class distribution (Item 19).
    class_dist = build_weekly_class_distribution(weekly_b)
    class_dist.to_csv(rep_dir / "weekly_class_distribution.csv", index=False)

    # Separate unbiased vs error-enriched weekly adjudication breakdown (Item 10).
    ve_a = weekly_ve[weekly_ve["extractor"] == "extractor_a"]
    adj_by_kind = {
        str(kind): {str(k): int(v) for k, v in grp["adjudication"].value_counts().items()}
        for kind, grp in ve_a.groupby("sample_kind")
    }

    # Weekly gate report (Section D).
    all_days_passed = all(bool(rep["all_pilot_gates_passed"]) for rep in per_day_gates.values())
    all_distrinet_passed = all(bool(rep["passed"]) for rep in per_day_distrinet.values())
    total_verified = sum(int(rep["s3_verified_pair_count"]) for rep in per_day_gates.values())
    total_unbiased_test = sum(int(rep["test_unbiased_count"]) for rep in per_day_gates.values())
    weekly_verif_counts = {
        str(k): int(v) for k, v in weekly_b["verification_status"].value_counts().items()
    }
    wed_in_test = int(((weekly_b["day"] == "wednesday") & (weekly_b["weekly_split"] == "test")).sum())

    weekly_gate = {
        "days": list(days),
        "s1_extractors": ["extractor_a", "extractor_b"],
        "s2_weekly_match_rate_a": weekly_match["weekly_total"]["match_rate_a"],
        "s2_weekly_match_rate_b": weekly_match["weekly_total"]["match_rate_b"],
        "s2_weekly_passed": weekly_match["weekly_total"]["passes_s2"],
        "s3_weekly_verified_pair_count": total_verified,
        "s3_weekly_passed": total_verified >= cfg.min_verified_flows,
        "s3_weekly_unbiased_test_verified_count": total_unbiased_test,
        "s4_contract_version": "1.0.0",
        "s5_weekly_split_leakage_checked": True,
        "s5_weekly_split_metadata": weekly_split_meta,
        "pilot_inspected_flows_in_weekly_test": weekly_split_meta["pilot_seen_flows_in_test"],
        "wednesday_unseen_flows_in_weekly_test": wed_in_test,
        "distrinet_all_days_passed": all_distrinet_passed,
        "distrinet_per_day": {
            day: {
                "passed": bool(rep["passed"]),
                "row_diff_ratio": rep["row_diff_ratio"],
                "min_per_feature_agree": rep["min_per_feature_agree"],
                "min_per_feature_name": rep["min_per_feature_name"],
                "joint_feature_agree_rate": rep["joint_feature_agree_rate"],
            }
            for day, rep in per_day_distrinet.items()
        },
        "weekly_verification_status_counts": weekly_verif_counts,
        "weekly_verified_clean_reference_rows": int(len(clean_ref)),
        "weekly_adjudication_by_sample_kind": adj_by_kind,
        "weekly_features_exceeding_review_threshold": sorted(
            agg_vf[agg_vf["exceeds_review_threshold"]]["feature"].astype(str).tolist()
        ),
        "per_day_gates": per_day_gates,
        "all_weekly_gates_passed": bool(
            all_days_passed
            and all_distrinet_passed
            and weekly_match["weekly_total"]["passes_s2"]
            and total_verified >= cfg.min_verified_flows
            and weekly_split_meta["pilot_seen_flows_in_test"] == 0
        ),
    }
    _write_json(rep_dir / "weekly_gate_report.json", weekly_gate)
    return weekly_gate
