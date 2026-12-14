"""Command-line interface and pilot pipeline orchestrator for IP1."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import pandas as pd

from sezgi.ip1.acquire import audit_csv_timestamps, compute_sha256, verify_manifest
from sezgi.ip1.adjudicate import run_adjudication
from sezgi.ip1.config import IP1Config, load_ip1_config
from sezgi.ip1.contract import load_contract, map_and_validate_frame
from sezgi.ip1.dataset import assemble_b_centric_dataset
from sezgi.ip1.delta import write_deltas_parquet
from sezgi.ip1.extract import (
    check_distrinet_consistency,
    collect_docker_provenance,
    report_unb_comparison,
    run_docker_extractor,
    write_provenance,
)
from sezgi.ip1.label import label_flows_distrinet
from sezgi.ip1.match import match_flows
from sezgi.ip1.pcap_reader import extract_packets_for_windows
from sezgi.ip1.reference_features import recompute_flow_features
from sezgi.ip1.sample import build_verification_sample
from sezgi.ip1.split import create_split_manifest, save_split_manifest, verify_no_group_leakage


def _read_csv_resilient(path: Path) -> pd.DataFrame:
    """Read CSV with UTF-8 fallback to latin1 (UNB Thursday en-dash) and drop all-NaN blank rows."""
    try:
        df = pd.read_csv(path, low_memory=False, encoding="utf-8")
    except UnicodeDecodeError:
        df = pd.read_csv(path, low_memory=False, encoding="latin1")
    return df.dropna(how="all").reset_index(drop=True)


def _assign_flow_uids(df: pd.DataFrame, prefix: str) -> pd.DataFrame:
    out = df.copy()
    out["flow_uid"] = [f"{prefix}_{i:07d}" for i in range(len(out))]
    return out


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def run_pilot_from_csvs(
    cfg: IP1Config,
    day: str,
    pcap_path: Path,
    csv_a_path: Path,
    csv_b_path: Path,
    distrinet_csv_path: Path | None = None,
    unb_csv_path: Path | None = None,
    output_processed_dir: Path | None = None,
    reports_dir: Path | None = None,
    splits_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute contract -> consistency -> label -> match -> delta -> split -> sample -> verify -> assemble."""
    contract = load_contract(cfg.contract_path)
    out_dir = output_processed_dir or (cfg.data_root / "processed" / day)
    rep_dir = reports_dir or cfg.reports_dir
    spl_dir = splits_dir or (cfg.data_root / "splits")
    out_dir.mkdir(parents=True, exist_ok=True)
    rep_dir.mkdir(parents=True, exist_ok=True)
    spl_dir.mkdir(parents=True, exist_ok=True)

    raw_a = _read_csv_resilient(csv_a_path)
    raw_b = _read_csv_resilient(csv_b_path)
    df_a = _assign_flow_uids(map_and_validate_frame(raw_a, contract, source_key="extractor_a"), f"{day}_a")
    df_b = _assign_flow_uids(map_and_validate_frame(raw_b, contract, source_key="extractor_b"), f"{day}_b")

    # Blocking Gate 1: B vs DistriNet published CSV (if provided).
    distrinet_gate: dict[str, Any] | None = None
    if distrinet_csv_path is not None:
        raw_d = _read_csv_resilient(distrinet_csv_path)
        df_d = map_and_validate_frame(raw_d, contract, source_key="distrinet_csv")
        distrinet_gate = check_distrinet_consistency(
            df_b,
            df_d,
            contract,
            max_row_diff=cfg.distrinet_max_row_diff,
            min_feature_agree=cfg.distrinet_min_feature_agree,
        )
        _write_json(rep_dir / f"{day}_distrinet_consistency.json", distrinet_gate)
        if not distrinet_gate["passed"]:
            raise RuntimeError(
                f"Blocking B <-> DistriNet gate FAILED: row_diff={distrinet_gate['row_diff_ratio']:.4f}, "
                f"min_per_feature_agree={distrinet_gate['min_per_feature_agree']:.4f} "
                f"({distrinet_gate['min_per_feature_name']}), "
                f"joint_feature_agree={distrinet_gate['joint_feature_agree_rate']:.4f}"
            )

    # Non-blocking diagnostic: A vs UNB V3 CSV (if provided).
    unb_report: dict[str, Any] | None = None
    if unb_csv_path is not None:
        ts_audit = audit_csv_timestamps(unb_csv_path)
        _write_json(rep_dir / f"{day}_unb_timestamp_audit.json", ts_audit)
        raw_u = _read_csv_resilient(unb_csv_path)
        df_u = map_and_validate_frame(raw_u, contract, source_key="unb_csv")
        unb_report = report_unb_comparison(df_a, df_u, contract)
        _write_json(rep_dir / f"{day}_unb_comparison.json", unb_report)

    # Step 2: Label B flows with DistriNet WTMC2021 rules (Attempted preserved).
    df_b = label_flows_distrinet(df_b, day=day, schedule_path=cfg.attack_schedule_path)

    # Step 4: Flow matching (5-tuple + ±1s, B denominator).
    match_out = match_flows(
        df_a,
        df_b,
        match_window_s=cfg.match_window_s,
        min_match_rate=cfg.min_match_rate,
    )
    _write_json(rep_dir / f"{day}_match_report.json", match_out.report)
    match_out.matched_pairs.to_parquet(out_dir / "matched_pairs.parquet", index=False)
    match_out.unmatched_a.to_parquet(out_dir / "unmatched_a.parquet", index=False)
    match_out.unmatched_b.to_parquet(out_dir / "unmatched_b.parquet", index=False)

    # Step 5: Streaming Equation (1) delta_j calculation directly to Parquet (bounded RAM).
    pair_flags, delta_summary = write_deltas_parquet(
        match_out.matched_pairs,
        df_a,
        df_b,
        contract,
        parquet_path=out_dir / "deltas.parquet",
    )
    delta_summary.to_csv(rep_dir / f"{day}_delta_feature_summary.csv", index=False)

    # Step 6: Leakage-free session grouping & 60/20/20 temporal split (BEFORE sampling).
    input_hashes = {
        "pcap": compute_sha256(pcap_path),
        "extractor_a_csv": compute_sha256(csv_a_path),
        "extractor_b_csv": compute_sha256(csv_b_path),
    }
    manifest_df, split_meta = create_split_manifest(
        df_b=df_b,
        matched_pairs=match_out.matched_pairs,
        unmatched_a=match_out.unmatched_a,
        split_ratios=cfg.split_ratios,
        session_gap_s=cfg.session_gap_s,
        random_seed=cfg.random_seed,
        input_hashes=input_hashes,
    )
    verify_no_group_leakage(manifest_df)
    save_split_manifest(
        manifest_df,
        split_meta,
        csv_gz_path=spl_dir / f"pilot_{day}_split_manifest.csv.gz",
        meta_json_path=rep_dir / f"{day}_split_metadata.json",
    )

    # Step 7a: Separated unbiased & error-enriched stratified sampling with fixed pre-verification buffer.
    sample_min_total = math.ceil(cfg.min_verified_flows * (1.0 + cfg.sample_oversample_ratio))
    sample_test_unbiased = math.ceil(cfg.test_unbiased_min * (1.0 + cfg.sample_oversample_ratio))
    sample_out = build_verification_sample(
        matched_pairs=match_out.matched_pairs,
        pair_flags=pair_flags,
        manifest_df=manifest_df,
        df_b=df_b,
        unmatched_a=match_out.unmatched_a,
        min_total=sample_min_total,
        test_unbiased_min=sample_test_unbiased,
        test_delta_exceed_target=cfg.test_delta_exceed_target,
        appendix_sample_max=cfg.appendix_sample_max,
        random_seed=cfg.random_seed,
    )
    _write_json(rep_dir / f"{day}_sampling_report.json", sample_out.report)

    # Step 7b: Single-pass dpkt PCAP verification on each extractor's own boundaries + sampled appendixes.
    win_cols = [
        "flow_uid",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "start_epoch_us",
        "end_epoch_us",
    ]
    sampled_a_uids = set(sample_out.sampled_pairs["flow_uid_a"].astype(str))
    sampled_b_uids = set(sample_out.sampled_pairs["flow_uid_b"].astype(str))
    sampled_app_uids = (
        set(sample_out.sampled_appendixes["flow_uid"].astype(str))
        if len(sample_out.sampled_appendixes)
        else set()
    )
    windows_a = df_a[df_a["flow_uid"].isin(sampled_a_uids)][win_cols]
    windows_b = df_b[df_b["flow_uid"].isin(sampled_b_uids)][win_cols]
    windows_app = df_a[df_a["flow_uid"].isin(sampled_app_uids)][win_cols]
    all_windows = pd.concat([windows_a, windows_b, windows_app], ignore_index=True)

    pkts_by_flow, pcap_stats = extract_packets_for_windows(pcap_path, all_windows)

    ref_a = {
        str(rec["flow_uid"]): recompute_flow_features(
            pkts_by_flow[str(rec["flow_uid"])],
            rec,
            contract,
            flow_timeout_s=cfg.flow_timeout_s,
            activity_timeout_s=cfg.activity_timeout_s,
        )
        for rec in windows_a.to_dict("records")
    }
    ref_b = {
        str(rec["flow_uid"]): recompute_flow_features(
            pkts_by_flow[str(rec["flow_uid"])],
            rec,
            contract,
            flow_timeout_s=cfg.flow_timeout_s,
            activity_timeout_s=cfg.activity_timeout_s,
        )
        for rec in windows_b.to_dict("records")
    }

    appendix_audit_rows: list[dict[str, Any]] = []
    for rec in windows_app.to_dict("records"):
        uid = str(rec["flow_uid"])
        res_app = recompute_flow_features(
            pkts_by_flow[uid],
            rec,
            contract,
            flow_timeout_s=cfg.flow_timeout_s,
            activity_timeout_s=cfg.activity_timeout_s,
        )
        appendix_audit_rows.append(
            {
                "flow_uid": uid,
                "self_check_passed": bool(res_app["self_check_passed"]),
                "packet_count_ref": int(res_app["packet_count_ref"]),
                "boundary_ok": bool(res_app["boundary_ok"]),
                "boundary_violation_type": res_app["boundary_violation_type"],
            }
        )
    appendix_audit_df = pd.DataFrame(
        appendix_audit_rows,
        columns=[
            "flow_uid",
            "self_check_passed",
            "packet_count_ref",
            "boundary_ok",
            "boundary_violation_type",
        ],
    )
    appendix_audit_df.to_parquet(out_dir / "unmatched_a_appendix_audit.parquet", index=False)

    adj_out = run_adjudication(
        sampled_pairs=sample_out.sampled_pairs,
        df_a=df_a,
        df_b=df_b,
        ref_a=ref_a,
        ref_b=ref_b,
        contract=contract,
        needs_review_threshold=cfg.needs_review_threshold,
    )
    adj_out.verified_errors.to_parquet(out_dir / "verified_errors.parquet", index=False)
    adj_out.feature_report.to_csv(rep_dir / f"{day}_verification_feature_report.csv", index=False)

    # Step 8: Assemble B-centric downstream dataset + linked A + unmatched A E2 table.
    b_ds, matched_a_ds, e2_ds = assemble_b_centric_dataset(
        df_b=df_b,
        df_a=df_a,
        matched_pairs=match_out.matched_pairs,
        pair_flags=pair_flags,
        manifest_df=manifest_df,
        sampled_pairs=sample_out.sampled_pairs,
        pair_verification_summary=adj_out.pair_verification_summary,
        unmatched_a=match_out.unmatched_a,
    )
    b_ds.to_parquet(out_dir / "b_centric_dataset.parquet", index=False)
    matched_a_ds.to_parquet(out_dir / "matched_a_features.parquet", index=False)
    e2_ds.to_parquet(out_dir / "unmatched_a_e2.parquet", index=False)

    test_unbiased_verified_count = int(
        ((b_ds["split"] == "test") & (b_ds["sample_kind"] == "unbiased") & b_ds["s3_verified"]).sum()
    )
    self_check_failed_count = int((~adj_out.pair_verification_summary["s3_verified"]).sum())
    test_unbiased_passed = test_unbiased_verified_count >= cfg.test_unbiased_min
    gate_report: dict[str, Any] = {
        "day": day,
        "s1_extractors": ["extractor_a", "extractor_b"],
        "s2_match_rate_a": match_out.report["match_rate_a"],
        "s2_match_rate_b": match_out.report["match_rate_b"],
        "s2_cardinality": match_out.report["cardinality"],
        "s2_passed": match_out.report["passes_s2"],
        "s3_sampled_pair_count": int(len(sample_out.sampled_pairs)),
        "s3_self_check_failed_count": self_check_failed_count,
        "s3_verified_pair_count": adj_out.verified_pair_count,
        "s3_passed": adj_out.verified_pair_count >= cfg.min_verified_flows,
        "s4_contract_version": contract.version,
        "s5_split_leakage_checked": True,
        "distrinet_gate_passed": distrinet_gate["passed"] if distrinet_gate else None,
        "distrinet_row_diff_ratio": distrinet_gate["row_diff_ratio"] if distrinet_gate else None,
        "distrinet_min_per_feature_agree": (
            distrinet_gate["min_per_feature_agree"] if distrinet_gate else None
        ),
        "distrinet_joint_feature_agree_rate": (
            distrinet_gate["joint_feature_agree_rate"] if distrinet_gate else None
        ),
        "test_unbiased_sampled_count": sample_out.report["test_unbiased_count"],
        "test_unbiased_count": test_unbiased_verified_count,
        "test_unbiased_passed": bool(test_unbiased_passed),
        "test_delta_exceed_achieved": sample_out.report["test_delta_exceed_achieved"],
        "test_delta_exceed_shortfall": sample_out.report["test_delta_exceed_shortfall"],
        "sampled_appendix_audited": int(len(appendix_audit_df)),
        "features_needing_review": adj_out.features_needing_review,
        "pcap_scan_stats": pcap_stats,
        "verification_status_counts": {
            k: int(v) for k, v in b_ds["verification_status"].value_counts().items()
        },
        "all_pilot_gates_passed": bool(
            match_out.report["passes_s2"]
            and adj_out.verified_pair_count >= cfg.min_verified_flows
            and test_unbiased_passed
            and (distrinet_gate["passed"] if distrinet_gate is not None else True)
        ),
    }
    _write_json(rep_dir / f"{day}_pilot_gate_report.json", gate_report)
    return gate_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m sezgi.ip1", description="SEZGI IP1 pipeline CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit-data", help="Verify data manifest SHA-256 hashes")
    p_audit.add_argument("--config", type=Path, default=Path("configs/ip1.yaml"))

    p_extract = sub.add_parser("extract", help="Run pinned Docker extractors A and B on a PCAP")
    p_extract.add_argument("--config", type=Path, default=Path("configs/ip1.yaml"))
    p_extract.add_argument("--pcap", type=Path, required=True)
    p_extract.add_argument("--day", type=str, default=None)

    p_pilot = sub.add_parser("run-pilot", help="Run full IP1 pilot pipeline and evaluate gates")
    p_pilot.add_argument("--config", type=Path, default=Path("configs/ip1.yaml"))
    p_pilot.add_argument("--day", type=str, default=None)
    p_pilot.add_argument("--pcap", type=Path, default=None)
    p_pilot.add_argument("--csv-a", type=Path, default=None)
    p_pilot.add_argument("--csv-b", type=Path, default=None)
    p_pilot.add_argument("--distrinet-csv", type=Path, default=None)
    p_pilot.add_argument("--unb-csv", type=Path, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_ip1_config(args.config)

    if args.command == "audit-data":
        errors = verify_manifest(cfg.manifest_path, cfg.data_root)
        if errors:
            for err in errors:
                print(f"ERROR: {err}")
            return 1
        print("Manifest verified with 0 errors.")
        return 0

    if args.command == "extract":
        day = args.day or cfg.pilot_day
        provenance_records = []
        for key in ("extractor_a", "extractor_b"):
            spec = cfg.extractors[key]
            out_dir = cfg.data_root / "interim" / day / key
            csv_path = run_docker_extractor(
                spec.image_tag,
                args.pcap,
                out_dir,
                flow_timeout_s=cfg.flow_timeout_s,
                activity_timeout_s=cfg.activity_timeout_s,
            )
            provenance_records.append(
                collect_docker_provenance(
                    spec, cfg.flow_timeout_s, cfg.activity_timeout_s, csv_path
                )
            )
        write_provenance(cfg.reports_dir / f"{day}_extractor_provenance.json", provenance_records)
        write_provenance(cfg.reports_dir / "extractor_provenance.json", provenance_records)
        print("Extraction and provenance recording completed.")
        return 0

    if args.command == "run-pilot":
        day = args.day or cfg.pilot_day
        pcap = args.pcap or (cfg.data_root / "raw" / day / f"{day.capitalize()}-WorkingHours.pcap")
        csv_a = args.csv_a or (cfg.data_root / "interim" / day / "extractor_a" / f"{pcap.name}_Flow.csv")
        csv_b = args.csv_b or (cfg.data_root / "interim" / day / "extractor_b" / f"{pcap.name}_Flow.csv")
        gate = run_pilot_from_csvs(
            cfg=cfg,
            day=day,
            pcap_path=pcap,
            csv_a_path=csv_a,
            csv_b_path=csv_b,
            distrinet_csv_path=args.distrinet_csv,
            unb_csv_path=args.unb_csv,
        )
        print(json.dumps(gate, indent=2))
        return 0 if gate["all_pilot_gates_passed"] else 2

    return 1
