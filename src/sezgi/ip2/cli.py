"""CLI entry point for SEZGI IP2 pipeline (prepare-splits, train-models, run-injections, reports)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sezgi.ip2.config import load_ip2_config
from sezgi.ip2.experiments import (
    generate_observational_e2_e6_report,
    prepare_ip2_artifacts,
    run_injection_evaluation,
    run_reference_training,
    run_verified_clean_control_audit,
)
from sezgi.ip2.pilot_audit import run_dev_only_pilot_comparison, run_label_and_split_audit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m sezgi.ip2", description="SEZGI IP2 Pipeline CLI")
    p.add_argument("--config", type=Path, default=Path("configs/ip2.yaml"))
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("prepare-splits", help="Partition val into val_select/val_calib and run pre-training audits")

    t = sub.add_parser("train-models", help="Train, calibrate (K2), and bundle LR/RF/XGBoost reference models")
    t.add_argument("--label-policy", type=str, default=None)
    t.add_argument("--tasks", nargs="+", default=None)
    t.add_argument("--feature-sets", nargs="+", default=None)
    t.add_argument("--models", nargs="+", default=None)
    t.add_argument("--seeds", nargs="+", type=int, default=None)
    t.add_argument("--fast-smoke", action="store_true")
    t.add_argument("--sample-limit", type=int, default=None)
    t.add_argument("--n-jobs", type=int, default=6)
    t.add_argument("--output-filename", type=str, default=None)

    inj = sub.add_parser("run-injections", help="Evaluate fixed P1-CNS2022 without_ports models across 960 scenarios (EXP-2D)")
    inj.add_argument("--label-policy", type=str, default=None)
    inj.add_argument("--tasks", nargs="+", default=None)
    inj.add_argument("--seeds", nargs="+", type=int, default=None)
    inj.add_argument("--max-scenarios", type=int, default=None)
    inj.add_argument("--output-filename", type=str, default="ip2_exp2d_injection_summary.csv")

    ctrl = sub.add_parser("audit-control-subset", help="Evaluate 567 verified_clean control subset (EXP-2E)")
    ctrl.add_argument("--seeds", nargs="+", type=int, default=None)
    ctrl.add_argument("--max-scenarios", type=int, default=None)

    sub.add_parser("report-observational-e2-e6", help="Generate observational E2/E6 markdown report")
    sub.add_parser("audit-label-policies", help="Audit WTMC2021 vs CNS2022 labels and 4-way split support")
    rp = sub.add_parser("run-revised-pilot", help="Run dev-only 6-model calibration comparison (P1-WTMC2021 vs P1-CNS2022)")
    rp.add_argument("--seed", type=int, default=42)
    rp.add_argument("--n-jobs", type=int, default=6)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_ip2_config(args.config)

    if args.command == "prepare-splits":
        res = prepare_ip2_artifacts(cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.command == "train-models":
        df = run_reference_training(
            cfg,
            label_policy=args.label_policy,
            tasks=args.tasks,
            feature_sets=args.feature_sets,
            models=args.models,
            seeds=args.seeds,
            fast_smoke=args.fast_smoke,
            sample_limit=args.sample_limit,
            n_jobs=args.n_jobs,
            output_filename=args.output_filename,
        )
        print(df.to_string(index=False))
    elif args.command == "run-injections":
        df = run_injection_evaluation(
            cfg,
            label_policy=args.label_policy,
            tasks=args.tasks,
            seeds=args.seeds,
            max_scenarios=args.max_scenarios,
            output_filename=args.output_filename,
        )
        print(f"Completed {len(df)} injection evaluation rows.")
    elif args.command == "audit-control-subset":
        df = run_verified_clean_control_audit(
            cfg,
            seeds=args.seeds,
            max_scenarios=args.max_scenarios,
        )
        print(f"Completed {len(df)} verified_clean control evaluation rows.")
    elif args.command == "report-observational-e2-e6":
        out = generate_observational_e2_e6_report(cfg)
        print(f"Wrote observational E2/E6 report: {out}")
    elif args.command == "audit-label-policies":
        res = run_label_and_split_audit(cfg)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.command == "run-revised-pilot":
        cal_df, _ = run_dev_only_pilot_comparison(cfg, seed=args.seed, n_jobs=args.n_jobs)
        print(f"Completed revised dev-only pilot calibration audit ({len(cal_df)} candidate rows).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
