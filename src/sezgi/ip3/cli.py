"""Command-line interface for SEZGI IP3 (`python -m sezgi.ip3 <subcommand>`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from sezgi.ip3.config import load_ip3_config
from sezgi.ip3.evaluate import (
    load_ip3_development_splits,
    orchestrate_t1_calibrate,
    orchestrate_t1_train,
    verify_freeze_manifest,
    write_freeze_manifest,
)
from sezgi.ip3.pipeline import load_rule_engine_or_raise, validate_rule_engine_contract


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for all IP3 T1/T2 workflow commands."""
    parser = argparse.ArgumentParser(
        prog="python -m sezgi.ip3",
        description="SEZGI IP3 — Feature Reliability Layer, Conformal Calibration & Error Propagation CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # check-rules
    p_rules = sub.add_parser(
        "check-rules",
        help="Validate Task 2 ConsistencyRuleEngine contract and audit FPR strictly on clean train.",
    )
    p_rules.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_rules.add_argument("--sample-rows", type=int, default=5000)

    # train
    p_train = sub.add_parser(
        "train",
        help="Train 63 full + 27 cross-group OOF GBDTs, baselines, and combiner strictly on train split.",
    )
    p_train.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_train.add_argument("--device", choices=("auto", "cuda", "cpu"), default="auto")
    p_train.add_argument("--max-rows", type=int, default=None)
    p_train.add_argument("--out-dir", type=Path, default=Path("models/ip3"))

    # calibrate
    p_cal = sub.add_parser(
        "calibrate",
        help="Fit C0/C1/C2 conformal calibrators on val_calib and select conformal method on val_select.",
    )
    p_cal.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_cal.add_argument("--models-dir", type=Path, default=Path("models/ip3"))

    # eval-t1-pilot
    p_t1 = sub.add_parser(
        "eval-t1-pilot",
        help="Run T1 val_select-only pilot (96 synthetic + val_select real A; test STRICTLY forbidden).",
    )
    p_t1.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_t1.add_argument("--models-dir", type=Path, default=Path("models/ip3"))

    # freeze-t1
    p_frz = sub.add_parser(
        "freeze-t1",
        help="Generate SHA-256 T1 freeze manifest locking config, rules, and models before T2.",
    )
    p_frz.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_frz.add_argument("--pipeline-dir", type=Path, default=Path("models/ip3"))
    p_frz.add_argument("--out", type=Path, default=Path("reports/ip3/ip3_t1_freeze_manifest.json"))

    # eval-t2-full
    p_t2 = sub.add_parser(
        "eval-t2-full",
        help="Run one-shot sealed T2 test evaluation (requires verified T1 freeze manifest).",
    )
    p_t2.add_argument("--config", type=Path, default=Path("configs/ip3.yaml"))
    p_t2.add_argument("--pipeline-dir", type=Path, default=Path("models/ip3"))
    p_t2.add_argument("--frozen-manifest", type=Path, required=True)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_ip3_config(args.config)

    if args.command == "check-rules":
        engine = load_rule_engine_or_raise(cfg, enable_r33=cfg.r33_synthetic_primary)
        dev_df = load_ip3_development_splits(
            cfg,
            include_splits=("train",),
            columns=list(cfg.schema_universe_67),
        )
        sample = dev_df.loc[: max(0, int(args.sample_rows) - 1), list(cfg.schema_universe_67)].copy()
        report = validate_rule_engine_contract(engine, cfg, sample)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.command == "train":
        res = orchestrate_t1_train(
            cfg,
            device=args.device,
            max_rows=args.max_rows,
            out_dir=args.out_dir,
        )
        print(json.dumps({k: str(v) for k, v in res.items()}, indent=2, sort_keys=True))
        return 0

    if args.command == "calibrate":
        res = orchestrate_t1_calibrate(cfg, models_dir=args.models_dir)
        print(json.dumps({k: str(v) for k, v in res.items()}, indent=2, sort_keys=True))
        return 0

    if args.command == "freeze-t1":
        manifest = write_freeze_manifest(cfg, args.pipeline_dir, args.out)
        print(f"Wrote T1 freeze manifest to {args.out} ({len(manifest['pipeline_artifacts_sha256'])} artifacts).")
        return 0

    if args.command == "eval-t2-full":
        res = verify_freeze_manifest(args.frozen_manifest, cfg, args.pipeline_dir)
        print(f"Verified T1 freeze manifest ({res['n_verified_artifacts']} artifacts, commit={res['git_commit']}).")
        print("T2 one-shot execution requires explicit Task 8 orchestration approval after T1 freeze.")
        return 0

    print(
        f"Command '{args.command}' requires a fitted pipeline bundle (run 'train' and 'calibrate' first)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
