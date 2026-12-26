"""End-to-end smoke tests for IP2 CLI argument parsing and scenario grid completeness."""

from pathlib import Path

from sezgi.ip2.cli import build_parser
from sezgi.ip2.config import load_ip2_config
from sezgi.ip2.injection.engine import generate_scenario_grid


def test_full_scenario_grid_has_exact_960_unique_scenarios():
    cfg = load_ip2_config(Path("configs/ip2.yaml"))
    specs = generate_scenario_grid(
        cfg.error_types,
        cfg.injection_rates,
        cfg.severities,
        cfg.modes,
        cfg.arities,
        cfg.seeds,
    )
    assert len(specs) == 960
    assert len({s.scenario_id for s in specs}) == 960


def test_cli_parser_accepts_all_subcommands():
    parser = build_parser()
    for cmd in [
        ["prepare-splits"],
        ["train-models", "--fast-smoke", "--seeds", "42"],
        ["run-injections", "--max-scenarios", "10"],
        ["audit-control-subset"],
        ["report-observational-e2-e6"],
        ["audit-label-policies"],
        ["run-revised-pilot", "--seed", "42"],
    ]:
        args = parser.parse_args(cmd)
        assert args.command == cmd[0]
