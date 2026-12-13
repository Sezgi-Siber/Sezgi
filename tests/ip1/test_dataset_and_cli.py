import pandas as pd

from sezgi.ip1.cli import build_parser
from sezgi.ip1.dataset import assemble_b_centric_dataset


def test_b_centric_dataset_distinguishes_verified_clean_from_unverified_b() -> None:
    # Approval Condition 6: verified clean reference vs unverified B records explicitly separated
    df_b = pd.DataFrame(
        [
            {
                "flow_uid": "b1",
                "flow_duration": 100.0,
                "label_multiclass": "Benign",
                "label_binary": "Benign",
            },
            {
                "flow_uid": "b2",
                "flow_duration": 200.0,
                "label_multiclass": "DoS Hulk",
                "label_binary": "Attack",
            },
            {
                "flow_uid": "b3",
                "flow_duration": 300.0,
                "label_multiclass": "Benign",
                "label_binary": "Benign",
            },
            {
                "flow_uid": "b4",
                "flow_duration": 400.0,
                "label_multiclass": "DoS Hulk",
                "label_binary": "Attack",
            },
        ]
    )
    df_a = pd.DataFrame(
        [
            {"flow_uid": "a1", "flow_duration": 100.0},
            {"flow_uid": "a2", "flow_duration": 250.0},
            {"flow_uid": "a4", "flow_duration": 400.0},
        ]
    )
    matched = pd.DataFrame(
        [
            {"pair_id": "p1", "flow_uid_a": "a1", "flow_uid_b": "b1", "direction_flip": False},
            {"pair_id": "p2", "flow_uid_a": "a2", "flow_uid_b": "b2", "direction_flip": False},
            {"pair_id": "p4", "flow_uid_a": "a4", "flow_uid_b": "b4", "direction_flip": True},
        ]
    )
    pair_flags = pd.DataFrame(
        [
            {
                "pair_id": "p1",
                "has_delta_exceed": False,
                "n_features_exceed": 0,
                "max_delta": 0.0,
                "has_e3_nonfinite": False,
            },
            {
                "pair_id": "p2",
                "has_delta_exceed": True,
                "n_features_exceed": 1,
                "max_delta": 0.25,
                "has_e3_nonfinite": False,
            },
            {
                "pair_id": "p4",
                "has_delta_exceed": False,
                "n_features_exceed": 0,
                "max_delta": 0.0,
                "has_e3_nonfinite": False,
            },
        ]
    )
    manifest = pd.DataFrame(
        [
            {"flow_uid": "b1", "extractor": "extractor_b", "group_id": "g1", "split": "test"},
            {"flow_uid": "b2", "extractor": "extractor_b", "group_id": "g2", "split": "test"},
            {"flow_uid": "b3", "extractor": "extractor_b", "group_id": "g3", "split": "train"},
            {"flow_uid": "b4", "extractor": "extractor_b", "group_id": "g4", "split": "val"},
            {"flow_uid": "a_app", "extractor": "extractor_a", "group_id": "g1", "split": "test"},
        ]
    )
    sampled = pd.DataFrame(
        [
            {"pair_id": "p1", "sample_kind": "unbiased"},
            {"pair_id": "p2", "sample_kind": "error_enriched"},
            {"pair_id": "p4", "sample_kind": "unbiased"},
        ]
    )
    verif = pd.DataFrame(
        [
            {
                "pair_id": "p1",
                "s3_verified": True,
                "a_has_error": False,
                "b_has_error": False,
                "has_needs_review": False,
                "boundary_ok_b": True,
                "boundary_violation_type_b": None,
            },
            {
                "pair_id": "p2",
                "s3_verified": True,
                "a_has_error": False,
                "b_has_error": True,
                "has_needs_review": True,  # Review Issue #2: b_has_error MUST NOT be masked by needs_review
                "boundary_ok_b": True,
                "boundary_violation_type_b": None,
            },
            {
                "pair_id": "p4",
                "s3_verified": True,
                "a_has_error": False,
                "b_has_error": False,
                "has_needs_review": True,
                "boundary_ok_b": True,
                "boundary_violation_type_b": None,
            },
        ]
    )
    unmatched_a = pd.DataFrame(
        [{"flow_uid": "a_app", "unmatched_reason": "tcp_appendix", "parent_flow_uid_b": "b1"}]
    )

    b_ds, a_linked_ds, e2_ds = assemble_b_centric_dataset(
        df_b, df_a, matched, pair_flags, manifest, sampled, verif, unmatched_a
    )
    idx = b_ds.set_index("flow_uid")
    assert idx.loc["b1", "verification_status"] == "verified_clean"
    assert idx.loc["b1", "sample_kind"] == "unbiased"
    assert idx.loc["b2", "verification_status"] == "verified_b_error"
    assert idx.loc["b2", "sample_kind"] == "error_enriched"
    assert idx.loc["b3", "verification_status"] == "unverified"
    assert idx.loc["b3", "sample_kind"] == "not_sampled"
    assert idx.loc["b4", "verification_status"] == "verified_needs_review"
    assert set(a_linked_ds["pair_id"]) == {"p1", "p2", "p4"}
    assert len(e2_ds) == 1
    assert e2_ds.iloc[0]["split"] == "test"
    assert e2_ds.iloc[0]["group_id"] == "g1"


def test_cli_help_and_subcommands_registered() -> None:
    parser = build_parser()
    args_pilot = parser.parse_args(["run-pilot", "--config", "configs/ip1.yaml"])
    assert args_pilot.command == "run-pilot"
    args_audit = parser.parse_args(["audit-data", "--config", "configs/ip1.yaml"])
    assert args_audit.command == "audit-data"
    args_extract = parser.parse_args(
        ["extract", "--config", "configs/ip1.yaml", "--pcap", "data/raw/wednesday/Wednesday-WorkingHours.pcap"]
    )
    assert args_extract.command == "extract"


def test_end_to_end_pilot_pipeline_on_synthetic_pcap_and_csvs(tmp_path: object) -> None:
    import socket
    from datetime import datetime
    from pathlib import Path

    import dpkt

    from sezgi.ip1.cli import run_pilot_from_csvs
    from sezgi.ip1.config import load_ip1_config
    from sezgi.ip1.contract import load_contract

    root = Path(str(tmp_path))
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    base_cfg = load_ip1_config(Path("configs/ip1.yaml"))
    cfg = base_cfg.model_copy(
        update={
            "min_verified_flows": 2,
            "test_unbiased_min": 1,
            "test_delta_exceed_target": 1,
        }
    )

    base_ts = datetime.fromisoformat("2017-07-05T10:45:00-03:00").timestamp()
    pcap_path = root / "Wednesday-WorkingHours.pcap"
    rows_a: list[dict[str, object]] = []
    rows_b: list[dict[str, object]] = []

    with pcap_path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for i in range(5):
            t0 = base_ts + i * 100.0
            t1 = t0 + 1.0
            sport = 50000 + i
            for ts, src, sp, dst, dp, flags, payload in [
                (t0, "172.16.0.1", sport, "192.168.10.50", 80, dpkt.tcp.TH_SYN | dpkt.tcp.TH_PUSH, b"GET /"),
                (t1, "192.168.10.50", 80, "172.16.0.1", sport, dpkt.tcp.TH_ACK | dpkt.tcp.TH_FIN, b"OK"),
            ]:
                tcp = dpkt.tcp.TCP(sport=sp, dport=dp, flags=flags, win=8192, data=payload)
                ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
                ip.len = len(ip)
                eth = dpkt.ethernet.Ethernet(
                    src=b"\x00\x11\x22\x33\x44\x55",
                    dst=b"\x66\x77\x88\x99\xaa\xbb",
                    type=dpkt.ethernet.ETH_TYPE_IP,
                    data=ip,
                )
                writer.writepkt(bytes(eth), ts=ts)

            def _make_row(src_key: str, fwd_pkts_override: float | None = None) -> dict[str, object]:
                row: dict[str, object] = {}
                for spec in contract.features:
                    if src_key not in spec.source_columns:
                        continue
                    col = spec.source_columns[src_key]
                    if spec.name == "flow_id":
                        row[col] = f"172.16.0.1-192.168.10.50-{sport}-80-6"
                    elif spec.name == "src_ip":
                        row[col] = "172.16.0.1"
                    elif spec.name == "src_port":
                        row[col] = sport
                    elif spec.name == "dst_ip":
                        row[col] = "192.168.10.50"
                    elif spec.name == "dst_port":
                        row[col] = 80
                    elif spec.name == "protocol":
                        row[col] = 6
                    elif spec.name == "timestamp_str":
                        row[col] = "05/07/2017 10:45:00 AM"
                    elif spec.name == "start_epoch_us":
                        row[col] = int(round(t0 * 1_000_000))
                    elif spec.name == "end_epoch_us":
                        row[col] = int(round(t1 * 1_000_000))
                    elif spec.name == "raw_label":
                        row[col] = "NeedManualLabel"
                    elif spec.name == "flow_duration":
                        row[col] = 1_000_000.0
                    elif spec.name == "tot_fwd_pkts":
                        row[col] = fwd_pkts_override if fwd_pkts_override is not None else 1.0
                    elif spec.name == "tot_bwd_pkts":
                        row[col] = 1.0
                    elif spec.name == "totlen_fwd_pkts":
                        row[col] = 5.0
                    elif spec.name == "totlen_bwd_pkts":
                        row[col] = 2.0
                    else:
                        row[col] = 0.0
                return row

            # Inject a discrepancy on extractor_a for flow 4 so delta_exceed triggers
            rows_a.append(_make_row("extractor_a", fwd_pkts_override=2.0 if i == 4 else 1.0))
            rows_b.append(_make_row("extractor_b"))

    csv_a = root / "a.csv"
    csv_b = root / "b.csv"
    pd.DataFrame(rows_a).to_csv(csv_a, index=False)
    pd.DataFrame(rows_b).to_csv(csv_b, index=False)

    gate = run_pilot_from_csvs(
        cfg=cfg,
        day="wednesday",
        pcap_path=pcap_path,
        csv_a_path=csv_a,
        csv_b_path=csv_b,
        output_processed_dir=root / "processed",
        reports_dir=root / "reports",
        splits_dir=root / "splits",
    )
    assert gate["s2_passed"] is True
    assert gate["s3_passed"] is True
    assert gate["test_unbiased_passed"] is True
    assert gate["s5_split_leakage_checked"] is True
    assert (root / "processed" / "b_centric_dataset.parquet").exists()
    assert (root / "processed" / "matched_a_features.parquet").exists()
    assert (root / "processed" / "unmatched_a_e2.parquet").exists()
    assert (root / "processed" / "unmatched_a_appendix_audit.parquet").exists()
    assert (root / "processed" / "verified_errors.parquet").exists()
    assert (root / "splits" / "pilot_wednesday_split_manifest.csv.gz").exists()
    assert (root / "reports" / "wednesday_pilot_gate_report.json").exists()

    # Review Issue #8: requiring more test_unbiased_min than available MUST fail all_pilot_gates_passed
    cfg_strict = cfg.model_copy(update={"test_unbiased_min": 50})
    gate_fail = run_pilot_from_csvs(
        cfg=cfg_strict,
        day="wednesday",
        pcap_path=pcap_path,
        csv_a_path=csv_a,
        csv_b_path=csv_b,
        output_processed_dir=root / "processed_strict",
        reports_dir=root / "reports_strict",
        splits_dir=root / "splits_strict",
    )
    assert gate_fail["test_unbiased_passed"] is False
    assert gate_fail["all_pilot_gates_passed"] is False
