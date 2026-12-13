import socket
import struct
from pathlib import Path

import dpkt
import pandas as pd

from sezgi.ip1.contract import load_contract
from sezgi.ip1.pcap_reader import extract_packets_for_windows
from sezgi.ip1.reference_features import recompute_flow_features


def _eth_ipv4_tcp(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    win: int = 8192,
    vlan_id: int | None = None,
) -> bytes:
    tcp = dpkt.tcp.TCP(sport=src_port, dport=dst_port, flags=flags, win=win, data=payload)
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip),
        dst=socket.inet_aton(dst_ip),
        p=dpkt.ip.IP_PROTO_TCP,
        data=tcp,
    )
    ip.len = len(ip)
    if vlan_id is None:
        eth = dpkt.ethernet.Ethernet(
            src=b"\x00\x11\x22\x33\x44\x55",
            dst=b"\x66\x77\x88\x99\xaa\xbb",
            type=dpkt.ethernet.ETH_TYPE_IP,
            data=ip,
        )
        return bytes(eth)
    # Build an 802.1Q VLAN-tagged Ethernet frame manually.
    vlan_hdr = struct.pack("!HH", vlan_id, dpkt.ethernet.ETH_TYPE_IP)
    return b"\x66\x77\x88\x99\xaa\xbb\x00\x11\x22\x33\x44\x55\x81\x00" + vlan_hdr + bytes(ip)


def _write_synthetic_pcap(path: Path) -> Path:
    base_ts = 1_500_000_000.0
    with path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        # 1. ARP frame (non-IPv4 -> must be skipped safely)
        arp_eth = dpkt.ethernet.Ethernet(
            src=b"\x00\x11\x22\x33\x44\x55",
            dst=b"\xff\xff\xff\xff\xff\xff",
            type=dpkt.ethernet.ETH_TYPE_ARP,
            data=dpkt.arp.ARP(),
        )
        writer.writepkt(bytes(arp_eth), ts=base_ts - 1.0)

        # 2. Truncated malformed frame (must be skipped safely)
        writer.writepkt(b"\x00\x01\x02", ts=base_ts - 0.5)

        # 3. Clean 6-packet TCP connection with 1 VLAN-tagged data packet and mutual FIN
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_SYN, win=64240),
            ts=base_ts + 0.0,
        )
        writer.writepkt(
            _eth_ipv4_tcp(
                "10.0.0.2", 80, "10.0.0.1", 50000, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, win=29200
            ),
            ts=base_ts + 0.5,
        )
        writer.writepkt(
            _eth_ipv4_tcp(
                "10.0.0.1",
                50000,
                "10.0.0.2",
                80,
                dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                payload=b"GET / HTTP/1.1\r\n\r\n",
                win=64240,
                vlan_id=100,
            ),
            ts=base_ts + 1.0,
        )
        writer.writepkt(
            _eth_ipv4_tcp(
                "10.0.0.2",
                80,
                "10.0.0.1",
                50000,
                dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                payload=b"HTTP/1.1 200 OK\r\n\r\nhello",
                win=29200,
            ),
            ts=base_ts + 2.0,
        )
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
            ts=base_ts + 3.0,
        )
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.2", 80, "10.0.0.1", 50000, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
            ts=base_ts + 3.4,
        )
    return path


def test_pcap_reader_skips_non_ipv4_vlan_and_malformed_frames_without_crashing(
    tmp_path: Path,
) -> None:
    # Review Focus #5 + #2 (UTC epoch microsecond alignment, VLAN unwrap, ARP/malformed skip)
    pcap_path = _write_synthetic_pcap(tmp_path / "test.pcap")
    windows = pd.DataFrame(
        [
            {
                "flow_uid": "f_clean",
                "src_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_500_000_000_000_000,
                "end_epoch_us": 1_500_000_003_400_000,
            }
        ]
    )
    pkts_by_flow, stats = extract_packets_for_windows(pcap_path, windows)
    assert stats["skipped_non_ipv4"] >= 1
    assert stats["skipped_malformed"] >= 1
    assert len(pkts_by_flow["f_clean"]) == 6


def test_reference_recomputes_features_and_audits_tcp_boundaries_independently(
    tmp_path: Path,
) -> None:
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    pcap_path = _write_synthetic_pcap(tmp_path / "test.pcap")
    windows = pd.DataFrame(
        [
            {
                "flow_uid": "f_clean",
                "src_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_500_000_000_000_000,
                "end_epoch_us": 1_500_000_003_400_000,
            },
            {
                "flow_uid": "f_early_fin",
                "src_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_500_000_000_000_000,
                "end_epoch_us": 1_500_000_003_000_000,
            },
        ]
    )
    pkts_by_flow, _ = extract_packets_for_windows(pcap_path, windows, pad_us=1_000_000)

    res_clean = recompute_flow_features(
        pkts_by_flow["f_clean"], windows.iloc[0].to_dict(), contract
    )
    assert res_clean["self_check_passed"] is True
    assert res_clean["boundary_ok"] is True
    assert res_clean["boundary_violation_type"] is None
    assert res_clean["features"]["tot_fwd_pkts"] == 3.0
    assert res_clean["features"]["tot_bwd_pkts"] == 3.0
    assert res_clean["features"]["totlen_fwd_pkts"] == 18.0
    assert res_clean["features"]["totlen_bwd_pkts"] == 24.0
    assert res_clean["features"]["fin_flag_cnt"] == 2.0
    assert res_clean["features"]["syn_flag_cnt"] == 2.0
    assert res_clean["features"]["fwd_psh_flags"] == 1.0
    assert res_clean["features"]["bwd_psh_flags"] == 1.0
    assert res_clean["features"]["init_fwd_win_byts"] == 64240.0
    assert res_clean["features"]["init_bwd_win_byts"] == 29200.0
    assert res_clean["features"]["flow_duration"] == 3_400_000.0
    assert set(contract.verifiable_feature_names()).issubset(set(res_clean["features"].keys()))

    res_early = recompute_flow_features(
        pkts_by_flow["f_early_fin"], windows.iloc[1].to_dict(), contract
    )
    assert res_early["self_check_passed"] is True
    assert res_early["boundary_ok"] is False
    assert res_early["boundary_violation_type"] == "premature_single_fin"
    assert res_early["features"]["tot_fwd_pkts"] == 3.0
    assert res_early["features"]["tot_bwd_pkts"] == 2.0


def test_half_closed_flow_followed_by_same_side_ack_or_new_syn_is_not_premature_fin(
    tmp_path: Path,
) -> None:
    # Review Issue #3: same-direction ACK or new SYN+ACK of next session must not trigger premature_single_fin
    base_ts = 1_500_000_000.0
    pcap_path = tmp_path / "half_closed.pcap"
    with pcap_path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_SYN),
            ts=base_ts + 0.0,
        )
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK),
            ts=base_ts + 1.0,
        )
        # Same-side retransmit ACK after window end (same direction as FIN sender)
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_ACK),
            ts=base_ts + 1.2,
        )
        # Brand new connection starts at +1.4s with SYN (no ACK), followed by server SYN-ACK and ACK
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_SYN),
            ts=base_ts + 1.4,
        )
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.2", 80, "10.0.0.1", 50000, dpkt.tcp.TH_ACK),
            ts=base_ts + 1.5,
        )

    contract = load_contract(Path("contracts/feature_contract.yaml"))
    windows = pd.DataFrame(
        [
            {
                "flow_uid": "f_half",
                "src_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_500_000_000_000_000,
                "end_epoch_us": 1_500_000_001_000_000,
            }
        ]
    )
    pkts_by_flow, _ = extract_packets_for_windows(pcap_path, windows, pad_us=1_000_000)
    res = recompute_flow_features(pkts_by_flow["f_half"], windows.iloc[0].to_dict(), contract)
    assert res["boundary_ok"] is True
    assert res["boundary_violation_type"] is None
    # Also pins Issue #1 ruling: unidirectional TCP flow has init_bwd_win_byts == 0.0 (matching BasicFlow.java)
    assert res["features"]["init_bwd_win_byts"] == 0.0


def test_pcap_reader_handles_ipv4_fragments_bad_ip_len_and_truncated_eof(tmp_path: Path) -> None:
    # Review Issue #7: non-first IPv4 fragments, ip_total_len < ip_hdr_len, truncated PCAP record at EOF
    pcap_path = tmp_path / "edge.pcap"
    base_ts = 1_500_000_000.0
    with pcap_path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        # Valid packet
        writer.writepkt(
            _eth_ipv4_tcp("10.0.0.1", 50000, "10.0.0.2", 80, dpkt.tcp.TH_SYN),
            ts=base_ts + 0.0,
        )
        # Non-first IPv4 fragment (offset = 8 -> must be skipped, not parsed as TCP header!)
        frag_ip = dpkt.ip.IP(
            src=socket.inet_aton("10.0.0.1"),
            dst=socket.inet_aton("10.0.0.2"),
            p=dpkt.ip.IP_PROTO_TCP,
            offset=8,
            data=b"\xc3\x50\x00\x50" + b"\x00" * 24,  # 50000 -> 80 fake payload bytes
        )
        frag_ip.len = len(frag_ip)
        writer.writepkt(
            bytes(
                dpkt.ethernet.Ethernet(
                    src=b"\x00" * 6, dst=b"\x11" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=frag_ip
                )
            ),
            ts=base_ts + 0.1,
        )
        # Corrupt IPv4 header with ip_total_len = 10 (< ip_hdr_len = 20)
        bad_ip = bytearray(
            bytes(
                dpkt.ip.IP(
                    src=socket.inet_aton("10.0.0.1"),
                    dst=socket.inet_aton("10.0.0.2"),
                    p=6,
                    data=dpkt.tcp.TCP(sport=50000, dport=80),
                )
            )
        )
        struct.pack_into("!H", bad_ip, 2, 10)
        writer.writepkt(
            b"\x11" * 6 + b"\x00" * 6 + b"\x08\x00" + bytes(bad_ip),
            ts=base_ts + 0.2,
        )
    # Append a truncated PCAP packet record header at EOF
    with pcap_path.open("ab") as handle:
        handle.write(struct.pack("<IIII", int(base_ts + 1), 0, 100, 100) + b"\x00" * 10)

    windows = pd.DataFrame(
        [
            {
                "flow_uid": "f1",
                "src_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_ip": "10.0.0.2",
                "dst_port": 80,
                "protocol": 6,
                "start_epoch_us": 1_500_000_000_000_000,
                "end_epoch_us": 1_500_000_001_000_000,
            }
        ]
    )
    pkts_by_flow, stats = extract_packets_for_windows(pcap_path, windows)
    assert len(pkts_by_flow["f1"]) == 1
    assert stats["skipped_malformed"] >= 2
    assert stats["skipped_fragments"] == 1
