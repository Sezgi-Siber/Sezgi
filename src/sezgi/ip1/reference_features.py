"""Independent contract-based feature recomputation and TCP boundary auditor."""

from __future__ import annotations

from typing import Any

import dpkt
import numpy as np

from sezgi.ip1.contract import FeatureContract
from sezgi.ip1.pcap_reader import PacketRecord


def _stats_summary(values: list[float]) -> tuple[float, float, float, float, float]:
    """Return (min, max, mean, sample_std, sample_var) using ddof=1 (0 when n <= 1)."""
    n = len(values)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=np.float64)
    vmin = float(np.min(arr))
    vmax = float(np.max(arr))
    vmean = float(np.mean(arr))
    if n <= 1:
        return vmin, vmax, vmean, 0.0, 0.0
    vvar = float(np.var(arr, ddof=1))
    vstd = float(np.sqrt(vvar))
    return vmin, vmax, vmean, vstd, vvar


def _iats(packets: list[PacketRecord]) -> list[float]:
    if len(packets) <= 1:
        return []
    return [float(packets[i].ts_us - packets[i - 1].ts_us) for i in range(1, len(packets))]


def _compute_active_idle(
    packets: list[PacketRecord],
    activity_timeout_us: int,
) -> tuple[list[float], list[float]]:
    """Compute active and idle periods (us) per Engelen et al. (2021) corrected definition."""
    if len(packets) <= 1:
        return [], []
    active_list: list[float] = []
    idle_list: list[float] = []
    start_active = packets[0].ts_us
    end_active = packets[0].ts_us

    for pkt in packets[1:]:
        gap = pkt.ts_us - end_active
        if gap > activity_timeout_us:
            active_dur = end_active - start_active
            if active_dur > 0:
                active_list.append(float(active_dur))
            idle_list.append(float(gap))
            start_active = pkt.ts_us
            end_active = pkt.ts_us
        else:
            end_active = pkt.ts_us
    return active_list, idle_list


def _audit_tcp_boundary(
    in_window: list[PacketRecord],
    post_window: list[PacketRecord],
    flow_meta: dict[str, Any],
    flow_timeout_s: int,
) -> tuple[bool, str | None]:
    """Independently audit TCP flow boundary rules per docs/superpowers/specs/tcp-boundary-semantics.md."""
    if not in_window:
        return False, "no_packets_in_window"

    duration_us = in_window[-1].ts_us - in_window[0].ts_us
    if duration_us > flow_timeout_s * 1_000_000:
        return False, "timeout_exceeded"

    if int(flow_meta["protocol"]) != 6:
        return True, None

    src_ip = str(flow_meta["src_ip"])
    src_port = int(flow_meta["src_port"])

    fwd_fin = 0
    bwd_fin = 0
    saw_rst = False
    saw_mutual_fin = False

    for pkt in in_window:
        flags = pkt.tcp_flags
        is_fwd = pkt.src_ip == src_ip and pkt.src_port == src_port
        is_syn_only = bool(flags & dpkt.tcp.TH_SYN) and not bool(flags & dpkt.tcp.TH_ACK)

        if saw_rst and is_syn_only:
            return False, "rst_not_terminated"
        if saw_mutual_fin and is_syn_only:
            return False, "post_close_new_session"

        if flags & dpkt.tcp.TH_FIN:
            if is_fwd:
                fwd_fin += 1
            else:
                bwd_fin += 1
            if fwd_fin > 0 and bwd_fin > 0:
                saw_mutual_fin = True
        if flags & dpkt.tcp.TH_RST:
            saw_rst = True

    # Single-direction FIN followed immediately by peer FIN/ACK in lookahead -> premature single-FIN split.
    if (fwd_fin > 0) != (bwd_fin > 0) and not saw_rst:
        for nxt in post_window:
            # Stop lookahead once a fresh TCP connection begins on the same 5-tuple.
            if bool(nxt.tcp_flags & dpkt.tcp.TH_SYN) and not bool(nxt.tcp_flags & dpkt.tcp.TH_ACK):
                break
            nxt_is_fwd = nxt.src_ip == src_ip and nxt.src_port == src_port
            is_peer = (fwd_fin > 0 and not nxt_is_fwd) or (bwd_fin > 0 and nxt_is_fwd)
            if not is_peer:
                continue
            peer_fin = bool(nxt.tcp_flags & dpkt.tcp.TH_FIN)
            peer_ack_teardown = bool(nxt.tcp_flags & dpkt.tcp.TH_ACK) and not bool(
                nxt.tcp_flags & dpkt.tcp.TH_SYN
            )
            if peer_fin or peer_ack_teardown:
                return False, "premature_single_fin"

    return True, None


def recompute_flow_features(
    packets: list[PacketRecord],
    flow_meta: dict[str, Any],
    contract: FeatureContract,
    flow_timeout_s: int = 120,
    activity_timeout_s: int = 5,
) -> dict[str, Any]:
    """Recompute all verifiable contract features on [start_epoch_us, end_epoch_us] and audit boundaries."""
    start_us = int(flow_meta["start_epoch_us"])
    end_us = int(flow_meta["end_epoch_us"])

    ordered = sorted(packets, key=lambda p: p.ts_us)
    in_window = [p for p in ordered if start_us <= p.ts_us <= end_us]
    post_window = [p for p in ordered if p.ts_us > end_us]

    boundary_ok, boundary_violation = _audit_tcp_boundary(
        in_window, post_window, flow_meta, flow_timeout_s
    )

    if not in_window:
        return {
            "features": {},
            "self_check_passed": False,
            "self_check_errors": ["No packets found in extractor flow window"],
            "boundary_ok": boundary_ok,
            "boundary_violation_type": boundary_violation,
            "packet_count_ref": 0,
        }

    src_ip = str(flow_meta["src_ip"])
    src_port = int(flow_meta["src_port"])
    fwd = [p for p in in_window if p.src_ip == src_ip and p.src_port == src_port]
    bwd = [p for p in in_window if not (p.src_ip == src_ip and p.src_port == src_port)]

    duration_us = float(in_window[-1].ts_us - in_window[0].ts_us)
    duration_s = duration_us / 1_000_000.0

    fwd_lens = [float(p.payload_len) for p in fwd]
    bwd_lens = [float(p.payload_len) for p in bwd]
    all_lens = [float(p.payload_len) for p in in_window]

    tot_fwd_pkts = float(len(fwd))
    tot_bwd_pkts = float(len(bwd))
    tot_pkts = float(len(in_window))
    totlen_fwd = float(sum(fwd_lens))
    totlen_bwd = float(sum(bwd_lens))
    totlen_all = totlen_fwd + totlen_bwd

    fwd_min, fwd_max, fwd_mean, fwd_std, _ = _stats_summary(fwd_lens)
    bwd_min, bwd_max, bwd_mean, bwd_std, _ = _stats_summary(bwd_lens)
    all_min, all_max, all_mean, all_std, all_var = _stats_summary(all_lens)

    flow_iat_vals = _iats(in_window)
    fwd_iat_vals = _iats(fwd)
    bwd_iat_vals = _iats(bwd)

    fi_min, fi_max, fi_mean, fi_std, _ = _stats_summary(flow_iat_vals)
    fwi_min, fwi_max, fwi_mean, fwi_std, _ = _stats_summary(fwd_iat_vals)
    bwi_min, bwi_max, bwi_mean, bwi_std, _ = _stats_summary(bwd_iat_vals)

    if duration_s > 0.0:
        flow_byts_s = totlen_all / duration_s
        flow_pkts_s = tot_pkts / duration_s
        fwd_pkts_s = tot_fwd_pkts / duration_s
        bwd_pkts_s = tot_bwd_pkts / duration_s
    else:
        flow_byts_s = np.inf if totlen_all > 0.0 else np.nan
        flow_pkts_s = np.inf if tot_pkts > 0.0 else np.nan
        fwd_pkts_s = 0.0
        bwd_pkts_s = 0.0

    is_tcp = int(flow_meta["protocol"]) == 6
    flag_counts = {
        "fin": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_FIN)),
        "syn": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_SYN)),
        "rst": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_RST)),
        "psh": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_PUSH)),
        "ack": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_ACK)),
        "urg": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_URG)),
        "cwe": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_CWR)),
        "ece": sum(1 for p in in_window if is_tcp and (p.tcp_flags & dpkt.tcp.TH_ECE)),
    }

    fwd_psh = sum(1 for p in fwd if is_tcp and (p.tcp_flags & dpkt.tcp.TH_PUSH))
    bwd_psh = sum(1 for p in bwd if is_tcp and (p.tcp_flags & dpkt.tcp.TH_PUSH))
    fwd_urg = sum(1 for p in fwd if is_tcp and (p.tcp_flags & dpkt.tcp.TH_URG))
    bwd_urg = sum(1 for p in bwd if is_tcp and (p.tcp_flags & dpkt.tcp.TH_URG))

    fwd_hdr_len = float(sum(p.l4_hdr_len for p in fwd))
    bwd_hdr_len = float(sum(p.l4_hdr_len for p in bwd))
    init_fwd_win = float(fwd[0].tcp_win) if (is_tcp and fwd) else 0.0
    init_bwd_win = float(bwd[0].tcp_win) if (is_tcp and bwd) else 0.0
    fwd_act_data = float(sum(1 for p in fwd if p.payload_len >= 1))
    fwd_seg_min = float(min((p.l4_hdr_len for p in fwd), default=0))

    active_vals, idle_vals = _compute_active_idle(in_window, activity_timeout_s * 1_000_000)
    act_min, act_max, act_mean, act_std, _ = _stats_summary(active_vals)
    idl_min, idl_max, idl_mean, idl_std, _ = _stats_summary(idle_vals)

    computed: dict[str, float] = {
        "flow_duration": duration_us,
        "tot_fwd_pkts": tot_fwd_pkts,
        "tot_bwd_pkts": tot_bwd_pkts,
        "totlen_fwd_pkts": totlen_fwd,
        "totlen_bwd_pkts": totlen_bwd,
        "fwd_pkt_len_max": fwd_max,
        "fwd_pkt_len_min": fwd_min,
        "fwd_pkt_len_mean": fwd_mean,
        "fwd_pkt_len_std": fwd_std,
        "bwd_pkt_len_max": bwd_max,
        "bwd_pkt_len_min": bwd_min,
        "bwd_pkt_len_mean": bwd_mean,
        "bwd_pkt_len_std": bwd_std,
        "flow_byts_s": float(flow_byts_s),
        "flow_pkts_s": float(flow_pkts_s),
        "flow_iat_mean": fi_mean,
        "flow_iat_std": fi_std,
        "flow_iat_max": fi_max,
        "flow_iat_min": fi_min,
        "fwd_iat_tot": float(sum(fwd_iat_vals)),
        "fwd_iat_mean": fwi_mean,
        "fwd_iat_std": fwi_std,
        "fwd_iat_max": fwi_max,
        "fwd_iat_min": fwi_min,
        "bwd_iat_tot": float(sum(bwd_iat_vals)),
        "bwd_iat_mean": bwi_mean,
        "bwd_iat_std": bwi_std,
        "bwd_iat_max": bwi_max,
        "bwd_iat_min": bwi_min,
        "fwd_psh_flags": float(fwd_psh),
        "bwd_psh_flags": float(bwd_psh),
        "fwd_urg_flags": float(fwd_urg),
        "bwd_urg_flags": float(bwd_urg),
        "fwd_header_len": fwd_hdr_len,
        "bwd_header_len": bwd_hdr_len,
        "fwd_pkts_s": fwd_pkts_s,
        "bwd_pkts_s": bwd_pkts_s,
        "pkt_len_min": all_min,
        "pkt_len_max": all_max,
        "pkt_len_mean": all_mean,
        "pkt_len_std": all_std,
        "pkt_len_var": all_var,
        "fin_flag_cnt": float(flag_counts["fin"]),
        "syn_flag_cnt": float(flag_counts["syn"]),
        "rst_flag_cnt": float(flag_counts["rst"]),
        "psh_flag_cnt": float(flag_counts["psh"]),
        "ack_flag_cnt": float(flag_counts["ack"]),
        "urg_flag_cnt": float(flag_counts["urg"]),
        "cwe_flag_cnt": float(flag_counts["cwe"]),
        "ece_flag_cnt": float(flag_counts["ece"]),
        "down_up_ratio": (tot_bwd_pkts / tot_fwd_pkts) if tot_fwd_pkts > 0.0 else 0.0,
        "pkt_size_avg": (totlen_all / tot_pkts) if tot_pkts > 0.0 else 0.0,
        "fwd_seg_size_avg": (totlen_fwd / tot_fwd_pkts) if tot_fwd_pkts > 0.0 else 0.0,
        "bwd_seg_size_avg": (totlen_bwd / tot_bwd_pkts) if tot_bwd_pkts > 0.0 else 0.0,
        "init_fwd_win_byts": init_fwd_win,
        "init_bwd_win_byts": init_bwd_win,
        "fwd_act_data_pkts": fwd_act_data,
        "fwd_seg_size_min": fwd_seg_min,
        "active_mean": act_mean,
        "active_std": act_std,
        "active_max": act_max,
        "active_min": act_min,
        "idle_mean": idl_mean,
        "idle_std": idl_std,
        "idle_max": idl_max,
        "idle_min": idl_min,
    }

    # Internal self-consistency checks required for S3 verified status.
    self_errors: list[str] = []
    if tot_fwd_pkts + tot_bwd_pkts != tot_pkts:
        self_errors.append("Packet count partition mismatch")
    if abs((totlen_fwd + totlen_bwd) - sum(all_lens)) > 1e-6:
        self_errors.append("Total payload bytes partition mismatch")
    if all_min > all_mean + 1e-9 or all_mean > all_max + 1e-9:
        self_errors.append("Packet length min <= mean <= max violated")
    if duration_us < 0.0:
        self_errors.append("Negative flow duration")
    missing_verifiable = sorted(set(contract.verifiable_feature_names()) - set(computed.keys()))
    if missing_verifiable:
        self_errors.append(f"Missing verifiable features: {missing_verifiable}")

    return {
        "features": {k: computed[k] for k in contract.verifiable_feature_names() if k in computed},
        "self_check_passed": len(self_errors) == 0,
        "self_check_errors": self_errors,
        "boundary_ok": boundary_ok,
        "boundary_violation_type": boundary_violation,
        "packet_count_ref": int(tot_pkts),
    }
