"""Fast single-pass dpkt PCAP packet extractor for sampled flow time windows."""

from __future__ import annotations

import socket
import struct
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dpkt
import pandas as pd

RawUnorderedKey = tuple[tuple[bytes, int], tuple[bytes, int], int]


@dataclass(frozen=True)
class PacketRecord:
    """Minimal L3/L4 packet metadata needed for independent contract feature recomputation."""

    ts_us: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    ip_len: int
    ip_hdr_len: int
    l4_hdr_len: int
    payload_len: int
    tcp_flags: int
    tcp_win: int


def _raw_unordered_key(
    src_bytes: bytes,
    src_port: int,
    dst_bytes: bytes,
    dst_port: int,
    proto: int,
) -> RawUnorderedKey:
    left = (src_bytes, src_port)
    right = (dst_bytes, dst_port)
    return (left, right, proto) if left <= right else (right, left, proto)


def _open_pcap_reader(handle: Any) -> tuple[Any, int]:
    """Open dpkt pcap or pcapng reader and return (reader, datalink)."""
    magic = handle.read(4)
    handle.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        reader = dpkt.pcapng.Reader(handle)
        datalink = dpkt.pcap.DLT_EN10MB
        idbs = getattr(reader, "_idbs", None)
        if idbs:
            datalink = int(getattr(idbs[0], "linktype", datalink))
        return reader, datalink
    reader = dpkt.pcap.Reader(handle)
    return reader, reader.datalink()


def _parse_ipv4_offset(buf: bytes, datalink: int) -> int | None:
    """Return byte offset of IPv4 header after unwrapping link layer and 802.1Q VLAN tags."""
    n = len(buf)
    if datalink == dpkt.pcap.DLT_EN10MB:
        if n < 14:
            return -1  # malformed Ethernet
        offset = 12
        ether_type = struct.unpack_from("!H", buf, offset)[0]
        offset = 14
        while ether_type in (0x8100, 0x88A8, 0x9100):
            if n < offset + 4:
                return -1
            ether_type = struct.unpack_from("!H", buf, offset + 2)[0]
            offset += 4
        if ether_type != 0x0800:
            return None  # non-IPv4 (ARP, IPv6, LLDP, etc.)
        return offset

    if datalink == dpkt.pcap.DLT_LINUX_SLL:
        if n < 16:
            return -1
        ether_type = struct.unpack_from("!H", buf, 14)[0]
        if ether_type != 0x0800:
            return None
        return 16

    if datalink == dpkt.pcap.DLT_RAW:
        if n < 20:
            return -1
        return 0 if (buf[0] >> 4) == 4 else None

    return None


def extract_packets_for_windows(
    pcap_path: Path,
    windows: pd.DataFrame,
    pad_us: int = 1_000_000,
) -> tuple[dict[str, list[PacketRecord]], dict[str, int]]:
    """Single-pass dpkt scan collecting packets in [start_epoch_us, end_epoch_us + pad_us].

    Timestamps are matched strictly in integer UTC epoch microseconds from PCAP headers,
    eliminating host-timezone drift. Non-IPv4 and malformed frames are skipped with counts.
    """
    pkts_by_flow: dict[str, list[PacketRecord]] = {
        str(uid): [] for uid in windows["flow_uid"].tolist()
    }
    lookup: dict[RawUnorderedKey, list[tuple[str, int, int]]] = defaultdict(list)

    for rec in windows[
        [
            "flow_uid",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "start_epoch_us",
            "end_epoch_us",
        ]
    ].to_dict("records"):
        src_b = socket.inet_aton(str(rec["src_ip"]))
        dst_b = socket.inet_aton(str(rec["dst_ip"]))
        key = _raw_unordered_key(
            src_b, int(rec["src_port"]), dst_b, int(rec["dst_port"]), int(rec["protocol"])
        )
        start_us = int(rec["start_epoch_us"])
        pad_end_us = int(rec["end_epoch_us"]) + pad_us
        lookup[key].append((str(rec["flow_uid"]), start_us, pad_end_us))

    stats = {
        "total_packets": 0,
        "matched_packets": 0,
        "skipped_non_ipv4": 0,
        "skipped_fragments": 0,
        "skipped_malformed": 0,
    }

    with pcap_path.open("rb") as handle:
        reader, datalink = _open_pcap_reader(handle)
        pkt_iter = iter(reader)
        while True:
            try:
                ts, buf = next(pkt_iter)
            except StopIteration:
                break
            except (dpkt.UnpackError, dpkt.NeedData, struct.error, ValueError):
                stats["skipped_malformed"] += 1
                break

            stats["total_packets"] += 1
            ip_off = _parse_ipv4_offset(buf, datalink)
            if ip_off is None:
                stats["skipped_non_ipv4"] += 1
                continue
            if ip_off < 0 or len(buf) < ip_off + 20:
                stats["skipped_malformed"] += 1
                continue

            ver_ihl = buf[ip_off]
            if (ver_ihl >> 4) != 4:
                stats["skipped_non_ipv4"] += 1
                continue
            ip_hdr_len = (ver_ihl & 0x0F) * 4
            if ip_hdr_len < 20 or len(buf) < ip_off + ip_hdr_len:
                stats["skipped_malformed"] += 1
                continue

            ip_total_len = struct.unpack_from("!H", buf, ip_off + 2)[0]
            if ip_total_len < ip_hdr_len:
                stats["skipped_malformed"] += 1
                continue

            # Non-first IPv4 fragments do not carry an L4 header; skip rather than misparsing payload.
            frag_offset = struct.unpack_from("!H", buf, ip_off + 6)[0] & 0x1FFF
            if frag_offset != 0:
                stats["skipped_fragments"] += 1
                continue

            proto = buf[ip_off + 9]
            src_bytes = buf[ip_off + 12 : ip_off + 16]
            dst_bytes = buf[ip_off + 16 : ip_off + 20]
            l4_off = ip_off + ip_hdr_len

            if proto == 6:  # TCP
                if len(buf) < l4_off + 20:
                    stats["skipped_malformed"] += 1
                    continue
                src_port, dst_port = struct.unpack_from("!HH", buf, l4_off)
            elif proto == 17:  # UDP
                if len(buf) < l4_off + 8:
                    stats["skipped_malformed"] += 1
                    continue
                src_port, dst_port = struct.unpack_from("!HH", buf, l4_off)
            else:
                src_port, dst_port = 0, 0

            key = _raw_unordered_key(src_bytes, src_port, dst_bytes, dst_port, proto)
            targets = lookup.get(key)
            if targets is None:
                continue

            ts_us = int(round(ts * 1_000_000))
            matched_uids = [
                uid for uid, s_us, pe_us in targets if s_us <= ts_us <= pe_us
            ]
            if not matched_uids:
                continue

            effective_ip_len = min(ip_total_len, len(buf) - ip_off)
            if proto == 6:
                data_off_byte = buf[l4_off + 12]
                l4_hdr_len = (data_off_byte >> 4) * 4
                if l4_hdr_len < 20 or l4_off + l4_hdr_len > len(buf):
                    stats["skipped_malformed"] += 1
                    continue
                tcp_flags = buf[l4_off + 13]
                tcp_win = struct.unpack_from("!H", buf, l4_off + 14)[0]
                payload_len = max(0, effective_ip_len - ip_hdr_len - l4_hdr_len)
            elif proto == 17:
                l4_hdr_len = 8
                tcp_flags = 0
                tcp_win = 0
                udp_len = struct.unpack_from("!H", buf, l4_off + 4)[0]
                payload_len = max(0, min(udp_len, effective_ip_len - ip_hdr_len) - 8)
            else:
                l4_hdr_len = 0
                tcp_flags = 0
                tcp_win = 0
                payload_len = max(0, effective_ip_len - ip_hdr_len)

            pkt_record = PacketRecord(
                ts_us=ts_us,
                src_ip=socket.inet_ntoa(src_bytes),
                src_port=src_port,
                dst_ip=socket.inet_ntoa(dst_bytes),
                dst_port=dst_port,
                protocol=proto,
                ip_len=effective_ip_len,
                ip_hdr_len=ip_hdr_len,
                l4_hdr_len=l4_hdr_len,
                payload_len=payload_len,
                tcp_flags=tcp_flags,
                tcp_win=tcp_win,
            )
            for uid in matched_uids:
                pkts_by_flow[uid].append(pkt_record)
            stats["matched_packets"] += 1

    return pkts_by_flow, stats
