"""5-tuple + ±1 s greedy 1:1 flow matching and unmatched reason taxonomy."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

import pandas as pd

DirectedKey = tuple[str, int, str, int, int]
UnorderedKey = tuple[tuple[str, int], tuple[str, int], int]


@dataclass(frozen=True)
class MatchOutput:
    """Structured result of matching Extractor A flows against Extractor B flows."""

    matched_pairs: pd.DataFrame
    unmatched_a: pd.DataFrame
    unmatched_b: pd.DataFrame
    report: dict[str, Any]


def _unordered_key(sip: str, sp: int, dip: str, dp: int, proto: int) -> UnorderedKey:
    left = (sip, sp)
    right = (dip, dp)
    return (left, right, proto) if left <= right else (right, left, proto)


def _greedy_match_pass(
    a_records: list[dict[str, Any]],
    b_records: list[dict[str, Any]],
    available_a: set[int],
    available_b: set[int],
    window_us: int,
    reverse_a: bool,
) -> list[tuple[int, int, int, bool]]:
    """Run one greedy 1:1 nearest-start-time matching pass."""
    a_by_key: dict[DirectedKey, list[tuple[int, int]]] = defaultdict(list)
    for a_idx in available_a:
        rec = a_records[a_idx]
        if reverse_a:
            key: DirectedKey = (
                rec["dst_ip"],
                int(rec["dst_port"]),
                rec["src_ip"],
                int(rec["src_port"]),
                int(rec["protocol"]),
            )
        else:
            key = (
                rec["src_ip"],
                int(rec["src_port"]),
                rec["dst_ip"],
                int(rec["dst_port"]),
                int(rec["protocol"]),
            )
        a_by_key[key].append((int(rec["start_epoch_us"]), a_idx))

    sorted_times_by_key: dict[DirectedKey, tuple[list[int], list[int]]] = {}
    for key, items in a_by_key.items():
        items.sort()
        sorted_times_by_key[key] = ([t for t, _ in items], [idx for _, idx in items])

    candidates: list[tuple[int, int, int]] = []
    for b_idx in available_b:
        rec_b = b_records[b_idx]
        key_b: DirectedKey = (
            rec_b["src_ip"],
            int(rec_b["src_port"]),
            rec_b["dst_ip"],
            int(rec_b["dst_port"]),
            int(rec_b["protocol"]),
        )
        bucket = sorted_times_by_key.get(key_b)
        if bucket is None:
            continue
        times, indices = bucket
        t_b = int(rec_b["start_epoch_us"])
        lo = bisect_left(times, t_b - window_us)
        hi = bisect_right(times, t_b + window_us)
        for pos in range(lo, hi):
            diff = abs(times[pos] - t_b)
            candidates.append((diff, b_idx, indices[pos]))

    candidates.sort()
    matched: list[tuple[int, int, int, bool]] = []
    for diff, b_idx, a_idx in candidates:
        if b_idx in available_b and a_idx in available_a:
            available_b.remove(b_idx)
            available_a.remove(a_idx)
            matched.append((a_idx, b_idx, diff, reverse_a))
    return matched


def match_flows(
    df_a: pd.DataFrame,
    df_b: pd.DataFrame,
    match_window_s: float = 1.0,
    min_match_rate: float = 0.90,
) -> MatchOutput:
    """Match Extractor A and B flows via 5-tuple + ±match_window_s with B as reference denominator."""
    window_us = int(round(match_window_s * 1_000_000))
    cols = [
        "flow_uid",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "start_epoch_us",
        "end_epoch_us",
    ]
    a_records = df_a[cols].to_dict("records")
    b_records = df_b[cols].to_dict("records")

    available_a = set(range(len(a_records)))
    available_b = set(range(len(b_records)))

    matches_fwd = _greedy_match_pass(
        a_records, b_records, available_a, available_b, window_us, reverse_a=False
    )
    matches_rev = _greedy_match_pass(
        a_records, b_records, available_a, available_b, window_us, reverse_a=True
    )
    all_matches = sorted(matches_fwd + matches_rev, key=lambda item: (item[1], item[0]))

    pair_rows: list[dict[str, Any]] = []
    for seq, (a_idx, b_idx, diff_us, direction_flip) in enumerate(all_matches):
        rec_a = a_records[a_idx]
        rec_b = b_records[b_idx]
        pair_rows.append(
            {
                "pair_id": f"pair_{seq:07d}",
                "flow_uid_a": rec_a["flow_uid"],
                "flow_uid_b": rec_b["flow_uid"],
                "direction_flip": direction_flip,
                "start_diff_us": float(diff_us),
                "src_ip": rec_b["src_ip"],
                "src_port": int(rec_b["src_port"]),
                "dst_ip": rec_b["dst_ip"],
                "dst_port": int(rec_b["dst_port"]),
                "protocol": int(rec_b["protocol"]),
                "start_epoch_us_a": int(rec_a["start_epoch_us"]),
                "end_epoch_us_a": int(rec_a["end_epoch_us"]),
                "start_epoch_us_b": int(rec_b["start_epoch_us"]),
                "end_epoch_us_b": int(rec_b["end_epoch_us"]),
            }
        )
    matched_pairs = pd.DataFrame(
        pair_rows,
        columns=[
            "pair_id",
            "flow_uid_a",
            "flow_uid_b",
            "direction_flip",
            "start_diff_us",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "start_epoch_us_a",
            "end_epoch_us_a",
            "start_epoch_us_b",
            "end_epoch_us_b",
        ],
    )

    # Index B intervals by unordered 5-tuple to classify unmatched A flows (E2 tcp_appendix / split_flow).
    b_by_unordered: dict[UnorderedKey, list[dict[str, Any]]] = defaultdict(list)
    for rec_b in b_records:
        ukey = _unordered_key(
            rec_b["src_ip"],
            int(rec_b["src_port"]),
            rec_b["dst_ip"],
            int(rec_b["dst_port"]),
            int(rec_b["protocol"]),
        )
        b_by_unordered[ukey].append(rec_b)

    a_by_unordered: dict[UnorderedKey, list[dict[str, Any]]] = defaultdict(list)
    for rec_a in a_records:
        ukey = _unordered_key(
            rec_a["src_ip"],
            int(rec_a["src_port"]),
            rec_a["dst_ip"],
            int(rec_a["dst_port"]),
            int(rec_a["protocol"]),
        )
        a_by_unordered[ukey].append(rec_a)

    unmatched_a_rows: list[dict[str, Any]] = []
    reason_counts_a: Counter[str] = Counter()
    linked_a_per_b: Counter[str] = Counter()
    for a_idx in sorted(available_a):
        rec_a = a_records[a_idx]
        ukey = _unordered_key(
            rec_a["src_ip"],
            int(rec_a["src_port"]),
            rec_a["dst_ip"],
            int(rec_a["dst_port"]),
            int(rec_a["protocol"]),
        )
        b_list = b_by_unordered.get(ukey, [])
        a_start = int(rec_a["start_epoch_us"])
        a_end = int(rec_a["end_epoch_us"])
        proto = int(rec_a["protocol"])

        reason = "no_candidate"
        parent_uid_b: str | None = None
        if b_list:
            # Check containment inside a B flow interval first (TCP appendix), then partial overlap.
            for rec_b in b_list:
                b_start = int(rec_b["start_epoch_us"])
                b_end = int(rec_b["end_epoch_us"])
                if b_start <= a_start <= b_end + window_us and a_end <= b_end + window_us:
                    reason = "tcp_appendix" if proto == 6 else "split_flow"
                    parent_uid_b = str(rec_b["flow_uid"])
                    break
            if parent_uid_b is None:
                for rec_b in b_list:
                    b_start = int(rec_b["start_epoch_us"])
                    b_end = int(rec_b["end_epoch_us"])
                    if a_start <= b_end and a_end >= b_start:
                        reason = "split_flow"
                        parent_uid_b = str(rec_b["flow_uid"])
                        break
            if parent_uid_b is None:
                reason = "time_out_of_window"

        if parent_uid_b is not None:
            linked_a_per_b[parent_uid_b] += 1
        reason_counts_a[reason] += 1
        unmatched_a_rows.append(
            {
                **rec_a,
                "unmatched_reason": reason,
                "parent_flow_uid_b": parent_uid_b,
            }
        )

    unmatched_b_rows: list[dict[str, Any]] = []
    reason_counts_b: Counter[str] = Counter()
    linked_b_per_a: Counter[str] = Counter()
    for b_idx in sorted(available_b):
        rec_b = b_records[b_idx]
        ukey = _unordered_key(
            rec_b["src_ip"],
            int(rec_b["src_port"]),
            rec_b["dst_ip"],
            int(rec_b["dst_port"]),
            int(rec_b["protocol"]),
        )
        a_list = a_by_unordered.get(ukey, [])
        b_start = int(rec_b["start_epoch_us"])
        b_end = int(rec_b["end_epoch_us"])
        reason = "no_candidate"
        parent_uid_a: str | None = None
        if a_list:
            for rec_a in a_list:
                a_start = int(rec_a["start_epoch_us"])
                a_end = int(rec_a["end_epoch_us"])
                if a_start <= b_start <= a_end + window_us and b_end <= a_end + window_us:
                    reason = "split_flow"
                    parent_uid_a = str(rec_a["flow_uid"])
                    break
            if parent_uid_a is None:
                for rec_a in a_list:
                    a_start = int(rec_a["start_epoch_us"])
                    a_end = int(rec_a["end_epoch_us"])
                    if b_start <= a_end and b_end >= a_start:
                        reason = "split_flow"
                        parent_uid_a = str(rec_a["flow_uid"])
                        break
            if parent_uid_a is None:
                reason = "time_out_of_window"
        if parent_uid_a is not None:
            linked_b_per_a[parent_uid_a] += 1
        reason_counts_b[reason] += 1
        unmatched_b_rows.append(
            {**rec_b, "unmatched_reason": reason, "parent_flow_uid_a": parent_uid_a}
        )

    unmatched_a = pd.DataFrame(
        unmatched_a_rows, columns=cols + ["unmatched_reason", "parent_flow_uid_b"]
    )
    unmatched_b = pd.DataFrame(
        unmatched_b_rows, columns=cols + ["unmatched_reason", "parent_flow_uid_a"]
    )

    # Cardinality breakdown across matched pairs and interval-linked split fragments (Condition 10).
    one_to_one = 0
    one_b_to_many_a = 0
    many_b_to_one_a = 0
    many_to_many = 0
    for row in pair_rows:
        has_extra_a = linked_a_per_b.get(str(row["flow_uid_b"]), 0) > 0
        has_extra_b = linked_b_per_a.get(str(row["flow_uid_a"]), 0) > 0
        if has_extra_a and has_extra_b:
            many_to_many += 1
        elif has_extra_a:
            one_b_to_many_a += 1
        elif has_extra_b:
            many_b_to_one_a += 1
        else:
            one_to_one += 1

    unmatched_a_linked = sum(1 for r in unmatched_a_rows if r["parent_flow_uid_b"] is not None)
    unmatched_b_linked = sum(1 for r in unmatched_b_rows if r["parent_flow_uid_a"] is not None)

    total_a = len(a_records)
    total_b = len(b_records)
    match_rate_a = (len(all_matches) / total_a) if total_a > 0 else 0.0
    match_rate_b = (len(all_matches) / total_b) if total_b > 0 else 0.0
    report: dict[str, Any] = {
        "total_a": total_a,
        "total_b": total_b,
        "matched_pairs": len(all_matches),
        "direction_flip_count": len(matches_rev),
        "match_rate_a": float(match_rate_a),
        "match_rate_b": float(match_rate_b),
        "min_match_rate_threshold": min_match_rate,
        "passes_s2": bool(match_rate_b >= min_match_rate),
        "unmatched_a_count": len(unmatched_a_rows),
        "unmatched_b_count": len(unmatched_b_rows),
        "unmatched_a_reasons": dict(reason_counts_a),
        "unmatched_b_reasons": dict(reason_counts_b),
        "cardinality": {
            "one_to_one": one_to_one,
            "one_b_to_many_a": one_b_to_many_a,
            "many_b_to_one_a": many_b_to_one_a,
            "many_to_many": many_to_many,
            "unmatched_a_linked_fragments": unmatched_a_linked,
            "unmatched_b_linked_fragments": unmatched_b_linked,
            "unmatched_a_only": len(unmatched_a_rows) - unmatched_a_linked,
            "unmatched_b_only": len(unmatched_b_rows) - unmatched_b_linked,
        },
    }
    return MatchOutput(
        matched_pairs=matched_pairs,
        unmatched_a=unmatched_a,
        unmatched_b=unmatched_b,
        report=report,
    )
