"""Session-interval grouping and leakage-free temporal 60/20/20 split manifest."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pandas as pd


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self._parent = {item: item for item in items}

    def find(self, item: str) -> str:
        root = item
        while self._parent[root] != root:
            root = self._parent[root]
        curr = item
        while self._parent[curr] != root:
            nxt = self._parent[curr]
            self._parent[curr] = root
            curr = nxt
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # Deterministic canonical root by lexicographical order.
            if ra < rb:
                self._parent[rb] = ra
            else:
                self._parent[ra] = rb


def _unordered_key(row: dict[str, Any]) -> tuple[tuple[str, int], tuple[str, int], int]:
    left = (str(row["src_ip"]), int(row["src_port"]))
    right = (str(row["dst_ip"]), int(row["dst_port"]))
    proto = int(row["protocol"])
    return (left, right, proto) if left <= right else (right, left, proto)


def assign_session_groups(flows: pd.DataFrame, session_gap_s: float = 5.0) -> pd.Series:
    """Group overlapping or contiguous flows within session_gap_s on the same unordered 5-tuple."""
    if len(flows) == 0:
        return pd.Series(dtype="string")

    gap_us = int(round(session_gap_s * 1_000_000))
    records = flows[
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
    ].to_dict("records")

    by_key: dict[tuple[tuple[str, int], tuple[str, int], int], list[tuple[int, int, str]]] = (
        defaultdict(list)
    )
    for rec in records:
        by_key[_unordered_key(rec)].append(
            (int(rec["start_epoch_us"]), int(rec["end_epoch_us"]), str(rec["flow_uid"]))
        )

    uid_to_group: dict[str, str] = {}
    group_counter = 0
    for ukey in sorted(by_key.keys()):
        intervals = sorted(by_key[ukey], key=lambda item: (item[0], item[1], item[2]))
        current_gid = f"grp_{group_counter:07d}"
        group_counter += 1
        current_max_end = intervals[0][1]
        uid_to_group[intervals[0][2]] = current_gid

        for start_us, end_us, uid in intervals[1:]:
            if start_us <= current_max_end + gap_us:
                current_max_end = max(current_max_end, end_us)
                uid_to_group[uid] = current_gid
            else:
                current_gid = f"grp_{group_counter:07d}"
                group_counter += 1
                current_max_end = end_us
                uid_to_group[uid] = current_gid

    return flows["flow_uid"].astype("string").map(uid_to_group).astype("string")


def create_split_manifest(
    df_b: pd.DataFrame,
    matched_pairs: pd.DataFrame,
    unmatched_a: pd.DataFrame,
    split_ratios: tuple[float, float, float] = (0.60, 0.20, 0.20),
    session_gap_s: float = 5.0,
    random_seed: int = 42,
    input_hashes: dict[str, str] | None = None,
    exclude_from_test_uids: set[str] | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Build a leakage-free group + chronological split manifest across B and A flows."""
    # Step 1: Assign base session groups on B flows.
    b_base_groups = assign_session_groups(df_b, session_gap_s=session_gap_s)
    b_uids = df_b["flow_uid"].astype(str).tolist()
    b_group_map = dict(zip(b_uids, b_base_groups.astype(str).tolist()))

    # Collect all flow UIDs (B + matched A + unmatched A) and link pairs/appendixes via union-find.
    matched_a_uids = (
        matched_pairs["flow_uid_a"].astype(str).tolist() if len(matched_pairs) else []
    )
    unmatched_a_uids = (
        unmatched_a["flow_uid"].astype(str).tolist() if len(unmatched_a) else []
    )
    all_uids = list(dict.fromkeys(b_uids + matched_a_uids + unmatched_a_uids))
    uf = _UnionFind(all_uids)

    # Union B flows sharing the same interval-based session group.
    first_uid_per_b_group: dict[str, str] = {}
    for uid in b_uids:
        gid = b_group_map[uid]
        if gid not in first_uid_per_b_group:
            first_uid_per_b_group[gid] = uid
        else:
            uf.union(first_uid_per_b_group[gid], uid)

    # Union every matched (A, B) pair.
    if len(matched_pairs):
        for uid_a, uid_b in zip(
            matched_pairs["flow_uid_a"].astype(str),
            matched_pairs["flow_uid_b"].astype(str),
        ):
            uf.union(uid_a, uid_b)

    # Index B intervals by unordered 5-tuple so unmatched A flows within session_gap_s also merge.
    gap_us = int(round(session_gap_s * 1_000_000))
    b_intervals_by_key: dict[
        tuple[tuple[str, int], tuple[str, int], int], list[tuple[int, int, str]]
    ] = defaultdict(list)
    for rec_b in df_b[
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
        b_intervals_by_key[_unordered_key(rec_b)].append(
            (int(rec_b["start_epoch_us"]), int(rec_b["end_epoch_us"]), str(rec_b["flow_uid"]))
        )

    # Union unmatched A appendix/split fragments with their parent B flow or any B session within session_gap_s.
    orphan_a_rows: list[dict[str, Any]] = []
    if len(unmatched_a):
        for rec in unmatched_a.to_dict("records"):
            uid_a = str(rec["flow_uid"])
            parent_b = rec.get("parent_flow_uid_b")
            if pd.notna(parent_b) and str(parent_b) in b_group_map:
                uf.union(uid_a, str(parent_b))
                continue

            a_start = int(rec["start_epoch_us"])
            a_end = int(rec["end_epoch_us"])
            merged_with_b = False
            for b_start, b_end, b_uid in b_intervals_by_key.get(_unordered_key(rec), []):
                if a_start <= b_end + gap_us and a_end >= b_start - gap_us:
                    uf.union(uid_a, b_uid)
                    merged_with_b = True
                    break
            if not merged_with_b:
                orphan_a_rows.append(rec)

    # Group any orphan unmatched A flows among themselves by 5-tuple interval so they never leak either.
    if orphan_a_rows:
        orphan_df = pd.DataFrame(orphan_a_rows)
        orphan_groups = assign_session_groups(orphan_df, session_gap_s=session_gap_s)
        first_orphan: dict[str, str] = {}
        for uid_a, ogid in zip(orphan_df["flow_uid"].astype(str), orphan_groups.astype(str)):
            if ogid not in first_orphan:
                first_orphan[ogid] = uid_a
            else:
                uf.union(first_orphan[ogid], uid_a)

    # Canonicalize root IDs into clean sequential group_ids sorted by earliest start_epoch_us.
    b_start_map = dict(zip(df_b["flow_uid"].astype(str), df_b["start_epoch_us"].astype(int)))
    b_label_map = dict(zip(df_b["flow_uid"].astype(str), df_b["label_multiclass"].astype(str)))
    orphan_start_map = {
        str(r["flow_uid"]): int(r["start_epoch_us"]) for r in orphan_a_rows
    }

    root_to_b_uids: dict[str, list[str]] = defaultdict(list)
    root_to_all_uids: dict[str, list[str]] = defaultdict(list)
    for uid in all_uids:
        root = uf.find(uid)
        root_to_all_uids[root].append(uid)
    for uid in b_uids:
        root_to_b_uids[uf.find(uid)].append(uid)

    root_info: list[tuple[int, str, str, int, bool]] = []
    multi_label_groups = 0
    for root, members in root_to_all_uids.items():
        b_members = root_to_b_uids.get(root, [])
        if b_members:
            earliest_start = min(b_start_map[u] for u in b_members)
            label_counts = Counter(b_label_map[u] for u in b_members)
            is_multi = len(label_counts) > 1
            if is_multi:
                multi_label_groups += 1
            # Majority label, deterministic tie-break by label name.
            majority_label = sorted(label_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            weight = len(b_members)
        else:
            earliest_start = min(orphan_start_map.get(u, 0) for u in members)
            majority_label = "__unmatched_a_orphan__"
            is_multi = False
            weight = len(members)
        root_info.append((earliest_start, root, majority_label, weight, is_multi))

    root_info.sort(key=lambda item: (item[0], item[1]))
    root_to_gid = {item[1]: f"grp_{idx:07d}" for idx, item in enumerate(root_info)}

    # Step 2: Within each majority label, assign splits chronologically by cumulative flow weight.
    by_label: dict[str, list[tuple[int, str, int]]] = defaultdict(list)
    for earliest_start, root, majority_label, weight, _ in root_info:
        by_label[majority_label].append((earliest_start, root, weight))

    # Identify session groups that contain any pilot-seen flow UID so they are excluded from final test.
    pilot_seen_roots: set[str] = set()
    if exclude_from_test_uids:
        for uid in all_uids:
            if uid in exclude_from_test_uids:
                pilot_seen_roots.add(uf.find(uid))

    r_train, r_val, _ = split_ratios
    root_to_split: dict[str, str] = {}
    pilot_relocated = 0
    for label_name, items in by_label.items():
        items.sort(key=lambda item: (item[0], item[1]))
        total_weight = sum(item[2] for item in items)
        train_cut = r_train * total_weight
        val_cut = (r_train + r_val) * total_weight
        cum = 0
        for _, root, weight in items:
            if cum < train_cut:
                split_name = "train"
            elif cum < val_cut:
                split_name = "val"
            else:
                if root in pilot_seen_roots:
                    split_name = "val"
                    pilot_relocated += 1
                else:
                    split_name = "test"
            root_to_split[root] = split_name
            cum += weight

    b_uid_set = set(b_uids)
    manifest_rows: list[dict[str, Any]] = []
    for uid in all_uids:
        root = uf.find(uid)
        manifest_rows.append(
            {
                "flow_uid": uid,
                "extractor": "extractor_b" if uid in b_uid_set else "extractor_a",
                "group_id": root_to_gid[root],
                "split": root_to_split[root],
                "pilot_seen_session": root in pilot_seen_roots,
            }
        )

    manifest_df = pd.DataFrame(manifest_rows)
    verify_no_group_leakage(manifest_df)
    pilot_in_test = int(((manifest_df["split"] == "test") & manifest_df["pilot_seen_session"]).sum())
    if pilot_in_test > 0:
        raise AssertionError(f"Pilot-seen sessions leaked into test split: {pilot_in_test} flows")

    b_manifest = manifest_df[manifest_df["extractor"] == "extractor_b"]
    split_counts_b = b_manifest["split"].value_counts().to_dict()
    metadata: dict[str, Any] = {
        "split_ratios": list(split_ratios),
        "session_gap_s": session_gap_s,
        "random_seed": random_seed,
        "input_hashes": input_hashes or {},
        "total_groups": len(root_info),
        "multi_label_groups": multi_label_groups,
        "pilot_seen_groups_total": len(pilot_seen_roots),
        "pilot_seen_groups_relocated_from_test": pilot_relocated,
        "pilot_seen_flows_in_test": pilot_in_test,
        "b_flow_counts_by_split": {k: int(v) for k, v in split_counts_b.items()},
    }
    return manifest_df, metadata


def verify_no_group_leakage(manifest_df: pd.DataFrame) -> None:
    """Assert that no session group_id appears in more than one split."""
    if len(manifest_df) == 0:
        return
    splits_per_group = manifest_df.groupby("group_id")["split"].nunique()
    leaked = splits_per_group[splits_per_group > 1]
    if len(leaked) > 0:
        sample_groups = leaked.index.tolist()[:5]
        raise AssertionError(
            f"Session group leakage detected across splits for {len(leaked)} groups: {sample_groups}"
        )


def save_split_manifest(
    manifest_df: pd.DataFrame,
    metadata: dict[str, Any],
    csv_gz_path: Path,
    meta_json_path: Path,
) -> None:
    """Persist gzipped split manifest CSV and accompanying metadata JSON."""
    csv_gz_path.parent.mkdir(parents=True, exist_ok=True)
    meta_json_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_df.to_csv(csv_gz_path, index=False, compression="gzip")
    meta_json_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
