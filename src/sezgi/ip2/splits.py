"""Chronological, session-disjoint val_select / val_calib partitioner and 4-way split auditor (D-IP2-3)."""

from __future__ import annotations

from typing import Sequence

import numpy as np
import pandas as pd


def partition_val_split(
    val_df: pd.DataFrame,
    group_col: str = "weekly_group_id",
    time_col: str = "start_epoch_us",
    select_ratio: float = 0.5,
    strata_col: str | None = "label_multiclass",
) -> pd.DataFrame:
    """Partition the validation split chronologically by session group into val_select and val_calib.

    Stratifies chronologically per (day, group_primary_class) when strata_col is present so
    single-window attack families (DDoS, Bot, WebAttack, Infiltration) appear in BOTH
    val_select and val_calib while preserving 100% session-group disjointness and within-window
    chronological order.
    """
    required = {"weekly_pair_id", group_col, time_col, "day"}
    missing = required - set(val_df.columns)
    if missing:
        raise ValueError(f"val_df missing required columns for val partitioning: {sorted(missing)}")
    if not (0.0 < select_ratio < 1.0):
        raise ValueError(f"select_ratio must be in (0, 1), got {select_ratio}")

    use_strata = strata_col is not None and strata_col in val_df.columns
    if use_strata:
        # Vectorized primary class per session group: prefer non-Benign if a group has mixed labels
        tmp = val_df[["day", group_col, time_col, strata_col]].copy()
        tmp["_is_benign"] = (tmp[strata_col].astype(str) == "Benign").astype(np.int8)
        tmp = tmp.sort_values(["day", group_col, "_is_benign", time_col], kind="mergesort")
        group_meta = (
            tmp.groupby(["day", group_col], as_index=False, sort=False)
            .agg(
                group_start_us=(time_col, "min"),
                group_size=(time_col, "size"),
                group_stratum=(strata_col, "first"),
            )
            .sort_values(["day", "group_stratum", "group_start_us", group_col], kind="mergesort")
            .reset_index(drop=True)
        )
        partition_keys = ["day", "group_stratum"]
    else:
        group_meta = (
            val_df.groupby(["day", group_col], as_index=False)
            .agg(group_start_us=(time_col, "min"), group_size=("weekly_pair_id", "size"))
            .sort_values(["day", "group_start_us", group_col], kind="mergesort")
            .reset_index(drop=True)
        )
        partition_keys = ["day"]

    group_assignments: dict[str, str] = {}
    for _, stratum_groups in group_meta.groupby(partition_keys, sort=True):
        cum_flows = stratum_groups["group_size"].cumsum().to_numpy()
        total_flows = int(cum_flows[-1])
        cutoff = select_ratio * total_flows
        n_groups = len(stratum_groups)
        n_select = int(np.searchsorted(cum_flows, cutoff, side="right"))
        if n_groups >= 2:
            n_select = max(1, min(n_groups - 1, n_select))
        else:
            n_select = 1

        gids = stratum_groups[group_col].astype(str).tolist()
        for idx, gid in enumerate(gids):
            group_assignments[gid] = "val_select" if idx < n_select else "val_calib"

    out = val_df[["weekly_pair_id", group_col, "day"]].copy()
    out["val_subsplit"] = out[group_col].astype(str).map(group_assignments).astype("string")

    # Self-verify zero group leakage
    sel_g = set(out.loc[out["val_subsplit"] == "val_select", group_col].astype(str))
    cal_g = set(out.loc[out["val_subsplit"] == "val_calib", group_col].astype(str))
    if sel_g & cal_g:
        raise RuntimeError("Internal error: session group leakage detected between val_select and val_calib.")
    return out


def attach_four_way_split(
    dataset_df: pd.DataFrame,
    val_partition_df: pd.DataFrame,
    group_col: str = "weekly_group_id",
) -> pd.DataFrame:
    """Attach four_way_split column ('train', 'val_select', 'val_calib', 'test') to dataset_df.

    Maps via session group_col (not weekly_pair_id, which may be null for unmatched B flows)
    and verifies every session group maps uniquely to a single val_subsplit.
    """
    grp_dedup = val_partition_df[[group_col, "val_subsplit"]].drop_duplicates()
    if grp_dedup[group_col].duplicated().any():
        raise ValueError("Inconsistent val_partition_df: a session group maps to multiple val_subsplits.")
    val_map = grp_dedup.set_index(group_col)["val_subsplit"]

    out = dataset_df.copy()
    four_way = out["weekly_split"].astype(str).copy()
    is_val = four_way == "val"
    mapped = out.loc[is_val, group_col].map(val_map)
    if mapped.isna().any():
        raise ValueError(f"{int(mapped.isna().sum())} validation rows missing from val_partition_df.")
    four_way.loc[is_val] = mapped.astype(str)
    out["four_way_split"] = four_way.astype("string")
    return out


def summarize_four_way_splits(
    df: pd.DataFrame,
    class_names: Sequence[str],
    split_col: str = "four_way_split",
    label_col: str = "label_multiclass",
    group_col: str = "weekly_group_id",
) -> pd.DataFrame:
    """Report per-split flow counts, unique session groups, and zero_support flags (D-IP2-3)."""
    splits = ["train", "val_select", "val_calib", "test"]
    rows: list[dict] = []
    for sp in splits:
        sub = df[df[split_col] == sp]
        for cls in class_names:
            csub = sub[sub[label_col] == cls]
            n_flows = int(len(csub))
            n_groups = int(csub[group_col].nunique()) if n_flows > 0 else 0
            rows.append(
                {
                    "four_way_split": sp,
                    "label_multiclass": cls,
                    "flow_count": n_flows,
                    "unique_sessions": n_groups,
                    "zero_support": n_flows == 0,
                    "calibratable_warning": (sp == "val_calib" and n_flows < 10),
                }
            )
    return pd.DataFrame(rows)
