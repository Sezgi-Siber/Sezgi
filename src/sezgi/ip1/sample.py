"""Stratified verification sampling keeping unbiased and error-enriched sets strictly separate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class SampleOutput:
    """Outputs of stratified verification sampling."""

    sampled_pairs: pd.DataFrame
    sampled_appendixes: pd.DataFrame
    report: dict[str, Any]


def _protocol_bucket(protocol: pd.Series) -> pd.Series:
    return protocol.map(lambda p: "TCP" if int(p) == 6 else ("UDP" if int(p) == 17 else "OTHER"))


def _proportional_stratified_draw(
    pool: pd.DataFrame,
    target_n: int,
    strata_cols: list[str],
    rng: np.random.Generator,
    rare_threshold: int = 0,
) -> pd.DataFrame:
    """Deterministic proportional stratified draw without replacement."""
    if target_n <= 0 or len(pool) == 0:
        return pool.iloc[0:0].copy()
    if len(pool) <= target_n:
        return pool.copy()

    grouped = list(pool.groupby(strata_cols, sort=True))
    total = len(pool)
    allocations: dict[int, int] = {}
    remainders: list[tuple[float, int]] = []

    for idx, (_, grp) in enumerate(grouped):
        n_grp = len(grp)
        if rare_threshold > 0 and n_grp <= rare_threshold:
            allocations[idx] = n_grp
        else:
            exact = target_n * (n_grp / total)
            floor_val = min(n_grp, int(np.floor(exact)))
            allocations[idx] = floor_val
            remainders.append((exact - floor_val, idx))

    assigned = sum(allocations.values())
    if assigned < target_n:
        remainders.sort(key=lambda item: (-item[0], item[1]))
        needed = target_n - assigned
        for _, idx in remainders:
            if needed <= 0:
                break
            cap = len(grouped[idx][1]) - allocations[idx]
            if cap > 0:
                allocations[idx] += 1
                needed -= 1
        # If rare_threshold left remaining budget, fill proportionally from remaining capacity.
        while needed > 0:
            progressed = False
            for idx, (_, grp) in enumerate(grouped):
                if needed <= 0:
                    break
                if allocations[idx] < len(grp):
                    allocations[idx] += 1
                    needed -= 1
                    progressed = True
            if not progressed:
                break

    chosen_parts: list[pd.DataFrame] = []
    for idx, (_, grp) in enumerate(grouped):
        k = allocations[idx]
        if k <= 0:
            continue
        if k >= len(grp):
            chosen_parts.append(grp)
        else:
            picked_pos = rng.choice(len(grp), size=k, replace=False)
            chosen_parts.append(grp.iloc[np.sort(picked_pos)])
    return pd.concat(chosen_parts, ignore_index=True) if chosen_parts else pool.iloc[0:0].copy()


def build_verification_sample(
    matched_pairs: pd.DataFrame,
    pair_flags: pd.DataFrame,
    manifest_df: pd.DataFrame,
    df_b: pd.DataFrame,
    unmatched_a: pd.DataFrame,
    min_total: int = 1000,
    test_unbiased_min: int = 300,
    test_delta_exceed_target: int = 100,
    appendix_sample_max: int = 50,
    random_seed: int = 42,
) -> SampleOutput:
    """Build deterministic verification sample separating unbiased and error-enriched strata."""
    rng = np.random.default_rng(random_seed)

    b_splits = manifest_df[manifest_df["extractor"] == "extractor_b"][
        ["flow_uid", "group_id", "split"]
    ]
    pair_keys = matched_pairs[["pair_id", "flow_uid_a", "flow_uid_b"]]
    pool = (
        pair_keys.merge(pair_flags[["pair_id", "has_delta_exceed"]], on="pair_id", how="inner")
        .merge(
            df_b[["flow_uid", "label_multiclass", "protocol"]],
            left_on="flow_uid_b",
            right_on="flow_uid",
            how="inner",
        )
        .drop(columns=["flow_uid"])
        .merge(b_splits, left_on="flow_uid_b", right_on="flow_uid", how="inner")
        .drop(columns=["flow_uid"])
    )
    pool["protocol_bucket"] = _protocol_bucket(pool["protocol"])
    pool = pool.sort_values("pair_id", kind="mergesort").reset_index(drop=True)

    selected_parts: list[pd.DataFrame] = []
    selected_ids: set[str] = set()

    # Stage 1: Unbiased test stratum (NO conditioning on has_delta_exceed -> preserves natural rate).
    test_pool = pool[pool["split"] == "test"]
    test_unbiased = _proportional_stratified_draw(
        test_pool,
        target_n=min(test_unbiased_min, len(test_pool)),
        strata_cols=["label_multiclass", "protocol_bucket"],
        rng=rng,
        rare_threshold=0,
    )
    test_unbiased["sample_kind"] = "unbiased"
    selected_parts.append(test_unbiased)
    selected_ids.update(test_unbiased["pair_id"].astype(str))

    # Stage 2: Error-enriched test top-up to hit test_delta_exceed_target (transparently report shortfall).
    unbiased_exceed_count = int(test_unbiased["has_delta_exceed"].sum())
    still_needed_exceed = max(0, test_delta_exceed_target - unbiased_exceed_count)
    rem_test_exceed = test_pool[
        (~test_pool["pair_id"].astype(str).isin(selected_ids)) & (test_pool["has_delta_exceed"])
    ]
    test_enriched = _proportional_stratified_draw(
        rem_test_exceed,
        target_n=min(still_needed_exceed, len(rem_test_exceed)),
        strata_cols=["label_multiclass", "protocol_bucket"],
        rng=rng,
        rare_threshold=0,
    )
    if len(test_enriched) > 0:
        test_enriched["sample_kind"] = "error_enriched"
        selected_parts.append(test_enriched)
        selected_ids.update(test_enriched["pair_id"].astype(str))

    test_delta_achieved = unbiased_exceed_count + len(test_enriched)
    test_delta_shortfall = max(0, test_delta_exceed_target - test_delta_achieved)

    # Stage 3: Fill train/val (and remaining pool if needed) to reach >= min_total.
    remaining_needed = max(0, min_total - len(selected_ids))
    if remaining_needed > 0:
        non_test_pool = pool[
            (pool["split"] != "test") & (~pool["pair_id"].astype(str).isin(selected_ids))
        ]
        # Allocate half unbiased natural strata and half delta-stratified (taking all rare strata <= 5).
        unbiased_target = remaining_needed // 2
        tv_unbiased = _proportional_stratified_draw(
            non_test_pool,
            target_n=min(unbiased_target, len(non_test_pool)),
            strata_cols=["split", "label_multiclass", "protocol_bucket"],
            rng=rng,
            rare_threshold=0,
        )
        if len(tv_unbiased) > 0:
            tv_unbiased["sample_kind"] = "unbiased"
            selected_parts.append(tv_unbiased)
            selected_ids.update(tv_unbiased["pair_id"].astype(str))

        still_total = max(0, min_total - len(selected_ids))
        rem_non_test = non_test_pool[~non_test_pool["pair_id"].astype(str).isin(selected_ids)]
        tv_enriched = _proportional_stratified_draw(
            rem_non_test,
            target_n=min(still_total, len(rem_non_test)),
            strata_cols=["split", "label_multiclass", "has_delta_exceed", "protocol_bucket"],
            rng=rng,
            rare_threshold=5,
        )
        if len(tv_enriched) > 0:
            tv_enriched["sample_kind"] = "error_enriched"
            selected_parts.append(tv_enriched)
            selected_ids.update(tv_enriched["pair_id"].astype(str))

        # Final fallback if train+val alone had fewer pairs than min_total:
        # never tag post-enrichment depleted test rows as 'unbiased'.
        still_total = max(0, min_total - len(selected_ids))
        if still_total > 0:
            rem_any = pool[~pool["pair_id"].astype(str).isin(selected_ids)]
            extra = _proportional_stratified_draw(
                rem_any,
                target_n=min(still_total, len(rem_any)),
                strata_cols=["split", "label_multiclass", "protocol_bucket"],
                rng=rng,
                rare_threshold=0,
            )
            if len(extra) > 0:
                extra["sample_kind"] = np.where(
                    extra["split"] == "test", "error_enriched", "unbiased"
                )
                selected_parts.append(extra)
                selected_ids.update(extra["pair_id"].astype(str))

    sampled_pairs = (
        pd.concat(selected_parts, ignore_index=True)
        .sort_values("pair_id", kind="mergesort")
        .reset_index(drop=True)
    )

    # Stage 4: Small sample of tcp_appendix unmatched A flows for E2 boundary observation.
    appendixes = (
        unmatched_a[unmatched_a["unmatched_reason"] == "tcp_appendix"].copy()
        if len(unmatched_a) > 0
        else unmatched_a.iloc[0:0].copy()
    )
    if len(appendixes) > appendix_sample_max and appendix_sample_max > 0:
        picked = rng.choice(len(appendixes), size=appendix_sample_max, replace=False)
        sampled_appendixes = appendixes.iloc[np.sort(picked)].reset_index(drop=True)
    elif appendix_sample_max == 0:
        sampled_appendixes = appendixes.iloc[0:0].copy()
    else:
        sampled_appendixes = appendixes.reset_index(drop=True)

    report: dict[str, Any] = {
        "random_seed": random_seed,
        "min_total_target": min_total,
        "total_sampled_pairs": int(len(sampled_pairs)),
        "counts_by_split": {k: int(v) for k, v in sampled_pairs["split"].value_counts().items()},
        "counts_by_sample_kind": {
            k: int(v) for k, v in sampled_pairs["sample_kind"].value_counts().items()
        },
        "test_unbiased_target": test_unbiased_min,
        "test_unbiased_count": int(len(test_unbiased)),
        "test_delta_exceed_target": test_delta_exceed_target,
        "test_delta_exceed_in_unbiased": unbiased_exceed_count,
        "test_delta_exceed_enriched_topup": int(len(test_enriched)),
        "test_delta_exceed_achieved": int(test_delta_achieved),
        "test_delta_exceed_shortfall": int(test_delta_shortfall),
        "sampled_appendix_count": int(len(sampled_appendixes)),
    }
    return SampleOutput(
        sampled_pairs=sampled_pairs,
        sampled_appendixes=sampled_appendixes,
        report=report,
    )
