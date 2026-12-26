"""Deterministic controlled error injection engine with Karar 1 reliability guard and D-IP2-5 audit."""

from __future__ import annotations

import hashlib

import numpy as np
import pandas as pd

from sezgi.ip2.features import FeatureReliabilityMasks
from sezgi.ip2.injection.base import InjectionResult, InjectionSpec
from sezgi.ip2.injection.operators import E4UnitScaleOperator, OPERATOR_REGISTRY
from sezgi.ip2.injection.propagation import dependent_features_for, propagate_physical_dependencies


def _scenario_rng(spec: InjectionSpec) -> np.random.Generator:
    """Derive a deterministic numpy Generator from (seed, scenario_id)."""
    digest = hashlib.sha256(f"{spec.seed}:{spec.scenario_id}".encode("utf-8")).digest()
    seed_int = int.from_bytes(digest[:8], "little")
    return np.random.default_rng(seed_int)


def _row_changed_mask(
    orig_df: pd.DataFrame,
    mut_df: pd.DataFrame,
    cols: list[str],
    candidate_mask: np.ndarray,
) -> np.ndarray:
    """Verify at least one target column genuinely changed value (no-op rows are NOT counted)."""
    changed = np.zeros(len(orig_df), dtype=bool)
    idx = np.where(candidate_mask)[0]
    if len(idx) == 0:
        return changed
    for col in cols:
        a = orig_df[col].iloc[idx].to_numpy(dtype=np.float64)
        b = mut_df[col].iloc[idx].to_numpy(dtype=np.float64)
        diff = (np.isnan(a) != np.isnan(b)) | (~np.isnan(a) & (a != b))
        changed[idx] |= diff
    return changed


def run_injection(
    df: pd.DataFrame,
    spec: InjectionSpec,
    reliability_masks: FeatureReliabilityMasks | None = None,
) -> InjectionResult:
    """Execute one deterministic controlled error injection scenario on df.

    Guarantees:
    - Never mutates attack label columns.
    - Respects Karar 1 reliability masks: excludes verified rows whose root or dependent
      features are needs_review or natural_b_error from clean-baseline injection.
    - Never counts no-op mutations as successful injections (D-IP2-5).
    - Reports target_rate vs realized_rate and eligible_pool_insufficient honestly.
    """
    op = OPERATOR_REGISTRY[spec.error_type]
    n_total = len(df)
    target_count = int(round(n_total * spec.rate))

    root_features = op.target_root_features(df, spec.severity, spec.arity)
    dep_features = (
        dependent_features_for(root_features) if spec.mode == "physically_consistent" else []
    )
    checked_features = sorted(set(root_features) | set(dep_features))

    # Step 1: non-degenerate candidate mask (ensures real value change)
    eligible = op.non_noop_mask(df, spec.severity, spec.arity).copy()

    # Step 2: Karar 1 reliability guard (exclude known natural_b_error or needs_review on checked features)
    nat_b_err_rows = 0
    nr_rows = 0
    if reliability_masks is not None and "weekly_pair_id" in df.columns:
        pids = df["weekly_pair_id"].astype(str).tolist()
        for row_i, pid in enumerate(pids):
            if pid not in reliability_masks.verified_pair_ids:
                continue
            row_bad = False
            row_nr = False
            for feat in checked_features:
                st = reliability_masks.status_of(pid, feat)
                if st == "natural_b_error":
                    row_bad = True
                elif st == "needs_review":
                    row_nr = True
            if row_bad:
                nat_b_err_rows += 1
                eligible[row_i] = False
            if row_nr:
                nr_rows += 1
                eligible[row_i] = False

    eligible_indices = np.where(eligible)[0]
    eligible_pool_size = int(len(eligible_indices))
    eligible_pool_insufficient = eligible_pool_size < target_count
    select_n = min(target_count, eligible_pool_size)

    rng = _scenario_rng(spec)
    selected_mask = np.zeros(n_total, dtype=bool)
    if select_n > 0:
        chosen = rng.choice(eligible_indices, size=select_n, replace=False)
        selected_mask[chosen] = True

    corrupted_df, applied_roots = op.apply(df, selected_mask, spec.severity, spec.arity, rng)

    propagated: list[str] = []
    unrecomputable: list[str] = []
    if spec.mode == "physically_consistent":
        scale_c = E4UnitScaleOperator.SCALE_MAP[spec.severity] if spec.error_type == "E4" else None
        corrupted_df, propagated, unrecomputable = propagate_physical_dependencies(
            corrupted_df,
            mutated_roots=set(applied_roots),
            row_mask=selected_mask,
            scale_factor_for_time=scale_c,
        )

    # Verify non-noop realized injections (D-IP2-5)
    realized_mask = _row_changed_mask(df, corrupted_df, applied_roots, selected_mask)
    realized_count = int(realized_mask.sum())
    realized_rate = float(realized_count / max(n_total, 1))

    if "weekly_pair_id" in df.columns:
        affected_ids = df.loc[realized_mask, "weekly_pair_id"].astype(str).tolist()
    else:
        affected_ids = [str(i) for i in np.where(realized_mask)[0].tolist()]

    return InjectionResult(
        spec=spec,
        corrupted_df=corrupted_df,
        is_injected_row=realized_mask,
        target_count=target_count,
        realized_count=realized_count,
        target_rate=spec.rate,
        realized_rate=realized_rate,
        eligible_pool_size=eligible_pool_size,
        eligible_pool_insufficient=eligible_pool_insufficient,
        affected_flow_ids=affected_ids,
        root_cause_features=sorted(set(applied_roots)),
        propagated_features=propagated,
        unrecomputable_features=unrecomputable,
        injected_feature_columns=sorted(set(applied_roots) | set(propagated)),
        natural_b_error_row_count=nat_b_err_rows,
        needs_review_row_count=nr_rows,
    )


def generate_scenario_grid(
    error_types: list[str],
    rates: list[float],
    severities: list[str],
    modes: list[str],
    arities: list[str],
    seeds: list[int],
) -> list[InjectionSpec]:
    """Generate the full 960-scenario deterministic injection grid (4x4x3x2x2x5)."""
    specs: list[InjectionSpec] = []
    for et in error_types:
        for rate in rates:
            for sev in severities:
                for mode in modes:
                    for arity in arities:
                        for seed in seeds:
                            specs.append(
                                InjectionSpec(
                                    error_type=et,
                                    rate=rate,
                                    severity=sev,
                                    mode=mode,
                                    arity=arity,
                                    seed=seed,
                                )
                            )
    return specs
