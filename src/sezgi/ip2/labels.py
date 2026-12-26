"""Explicit label contract loader, dual P1-WTMC2021 / P1-CNS2022 policy mapper, and exact-timestamp disagreement audit."""

from __future__ import annotations

import glob
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml


@dataclass(frozen=True)
class RawLabelEntry:
    raw_label: str
    attack_family: str
    is_attempted: bool
    binary_if_not_attempted: str
    attack_context_original: str = ""
    behavior_type: str = ""


@dataclass(frozen=True)
class LabelPolicySpec:
    code: str
    name: str
    status: str
    label_source_mode: str
    unmatched_cns_policy: str
    attempted_binary_target: str | None
    attempted_multiclass_target: str | None
    exclude_attempted: bool


@dataclass(frozen=True)
class LabelContract:
    version: str
    fail_on_unmapped: bool
    active_policy_default: str
    canonical_attack_families: tuple[str, ...]
    zero_test_support_classes: tuple[str, ...]
    policies: dict[str, LabelPolicySpec]
    raw_label_mappings: dict[str, RawLabelEntry]
    cns2022_label_mappings: dict[str, RawLabelEntry]


def _parse_label_mapping_table(
    raw_table: dict[str, Any],
    family_set: set[str],
    table_name: str,
) -> dict[str, RawLabelEntry]:
    mappings: dict[str, RawLabelEntry] = {}
    for label_str, info in raw_table.items():
        fam = str(info["attack_family"])
        if fam not in family_set:
            raise ValueError(f"{table_name} label '{label_str}' maps to unknown family '{fam}'.")
        mappings[str(label_str)] = RawLabelEntry(
            raw_label=str(label_str),
            attack_family=fam,
            is_attempted=bool(info["is_attempted"]),
            binary_if_not_attempted=str(info["binary_if_not_attempted"]),
            attack_context_original=str(info.get("attack_context_original", fam)),
            behavior_type=str(info.get("behavior_type", fam)),
        )
    return mappings


def load_label_contract(path: Path) -> LabelContract:
    """Load and validate contracts/label_contract.yaml (WTMC2021 + CNS2022 mappings)."""
    if not path.exists():
        raise FileNotFoundError(f"Label contract not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Label contract must be a YAML mapping.")

    families = tuple(str(f) for f in raw["canonical_attack_families"])
    family_set = set(families)
    zero_support = tuple(str(item["family"]) for item in raw.get("zero_test_support_classes", []))

    policies: dict[str, LabelPolicySpec] = {}
    for code, spec in raw["policies"].items():
        policies[str(code)] = LabelPolicySpec(
            code=str(code),
            name=str(spec["name"]),
            status=str(spec["status"]),
            label_source_mode=str(spec.get("label_source_mode", "wtmc2021")),
            unmatched_cns_policy=str(spec.get("unmatched_cns_policy", "not_applicable")),
            attempted_binary_target=(
                None if spec["attempted_binary_target"] is None else str(spec["attempted_binary_target"])
            ),
            attempted_multiclass_target=(
                None
                if spec["attempted_multiclass_target"] is None
                else str(spec["attempted_multiclass_target"])
            ),
            exclude_attempted=bool(spec["exclude_attempted"]),
        )

    raw_mappings = _parse_label_mapping_table(
        raw["raw_label_mappings"], family_set, "raw_label_mappings"
    )
    cns_raw = raw.get("cns2022_label_mappings", {})
    cns_mappings = _parse_label_mapping_table(cns_raw, family_set, "cns2022_label_mappings")

    return LabelContract(
        version=str(raw["version"]),
        fail_on_unmapped=bool(raw["fail_on_unmapped"]),
        active_policy_default=str(raw["active_policy_default"]),
        canonical_attack_families=families,
        zero_test_support_classes=zero_support,
        policies=policies,
        raw_label_mappings=raw_mappings,
        cns2022_label_mappings=cns_mappings,
    )


def load_cns2022_reference_labels(raw_cns2022_glob: str | Path) -> pd.DataFrame:
    """Load DistriNet CNS 2022 reference labels with exact microsecond epoch timestamps."""
    cns_files = sorted(glob.glob(str(raw_cns2022_glob)))
    if not cns_files:
        raise FileNotFoundError(f"No CNS 2022 reference CSV files matched: {raw_cns2022_glob}")
    parts: list[pd.DataFrame] = []
    for p in cns_files:
        day_name = Path(p).parent.name.lower()
        cdf = pd.read_csv(
            p,
            usecols=["Flow ID", "Timestamp", "Label", "Attempted Category"],
            low_memory=False,
        )
        cdf["day"] = day_name
        cdf["start_epoch_us"] = pd.to_datetime(cdf["Timestamp"], errors="raise").astype("int64") // 1000
        cdf = cdf.rename(
            columns={
                "Flow ID": "flow_id",
                "Label": "cns_label_original",
                "Attempted Category": "cns_attempted_category",
            }
        )
        parts.append(cdf[["day", "flow_id", "start_epoch_us", "cns_label_original", "cns_attempted_category"]])
    return pd.concat(parts, ignore_index=True)


def attach_cns2022_labels(
    ip1_df: pd.DataFrame,
    cns_df: pd.DataFrame,
    contract: LabelContract,
    wtmc_col: str = "label_multiclass",
) -> pd.DataFrame:
    """Match IP1 flows to DistriNet CNS 2022 labels at exact microsecond precision on (day, flow_id, start_epoch_us).

    Zero silent defaults:
    - 1-to-1 match -> label_match_status = 'matched_exact'
    - Multi-occurrence with 100% consistent CNS label -> 'matched_multi_consistent'
    - Multi-occurrence with conflicting CNS labels -> 'ambiguous_conflict' (label_cns2022 = <NA>)
    - No CNS match -> 'unmatched_no_cns' (label_cns2022 = <NA>)
    """
    required_ip1 = {"day", "flow_id", "start_epoch_us", wtmc_col}
    missing_ip1 = required_ip1 - set(ip1_df.columns)
    if missing_ip1:
        raise ValueError(f"ip1_df missing required columns for CNS2022 matching: {sorted(missing_ip1)}")

    cns_work = cns_df.copy()
    if "Flow ID" in cns_work.columns and "flow_id" not in cns_work.columns:
        cns_work = cns_work.rename(columns={"Flow ID": "flow_id"})
    if "Label" in cns_work.columns and "cns_label_original" not in cns_work.columns:
        cns_work = cns_work.rename(columns={"Label": "cns_label_original"})
    if "Attempted Category" in cns_work.columns and "cns_attempted_category" not in cns_work.columns:
        cns_work = cns_work.rename(columns={"Attempted Category": "cns_attempted_category"})
    if "start_epoch_us" not in cns_work.columns:
        if "Timestamp" not in cns_work.columns:
            raise ValueError("cns_df must contain 'start_epoch_us' or 'Timestamp'.")
        cns_work["start_epoch_us"] = (
            pd.to_datetime(cns_work["Timestamp"], errors="raise").astype("int64") // 1000
        )

    # Validate all CNS 2022 labels strictly against contract
    observed_cns = set(cns_work["cns_label_original"].astype(str).unique())
    unmapped_cns = sorted(observed_cns - set(contract.cns2022_label_mappings.keys()))
    if unmapped_cns and contract.fail_on_unmapped:
        raise ValueError(f"Unmapped CNS 2022 label(s) encountered: {unmapped_cns}")

    key_cols = ["day", "flow_id", "start_epoch_us"]
    cns_agg = (
        cns_work.groupby(key_cols, as_index=False, sort=False)
        .agg(
            _cns_n=("cns_label_original", "size"),
            _cns_lbl_nunique=("cns_label_original", "nunique"),
            _cns_label_first=("cns_label_original", "first"),
            _cns_att_cat_first=("cns_attempted_category", "first"),
        )
    )
    ip1_counts = (
        ip1_df.groupby(key_cols, sort=False).size().rename("_ip1_n").reset_index()
    )

    out = ip1_df.copy()
    orig_index = out.index
    out = out.merge(ip1_counts, on=key_cols, how="left", sort=False)
    out = out.merge(cns_agg, on=key_cols, how="left", sort=False)
    out.index = orig_index

    cns_n = out["_cns_n"].fillna(0).astype(int).to_numpy()
    ip1_n = out["_ip1_n"].fillna(0).astype(int).to_numpy()
    cns_lbl_nunique = out["_cns_lbl_nunique"].fillna(0).astype(int).to_numpy()

    match_status = np.full(len(out), "unmatched_no_cns", dtype=object)
    is_exact = (ip1_n == 1) & (cns_n == 1)
    is_conflict = (cns_n > 0) & (cns_lbl_nunique > 1)
    is_multi_consistent = (cns_n > 0) & (~is_exact) & (~is_conflict)

    match_status[is_exact] = "matched_exact"
    match_status[is_multi_consistent] = "matched_multi_consistent"
    match_status[is_conflict] = "ambiguous_conflict"

    valid_match = is_exact | is_multi_consistent
    cns_lbl = pd.Series(pd.NA, index=out.index, dtype="string")
    cns_lbl.loc[valid_match] = out.loc[valid_match, "_cns_label_first"].astype("string")

    cns_att = pd.Series(np.nan, index=out.index, dtype="float64")
    cns_att.loc[valid_match] = pd.to_numeric(
        out.loc[valid_match, "_cns_att_cat_first"], errors="coerce"
    )

    # Compute P1 target disagreement between WTMC2021 and CNS2022 where matched
    wtmc_raw = out[wtmc_col].astype(str)
    unmapped_wtmc = sorted(set(wtmc_raw.unique()) - set(contract.raw_label_mappings.keys()))
    if unmapped_wtmc and contract.fail_on_unmapped:
        raise ValueError(f"Unmapped WTMC 2021 label(s) encountered: {unmapped_wtmc}")

    wtmc_p1_map = {
        k: ("Benign" if v.is_attempted else v.attack_family)
        for k, v in contract.raw_label_mappings.items()
    }
    cns_p1_map = {
        k: ("Benign" if v.is_attempted else v.attack_family)
        for k, v in contract.cns2022_label_mappings.items()
    }
    wtmc_p1 = wtmc_raw.map(wtmc_p1_map)
    cns_p1 = cns_lbl.map(cns_p1_map)

    disagree = pd.Series(pd.NA, index=out.index, dtype="boolean")
    disagree.loc[valid_match] = (wtmc_p1.loc[valid_match] != cns_p1.loc[valid_match]).astype("boolean")

    out["label_wtmc2021"] = wtmc_raw.astype("string")
    out["label_cns2022"] = cns_lbl
    out["cns_attempted_category"] = cns_att
    out["label_match_status"] = pd.Series(match_status, index=out.index, dtype="string")
    out["label_disagreement"] = disagree
    out = out.drop(columns=["_ip1_n", "_cns_n", "_cns_lbl_nunique", "_cns_label_first", "_cns_att_cat_first"])
    return out


def apply_label_contract(
    df: pd.DataFrame,
    contract: LabelContract,
    policy: str = "P1",
    raw_col: str = "label_multiclass",
    cns_df: pd.DataFrame | None = None,
) -> pd.DataFrame:
    """Apply explicit label mapping policy without losing provenance metadata.

    Preserves: label_original, label_wtmc2021, label_cns2022, label_source,
    label_disagreement, label_match_status, attack_family, is_attempted,
    attack_context_original, behavior_type, label_binary, label_multiclass.
    Zero silent defaults: any unmapped label raises ValueError; unmatched/ambiguous
    CNS 2022 rows are explicitly excluded under P1-CNS2022.
    """
    if policy not in contract.policies:
        raise ValueError(
            f"Unknown label policy '{policy}'. Expected one of {sorted(contract.policies)}"
        )
    policy_spec = contract.policies[policy]
    work = df.copy()

    if cns_df is not None and "label_cns2022" not in work.columns:
        work = attach_cns2022_labels(work, cns_df, contract, wtmc_col=raw_col)

    if policy_spec.label_source_mode == "cns2022":
        if "label_cns2022" not in work.columns or "label_match_status" not in work.columns:
            raise ValueError(
                "Policy 'P1-CNS2022' requires CNS 2022 labels attached via cns_df or attach_cns2022_labels(); "
                "silent fallback to WTMC2021 is forbidden."
            )
        if policy_spec.unmatched_cns_policy != "exclude":
            raise ValueError(f"Unsupported unmatched_cns_policy: {policy_spec.unmatched_cns_policy}")

        valid_mask = work["label_match_status"].isin(["matched_exact", "matched_multi_consistent"])
        out = work.loc[valid_mask].copy()
        raw_series = out["label_cns2022"].astype(str)
        mapping_table = contract.cns2022_label_mappings
        label_source_val = "distrinet_cns2022_exact"
    else:
        if raw_col not in work.columns:
            raise ValueError(f"Required raw label column '{raw_col}' not found in DataFrame.")
        out = work
        raw_series = out[raw_col].astype(str)
        mapping_table = contract.raw_label_mappings
        label_source_val = "ip1_wtmc2021_deterministic"
        if "label_wtmc2021" not in out.columns:
            out["label_wtmc2021"] = raw_series.astype("string")
        if "label_cns2022" not in out.columns:
            out["label_cns2022"] = pd.Series(pd.NA, index=out.index, dtype="string")
        if "label_disagreement" not in out.columns:
            out["label_disagreement"] = pd.Series(pd.NA, index=out.index, dtype="boolean")
        if "label_match_status" not in out.columns:
            out["label_match_status"] = pd.Series("wtmc2021_only", index=out.index, dtype="string")

    # Strict validation: fail immediately on any unrecognized raw label
    observed = set(raw_series.unique())
    unmapped = sorted(observed - set(mapping_table.keys()))
    if unmapped and contract.fail_on_unmapped:
        raise ValueError(
            f"Unmapped raw label(s) encountered under fail_on_unmapped=True: {unmapped}"
        )

    family_map = {k: v.attack_family for k, v in mapping_table.items()}
    attempted_map = {k: v.is_attempted for k, v in mapping_table.items()}
    base_binary_map = {k: v.binary_if_not_attempted for k, v in mapping_table.items()}
    context_map = {k: v.attack_context_original for k, v in mapping_table.items()}
    behavior_map = {k: v.behavior_type for k, v in mapping_table.items()}

    out["label_original"] = raw_series.astype("string")
    out["label_source"] = pd.Series(label_source_val, index=out.index, dtype="string")
    out["attack_family"] = raw_series.map(family_map).astype("string")
    out["is_attempted"] = raw_series.map(attempted_map).astype(bool)
    out["attack_context_original"] = raw_series.map(context_map).astype("string")
    out["behavior_type"] = raw_series.map(behavior_map).astype("string")

    base_binary = raw_series.map(base_binary_map)
    is_att = out["is_attempted"].to_numpy()

    if policy_spec.exclude_attempted:
        keep_mask = ~is_att
        out = out.loc[keep_mask].copy()
        out["label_binary"] = base_binary.loc[keep_mask].astype("string")
        out["label_multiclass"] = out["attack_family"].astype("string")
        return out

    if policy_spec.attempted_binary_target is None or policy_spec.attempted_multiclass_target is None:
        raise ValueError(f"Incomplete target mapping for non-excluding policy '{policy}'.")

    binary_arr = np.where(is_att, policy_spec.attempted_binary_target, base_binary.to_numpy())
    if policy_spec.attempted_multiclass_target == "attack_family":
        multi_arr = out["attack_family"].to_numpy()
    else:
        multi_arr = np.where(
            is_att, policy_spec.attempted_multiclass_target, out["attack_family"].to_numpy()
        )

    out["label_binary"] = pd.Series(binary_arr, index=out.index, dtype="string")
    out["label_multiclass"] = pd.Series(multi_arr, index=out.index, dtype="string")
    return out


def compare_wtmc2021_vs_cns2022_labels(
    ip1_df: pd.DataFrame,
    cns_df: pd.DataFrame,
    contract: LabelContract,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Audit exact-timestamp matched-flow label agreement and unmatched records between WTMC2021 and CNS2022."""
    attached = attach_cns2022_labels(ip1_df, cns_df, contract, wtmc_col="label_multiclass")

    wtmc_p1_map = {
        k: ("Benign" if v.is_attempted else v.attack_family)
        for k, v in contract.raw_label_mappings.items()
    }
    cns_p1_map = {
        k: ("Benign" if v.is_attempted else v.attack_family)
        for k, v in contract.cns2022_label_mappings.items()
    }
    wtmc_att_map = {k: v.is_attempted for k, v in contract.raw_label_mappings.items()}
    cns_att_map = {k: v.is_attempted for k, v in contract.cns2022_label_mappings.items()}

    attached["wtmc_p1_multiclass"] = attached["label_wtmc2021"].map(wtmc_p1_map).astype("string")
    attached["cns_p1_multiclass"] = attached["label_cns2022"].map(cns_p1_map).astype("string")

    split_col = "weekly_split" if "weekly_split" in attached.columns else None
    matched_mask = attached["label_match_status"].isin(["matched_exact", "matched_multi_consistent"])
    matched = attached.loc[matched_mask]
    unmatched = attached.loc[~matched_mask]
    disagreements = matched.loc[matched["label_disagreement"].fillna(False).astype(bool)]

    group_cols = ["day"]
    if split_col:
        group_cols.append(split_col)
    group_cols.extend(
        [
            "label_match_status",
            "label_wtmc2021",
            "wtmc_p1_multiclass",
            "label_cns2022",
            "cns_attempted_category",
            "cns_p1_multiclass",
        ]
    )

    dis_tbl = (
        disagreements.groupby(group_cols, dropna=False)
        .size()
        .reset_index(name="flow_count")
    )
    dis_tbl["audit_category"] = "matched_p1_disagreement"

    unm_tbl = (
        unmatched.groupby(group_cols, dropna=False)
        .size()
        .reset_index(name="flow_count")
    )
    unm_tbl["audit_category"] = "unmatched_or_ambiguous"

    audit_df = (
        pd.concat([dis_tbl, unm_tbl], ignore_index=True)
        .sort_values(["audit_category", "flow_count"], ascending=[True, False])
        .reset_index(drop=True)
    )

    status_counts = attached["label_match_status"].value_counts().to_dict()
    cns_lbl_col = "cns_label_original" if "cns_label_original" in cns_df.columns else "Label"
    summary = {
        "matching_key": "(day, flow_id, start_epoch_us)",
        "ip1_total_rows": int(len(attached)),
        "cns2022_total_rows": int(len(cns_df)),
        "matched_exact_rows": int(status_counts.get("matched_exact", 0)),
        "matched_multi_consistent_rows": int(status_counts.get("matched_multi_consistent", 0)),
        "ambiguous_conflict_rows": int(status_counts.get("ambiguous_conflict", 0)),
        "unmatched_no_cns_rows": int(status_counts.get("unmatched_no_cns", 0)),
        "matched_total_rows": int(len(matched)),
        "matched_coverage_rate": float(len(matched) / max(len(attached), 1)),
        "matched_p1_exact_agreement_count": int(len(matched) - len(disagreements)),
        "matched_p1_disagreement_count": int(len(disagreements)),
        "matched_p1_agreement_rate": float((len(matched) - len(disagreements)) / max(len(matched), 1)),
        "ip1_attempted_count": int(attached["label_wtmc2021"].map(wtmc_att_map).sum()),
        "cns2022_attempted_count": int(cns_df[cns_lbl_col].astype(str).map(cns_att_map).sum()),
        "note": "Exact microsecond-timestamp matching on (day, flow_id, start_epoch_us). Unmatched/ambiguous rows receive no silent default.",
    }
    return audit_df, summary
