"""Feature allowlists (without_ports / with_ports), leakage guard, and Karar 1 reliability masks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd
import yaml

# Columns that MUST NEVER enter any ML model (identifiers, timestamps, metadata, masks, labels)
FORBIDDEN_MODEL_COLUMNS: frozenset[str] = frozenset(
    {
        "flow_id",
        "src_ip",
        "dst_ip",
        "timestamp_str",
        "start_epoch_us",
        "end_epoch_us",
        "day",
        "weekly_pair_id",
        "weekly_group_id",
        "weekly_split",
        "val_subsplit",
        "four_way_split",
        "pilot_inspected_session",
        "pilot_day_session",
        "independent_test_eligible",
        "sample_kind",
        "s3_verified",
        "a_has_error",
        "b_has_error",
        "has_needs_review",
        "boundary_ok_b",
        "boundary_violation_type_b",
        "verification_status",
        "raw_label",
        "label_original",
        "label_wtmc2021",
        "label_cns2022",
        "label_source",
        "label_disagreement",
        "label_match_status",
        "attack_family",
        "is_attempted",
        "attack_context_original",
        "behavior_type",
        "cns_attempted_category",
        "label_binary",
        "label_multiclass",
        "is_injected_row",
        "injected_feature_mask",
        "natural_b_error_mask",
        "needs_review_mask",
        "is_verified_clean_control",
    }
)


def _load_feature_entries(contract_path: Path) -> list[dict]:
    if not contract_path.exists():
        raise FileNotFoundError(f"Feature contract not found: {contract_path}")
    raw = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    return list(raw["features"])


def get_verifiability_sets(contract_path: Path) -> tuple[list[str], list[str]]:
    """Return (66 verifiable canonical features, 10 non-verifiable bulk/subflow features)."""
    entries = _load_feature_entries(contract_path)
    verifiable = [e["name"] for e in entries if e["role"] == "feature" and bool(e["verifiable"])]
    non_verifiable = [
        e["name"] for e in entries if e["role"] == "feature" and not bool(e["verifiable"])
    ]
    return verifiable, non_verifiable


def get_feature_allowlist(contract_path: Path, feature_set: str = "without_ports") -> list[str]:
    """Return ordered model input columns for 'without_ports' (77) or 'with_ports' (79)."""
    entries = _load_feature_entries(contract_path)
    canonical = [e["name"] for e in entries if e["role"] == "feature"]
    if feature_set == "without_ports":
        cols = canonical + ["protocol"]
    elif feature_set == "with_ports":
        cols = canonical + ["protocol", "src_port", "dst_port"]
    else:
        raise ValueError(
            f"Unknown feature_set '{feature_set}'. Expected 'without_ports' or 'with_ports'."
        )
    assert_no_forbidden_columns(cols)
    return cols


def assert_no_forbidden_columns(columns: Iterable[str]) -> None:
    """Raise ValueError if any identifier, timestamp, mask, metadata, or label column is present."""
    cols = list(columns)
    bad = sorted(c for c in cols if c in FORBIDDEN_MODEL_COLUMNS)
    if bad:
        raise ValueError(f"Forbidden non-feature column(s) in model input: {bad}")


def build_feature_allowlist_spec(contract_path: Path) -> pd.DataFrame:
    """Build explicit column-by-column transition table from 76 canonical to 77/79 model inputs (D-IP2-2)."""
    entries = _load_feature_entries(contract_path)
    rows: list[dict] = []
    for e in entries:
        if e["role"] == "feature":
            rows.append(
                {
                    "column_name": e["name"],
                    "source_category": "canonical_76",
                    "group": e["group"],
                    "unit": e["unit"],
                    "verifiability_status": "verifiable" if bool(e["verifiable"]) else "non_verifiable",
                    "in_without_ports": True,
                    "in_with_ports": True,
                    "rationale": (
                        "Canonical behavioral flow feature (verified via dpkt)."
                        if bool(e["verifiable"])
                        else "Canonical bulk/subflow feature kept in reference models; excluded from verified-clean error metrics (D-IP2-2)."
                    ),
                }
            )
    # Legitimate transport-layer additions (76 -> 77 -> 79)
    rows.append(
        {
            "column_name": "protocol",
            "source_category": "transport_protocol_addon",
            "group": "protocol",
            "unit": "protocol_number",
            "verifiability_status": "protocol_header",
            "in_without_ports": True,
            "in_with_ports": True,
            "rationale": "L4 protocol number (TCP/UDP/Other) required to interpret TCP flags/windows; one-hot encoded on train only.",
        }
    )
    for port_col in ("src_port", "dst_port"):
        rows.append(
            {
                "column_name": port_col,
                "source_category": "port_ablation_addon",
                "group": "port",
                "unit": "port",
                "verifiability_status": "protocol_header",
                "in_without_ports": False,
                "in_with_ports": True,
                "rationale": "Included ONLY in 'with_ports' ablation experiment per 2209-A Section 2.2.",
            }
        )
    return pd.DataFrame(rows)


@dataclass
class FeatureReliabilityMasks:
    """Karar 1 feature-level reliability lookup separating clean_verified, natural_b_error, needs_review, unverified, non_verifiable."""

    non_verifiable_features: frozenset[str]
    verified_pair_ids: frozenset[str]
    cell_status: dict[tuple[str, str], str]

    def status_of(self, weekly_pair_id: str, feature: str) -> str:
        if feature in self.non_verifiable_features:
            return "non_verifiable"
        if weekly_pair_id not in self.verified_pair_ids:
            return "unverified"
        return self.cell_status.get((weekly_pair_id, feature), "unverified")

    def is_clean_reference(self, weekly_pair_id: str, feature: str) -> bool:
        """True ONLY when independently verified clean by dpkt (both_correct or a_error with B verified)."""
        return self.status_of(weekly_pair_id, feature) == "clean_verified"

    def is_known_bad_or_ambiguous(self, weekly_pair_id: str, feature: str) -> bool:
        """True if cell is natural_b_error or needs_review (must NOT be used as clean injection baseline)."""
        return self.status_of(weekly_pair_id, feature) in {"natural_b_error", "needs_review"}


def build_feature_reliability_masks(
    dataset_df: pd.DataFrame,
    verified_errors_df: pd.DataFrame,
    contract_path: Path,
) -> FeatureReliabilityMasks:
    """Construct Karar 1 feature-level reliability status lookup from IP1 weekly_verified_errors."""
    _, non_verifiable = get_verifiability_sets(contract_path)
    non_ver_set = frozenset(non_verifiable)

    verified_ids = frozenset(
        dataset_df.loc[dataset_df["s3_verified"].astype(bool), "weekly_pair_id"].astype(str)
    )

    b_rows = verified_errors_df[verified_errors_df["extractor"] == "extractor_b"]
    cell_status: dict[tuple[str, str], str] = {}
    for pid, feat, adj, is_err, needs_rev in zip(
        b_rows["weekly_pair_id"].astype(str),
        b_rows["feature"].astype(str),
        b_rows["adjudication"].astype(str),
        b_rows["is_error"].astype(bool),
        b_rows["needs_review"].astype(bool),
    ):
        if feat in non_ver_set:
            continue
        if needs_rev or adj in {"both_error_agree", "three_way_disagree"}:
            status = "needs_review"
        elif is_err or adj == "b_error":
            status = "natural_b_error"
        elif adj == "both_correct" or (adj == "a_error" and not is_err and not needs_rev):
            status = "clean_verified"
        else:
            status = "needs_review"
        cell_status[(pid, feat)] = status

    return FeatureReliabilityMasks(
        non_verifiable_features=non_ver_set,
        verified_pair_ids=verified_ids,
        cell_status=cell_status,
    )


def summarize_feature_mask_availability(
    dataset_df: pd.DataFrame,
    verified_errors_df: pd.DataFrame,
    contract_path: Path,
    split_col: str = "four_way_split",
) -> pd.DataFrame:
    """Report per-feature usable counts across train/val_select/val_calib/test (Karar 1 requirement)."""
    verifiable, non_verifiable = get_verifiability_sets(contract_path)
    splits = sorted(dataset_df[split_col].astype(str).unique())
    split_totals = dataset_df.groupby(split_col).size().to_dict()

    b_ve = verified_errors_df[verified_errors_df["extractor"] == "extractor_b"].copy()
    if split_col not in b_ve.columns:
        valid_pids = dataset_df.dropna(subset=["weekly_pair_id"]).drop_duplicates(subset=["weekly_pair_id"])
        pid_to_split = valid_pids.set_index("weekly_pair_id")[split_col]
        b_ve[split_col] = b_ve["weekly_pair_id"].map(pid_to_split)

    rows: list[dict] = []
    grouped = b_ve.groupby([split_col, "feature", "adjudication"]).size().unstack(fill_value=0)
    for sp in splits:
        n_total = int(split_totals.get(sp, 0))
        for feat in verifiable:
            if (sp, feat) in grouped.index:
                rec = grouped.loc[(sp, feat)]
                n_clean = int(rec.get("both_correct", 0) + rec.get("a_error", 0))
                n_b_err = int(rec.get("b_error", 0))
                n_nr = int(rec.get("both_error_agree", 0) + rec.get("three_way_disagree", 0))
            else:
                n_clean = n_b_err = n_nr = 0
            n_unverified = n_total - (n_clean + n_b_err + n_nr)
            rows.append(
                {
                    "split": sp,
                    "feature": feat,
                    "verifiability_status": "verifiable",
                    "total_flows": n_total,
                    "clean_verified_count": n_clean,
                    "natural_b_error_count": n_b_err,
                    "needs_review_count": n_nr,
                    "unverified_count": n_unverified,
                    "non_verifiable_count": 0,
                }
            )
        for feat in non_verifiable:
            rows.append(
                {
                    "split": sp,
                    "feature": feat,
                    "verifiability_status": "non_verifiable",
                    "total_flows": n_total,
                    "clean_verified_count": 0,
                    "natural_b_error_count": 0,
                    "needs_review_count": 0,
                    "unverified_count": 0,
                    "non_verifiable_count": n_total,
                }
            )
    return pd.DataFrame(rows)
