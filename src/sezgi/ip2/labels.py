"""Explicit 25-to-9 label contract loader, P1/P2/P3 mapper, and WTMC2021 vs CNS2022 audit."""

from __future__ import annotations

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


@dataclass(frozen=True)
class LabelPolicySpec:
    code: str
    name: str
    status: str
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


def load_label_contract(path: Path) -> LabelContract:
    """Load and validate contracts/label_contract.yaml."""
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

    mappings: dict[str, RawLabelEntry] = {}
    for label_str, info in raw["raw_label_mappings"].items():
        fam = str(info["attack_family"])
        if fam not in family_set:
            raise ValueError(f"Raw label '{label_str}' maps to unknown family '{fam}'.")
        mappings[str(label_str)] = RawLabelEntry(
            raw_label=str(label_str),
            attack_family=fam,
            is_attempted=bool(info["is_attempted"]),
            binary_if_not_attempted=str(info["binary_if_not_attempted"]),
        )

    return LabelContract(
        version=str(raw["version"]),
        fail_on_unmapped=bool(raw["fail_on_unmapped"]),
        active_policy_default=str(raw["active_policy_default"]),
        canonical_attack_families=families,
        zero_test_support_classes=zero_support,
        policies=policies,
        raw_label_mappings=mappings,
    )


def apply_label_contract(
    df: pd.DataFrame,
    contract: LabelContract,
    policy: str = "P1",
    raw_col: str = "label_multiclass",
) -> pd.DataFrame:
    """Apply explicit label mapping policy without losing original 25-class labels.

    Always preserves: label_original, attack_family, is_attempted, label_binary, label_multiclass.
    Never uses silent defaults: any unmapped label raises ValueError.
    """
    if policy not in contract.policies:
        raise ValueError(
            f"Unknown label policy '{policy}'. Expected one of {sorted(contract.policies)}"
        )
    if raw_col not in df.columns:
        raise ValueError(f"Required raw label column '{raw_col}' not found in DataFrame.")

    policy_spec = contract.policies[policy]
    raw_series = df[raw_col].astype(str)

    # Strict validation: fail immediately on any unrecognized raw label
    observed = set(raw_series.unique())
    unmapped = sorted(observed - set(contract.raw_label_mappings.keys()))
    if unmapped and contract.fail_on_unmapped:
        raise ValueError(
            f"Unmapped raw label(s) encountered under fail_on_unmapped=True: {unmapped}"
        )

    family_map = {k: v.attack_family for k, v in contract.raw_label_mappings.items()}
    attempted_map = {k: v.is_attempted for k, v in contract.raw_label_mappings.items()}
    base_binary_map = {k: v.binary_if_not_attempted for k, v in contract.raw_label_mappings.items()}

    out = df.copy()
    out["label_original"] = raw_series.astype("string")
    out["attack_family"] = raw_series.map(family_map).astype("string")
    out["is_attempted"] = raw_series.map(attempted_map).astype(bool)

    base_binary = raw_series.map(base_binary_map)
    is_att = out["is_attempted"].to_numpy()

    if policy_spec.exclude_attempted:
        keep_mask = ~is_att
        out = out.loc[keep_mask].copy()
        out["label_binary"] = base_binary.loc[keep_mask].astype("string")
        out["label_multiclass"] = out["attack_family"].astype("string")
        return out

    # P1 (Attempted -> Benign) or P2 (Attempted -> attack_family)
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


# Explicit CNS 2022 raw CSV label -> canonical attack family normalizer (used ONLY for D-IP2-1 audit)
CNS2022_TO_FAMILY: dict[str, tuple[str, bool]] = {
    "BENIGN": ("Benign", False),
    "Botnet": ("Bot", False),
    "Botnet - Attempted": ("Bot", True),
    "DDoS": ("DDoS", False),
    "DoS GoldenEye": ("DoS", False),
    "DoS GoldenEye - Attempted": ("DoS", True),
    "DoS Hulk": ("DoS", False),
    "DoS Hulk - Attempted": ("DoS", True),
    "DoS Slowhttptest": ("DoS", False),
    "DoS Slowhttptest - Attempted": ("DoS", True),
    "DoS Slowloris": ("DoS", False),
    "DoS Slowloris - Attempted": ("DoS", True),
    "FTP-Patator": ("BruteForce/Patator", False),
    "FTP-Patator - Attempted": ("BruteForce/Patator", True),
    "Heartbleed": ("Heartbleed", False),
    "Infiltration": ("Infiltration", False),
    "Infiltration - Attempted": ("Infiltration", True),
    "Infiltration - Portscan": ("PortScan", False),
    "Portscan": ("PortScan", False),
    "SSH-Patator": ("BruteForce/Patator", False),
    "SSH-Patator - Attempted": ("BruteForce/Patator", True),
    "Web Attack - Brute Force": ("WebAttack", False),
    "Web Attack - Brute Force - Attempted": ("WebAttack", True),
    "Web Attack - SQL Injection": ("WebAttack", False),
    "Web Attack - SQL Injection - Attempted": ("WebAttack", True),
    "Web Attack - XSS": ("WebAttack", False),
    "Web Attack - XSS - Attempted": ("WebAttack", True),
}


def compare_wtmc2021_vs_cns2022_labels(
    ip1_df: pd.DataFrame,
    cns_df: pd.DataFrame,
    contract: LabelContract,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Audit matched-flow label agreement between IP1 WTMC2021 and external CNS2022 CSVs (D-IP2-1).

    Matches on (day, flow_id) occurrence index within each day. Never modifies IP1 labels
    and never interprets disagreements as verified label errors.
    """
    left = apply_label_contract(ip1_df[["day", "flow_id", "label_multiclass"]].copy(), contract, policy="P1")
    left = left.rename(
        columns={
            "label_original": "wtmc_label_original",
            "attack_family": "wtmc_attack_family",
            "is_attempted": "wtmc_is_attempted",
            "label_multiclass": "wtmc_p1_multiclass",
        }
    )
    left["_occ"] = left.groupby(["day", "flow_id"]).cumcount()

    right = cns_df[["day", "Flow ID", "Label", "Attempted Category"]].copy()
    right = right.rename(
        columns={
            "Flow ID": "flow_id",
            "Label": "cns_label_original",
            "Attempted Category": "cns_attempted_category",
        }
    )
    unknown_cns = sorted(set(right["cns_label_original"].astype(str).unique()) - set(CNS2022_TO_FAMILY))
    if unknown_cns:
        raise ValueError(f"Unmapped CNS 2022 label(s): {unknown_cns}")
    right["cns_attack_family"] = right["cns_label_original"].map(lambda x: CNS2022_TO_FAMILY[str(x)][0])
    right["cns_is_attempted"] = right["cns_label_original"].map(lambda x: CNS2022_TO_FAMILY[str(x)][1])
    right["cns_p1_multiclass"] = np.where(
        right["cns_is_attempted"], "Benign", right["cns_attack_family"]
    )
    right["_occ"] = right.groupby(["day", "flow_id"]).cumcount()

    merged = left.merge(right, on=["day", "flow_id", "_occ"], how="outer", indicator=True)
    matched = merged[merged["_merge"] == "both"]
    only_ip1 = int((merged["_merge"] == "left_only").sum())
    only_cns = int((merged["_merge"] == "right_only").sum())

    disagreements = matched[matched["wtmc_p1_multiclass"] != matched["cns_p1_multiclass"]]
    disagreement_table = (
        disagreements.groupby(
            [
                "day",
                "wtmc_label_original",
                "wtmc_p1_multiclass",
                "cns_label_original",
                "cns_attempted_category",
                "cns_p1_multiclass",
            ],
            dropna=False,
        )
        .size()
        .reset_index(name="flow_count")
        .sort_values("flow_count", ascending=False)
        .reset_index(drop=True)
    )

    summary = {
        "ip1_total_rows": int(len(left)),
        "cns2022_total_rows": int(len(right)),
        "matched_rows": int(len(matched)),
        "unmatched_ip1_only": only_ip1,
        "unmatched_cns2022_only": only_cns,
        "matched_p1_exact_agreement_count": int(len(matched) - len(disagreements)),
        "matched_p1_disagreement_count": int(len(disagreements)),
        "matched_p1_agreement_rate": float((len(matched) - len(disagreements)) / max(len(matched), 1)),
        "ip1_attempted_count": int(left["wtmc_is_attempted"].sum()),
        "cns2022_attempted_count": int(right["cns_is_attempted"].sum()),
        "note": "Disagreements are observational label-source differences, NOT verified label errors.",
    }
    return disagreement_table, summary
