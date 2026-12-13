"""DistriNet WTMC 2021 flow labeling preserving 'Attempted' categories intact."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml


def _iso_to_epoch_us(iso_timestamp: str) -> int:
    return int(round(datetime.fromisoformat(iso_timestamp).timestamp() * 1_000_000))


def _build_rule_mask(df: pd.DataFrame, rule: dict[str, Any]) -> pd.Series:
    start_us = _iso_to_epoch_us(rule["start"])
    end_us = _iso_to_epoch_us(rule["end"])
    mask = (df["start_epoch_us"] >= start_us) & (df["start_epoch_us"] <= end_us)

    if "src_ips" in rule:
        mask &= df["src_ip"].isin(rule["src_ips"])
    if "dst_ips" in rule:
        mask &= df["dst_ip"].isin(rule["dst_ips"])

    if "host_pairs_or_any" in rule:
        hp = rule["host_pairs_or_any"]
        host_mask = pd.Series(False, index=df.index)
        for ip in hp.get("any_endpoint_ips", []):
            host_mask |= (df["src_ip"] == ip) | (df["dst_ip"] == ip)
        for src_ip, dst_ip in hp.get("directed_pairs", []):
            host_mask |= (df["src_ip"] == src_ip) & (df["dst_ip"] == dst_ip)
        mask &= host_mask

    if "dst_ports" in rule:
        mask &= df["dst_port"].isin(rule["dst_ports"])
    if "any_ports" in rule:
        mask &= df["src_port"].isin(rule["any_ports"]) | df["dst_port"].isin(rule["any_ports"])
    if "protocols" in rule:
        mask &= df["protocol"].isin(rule["protocols"])

    return mask


def label_flows_distrinet(
    df: pd.DataFrame,
    day: str,
    schedule_path: Path,
) -> pd.DataFrame:
    """Assign multiclass, binary, and is_attempted labels per DistriNet WTMC2021 rules.

    Note: Preserves '<Attack> - Attempted' explicitly in label_multiclass and sets
    is_attempted=True so IP2 can decide how Attempted flows map in binary classification.
    """
    schedule = yaml.safe_load(schedule_path.read_text(encoding="utf-8"))
    day_key = day.lower()
    if day_key not in schedule["days"]:
        raise ValueError(f"Unknown CIC-IDS2017 day '{day}'. Expected one of {list(schedule['days'])}")

    benign_label: str = schedule.get("benign_label", "Benign")
    out = df.copy()
    labels = pd.Series(benign_label, index=out.index, dtype="object")
    is_attempted = pd.Series(False, index=out.index, dtype=bool)
    assigned = pd.Series(False, index=out.index, dtype=bool)

    is_tcp = out["protocol"] == 6
    has_fwd_payload = out["totlen_fwd_pkts"].astype("float64") > 0.0

    for rule in schedule["days"][day_key]:
        matched = (~assigned) & _build_rule_mask(out, rule)
        if not bool(matched.any()):
            continue
        attack_name = str(rule["label"])
        if rule.get("payload_filter", True):
            attempted_mask = matched & is_tcp & (~has_fwd_payload)
            effective_mask = matched & (~attempted_mask)
            labels.loc[effective_mask] = attack_name
            labels.loc[attempted_mask] = f"{attack_name} - Attempted"
            is_attempted.loc[attempted_mask] = True
        else:
            labels.loc[matched] = attack_name
        assigned |= matched

    out["label_multiclass"] = labels.astype("string")
    out["label_binary"] = pd.Series(
        np.where(labels == benign_label, benign_label, "Attack"),
        index=out.index,
        dtype="string",
    )
    out["is_attempted"] = is_attempted
    return out
