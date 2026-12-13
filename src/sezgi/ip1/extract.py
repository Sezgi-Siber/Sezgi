"""Dockerized CICFlowMeter execution, provenance recording, and consistency gates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
from pydantic import BaseModel, ConfigDict

from sezgi.ip1.acquire import compute_sha256
from sezgi.ip1.config import ExtractorSpec
from sezgi.ip1.contract import FeatureContract, FeatureSpec


class ExtractorProvenance(BaseModel):
    """Immutable build and execution provenance for a containerized extractor run."""

    model_config = ConfigDict(frozen=True)

    extractor_name: str
    repo_url: str
    commit_sha: str
    docker_image_id: str
    java_version: str
    patch_hashes: dict[str, str]
    jar_sha256: str
    flow_timeout_s: int
    activity_timeout_s: int
    output_csv_sha256: str


def write_provenance(path: Path, records: list[ExtractorProvenance]) -> None:
    """Persist extractor provenance records as formatted JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [record.model_dump(mode="json") for record in records]
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def run_docker_extractor(
    image_tag: str,
    pcap_path: Path,
    output_dir: Path,
    flow_timeout_s: int = 120,
    activity_timeout_s: int = 5,
) -> Path:
    """Run a pinned CICFlowMeter Docker image headlessly on a single PCAP file."""
    pcap_abs = pcap_path.resolve()
    out_abs = output_dir.resolve()
    out_abs.mkdir(parents=True, exist_ok=True)
    cmd = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "-v",
        f"{pcap_abs.parent}:/input:ro",
        "-v",
        f"{out_abs}:/output",
        image_tag,
        f"/input/{pcap_abs.name}",
        "/output",
        str(flow_timeout_s),
        str(activity_timeout_s),
    ]
    subprocess.run(cmd, check=True)
    expected = out_abs / f"{pcap_abs.name}_Flow.csv"
    if not expected.exists():
        candidates = sorted(out_abs.glob(f"{pcap_abs.name}*.csv"))
        if not candidates:
            raise FileNotFoundError(f"Extractor produced no CSV in {out_abs} for {pcap_abs.name}")
        return candidates[0]
    return expected


def collect_docker_provenance(
    spec: ExtractorSpec,
    flow_timeout_s: int,
    activity_timeout_s: int,
    output_csv_path: Path,
) -> ExtractorProvenance:
    """Inspect a built Docker image and output CSV to assemble full provenance metadata."""
    image_id = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", spec.image_tag],
        text=True,
    ).strip()
    build_json_raw = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "cat",
            spec.image_tag,
            "/CICFlowMeter/build_provenance.json",
        ],
        text=True,
    )
    build_meta = json.loads(build_json_raw)
    return ExtractorProvenance(
        extractor_name=spec.name,
        repo_url=spec.repo_url,
        commit_sha=build_meta["commit_sha"],
        docker_image_id=image_id,
        java_version=build_meta["java_version"],
        patch_hashes={
            "apply_output_patches.py": build_meta["patch_script_sha256"],
            "applied_patches.diff": build_meta["applied_diff_sha256"],
        },
        jar_sha256=build_meta["jar_sha256"],
        flow_timeout_s=flow_timeout_s,
        activity_timeout_s=activity_timeout_s,
        output_csv_sha256=compute_sha256(output_csv_path),
    )


def _series_agrees_within_tolerance(
    left: pd.Series,
    right: pd.Series,
    spec: FeatureSpec,
) -> np.ndarray:
    """Elementwise tolerance agreement treating matching NaN/Inf/sentinels consistently."""
    a = left.to_numpy(dtype=np.float64, copy=False)
    b = right.to_numpy(dtype=np.float64, copy=False)

    both_nan = np.isnan(a) & np.isnan(b)
    both_pos_inf = np.isposinf(a) & np.isposinf(b)
    both_neg_inf = np.isneginf(a) & np.isneginf(b)
    both_finite = np.isfinite(a) & np.isfinite(b)

    diff = np.abs(a - b)
    scale = np.maximum(np.abs(a), np.abs(b))
    tol = np.maximum(spec.tolerance_abs, spec.tolerance_rel * scale)
    finite_ok = both_finite & (diff <= tol)

    if spec.sentinel_values:
        sent_a = np.isin(a, spec.sentinel_values)
        sent_b = np.isin(b, spec.sentinel_values)
        # Sentinel values only agree with identical sentinel values, not nearby real values.
        finite_ok = np.where(sent_a | sent_b, a == b, finite_ok)

    return both_nan | both_pos_inf | both_neg_inf | finite_ok


def _parse_timestamp_sort_key(df: pd.DataFrame) -> pd.Series | None:
    """Return numeric sort key from start_epoch_us or parsed timestamp_str for symmetric alignment."""
    if "start_epoch_us" in df.columns:
        return df["start_epoch_us"].astype("int64")
    if "timestamp_str" in df.columns:
        parsed = pd.to_datetime(
            df["timestamp_str"].astype("string").str.strip(),
            dayfirst=True,
            format="mixed",
            errors="coerce",
        )
        if not bool(parsed.isna().all()):
            return parsed.astype("int64")
    return None


def _align_frames_by_five_tuple(left: pd.DataFrame, right: pd.DataFrame) -> pd.DataFrame:
    """Symmetrically align two frames on 5-tuple + chronological order within each bucket."""
    key_cols = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol"]
    left_w = left.copy()
    right_w = right.copy()

    left_ts = _parse_timestamp_sort_key(left_w)
    right_ts = _parse_timestamp_sort_key(right_w)
    if left_ts is not None and right_ts is not None:
        left_w["_sort_ts"] = left_ts
        right_w["_sort_ts"] = right_ts
        left_w = left_w.sort_values(key_cols + ["_sort_ts"], kind="mergesort")
        right_w = right_w.sort_values(key_cols + ["_sort_ts"], kind="mergesort")

    left_w["_seq"] = left_w.groupby(key_cols, sort=False).cumcount()
    right_w["_seq"] = right_w.groupby(key_cols, sort=False).cumcount()
    return left_w.merge(right_w, on=key_cols + ["_seq"], suffixes=("_left", "_right"))


def check_distrinet_consistency(
    b_df: pd.DataFrame,
    distrinet_df: pd.DataFrame,
    contract: FeatureContract,
    max_row_diff: float = 0.01,
    min_feature_agree: float = 0.99,
    features: list[str] | None = None,
) -> dict[str, object]:
    """Blocking technical gate verifying Extractor B matches DistriNet published CSV."""
    n_b = len(b_df)
    n_d = len(distrinet_df)
    denom = max(n_b, n_d, 1)
    row_diff_ratio = abs(n_b - n_d) / denom

    target_features = features if features is not None else [
        name for name in contract.feature_names() if name in b_df.columns and name in distrinet_df.columns
    ]
    merged = _align_frames_by_five_tuple(b_df, distrinet_df)
    spec_map = contract.by_name()

    if len(merged) == 0:
        feature_agree_rate = 0.0
        per_feature_agree = {feat: 0.0 for feat in target_features}
    else:
        all_agree = np.ones(len(merged), dtype=bool)
        per_feature_agree: dict[str, float] = {}
        for feat in target_features:
            agree = _series_agrees_within_tolerance(
                merged[f"{feat}_left"],
                merged[f"{feat}_right"],
                spec_map[feat],
            )
            per_feature_agree[feat] = float(np.mean(agree))
            all_agree &= agree
        feature_agree_rate = float(np.mean(all_agree))

    passed = (row_diff_ratio <= max_row_diff) and (feature_agree_rate >= min_feature_agree)
    return {
        "blocking": True,
        "passed": bool(passed),
        "row_count_b": n_b,
        "row_count_distrinet": n_d,
        "row_diff_ratio": float(row_diff_ratio),
        "max_row_diff_threshold": max_row_diff,
        "aligned_rows": int(len(merged)),
        "feature_agree_rate": float(feature_agree_rate),
        "min_feature_agree_threshold": min_feature_agree,
        "per_feature_agree": per_feature_agree,
    }


def report_unb_comparison(
    a_df: pd.DataFrame,
    unb_df: pd.DataFrame,
    contract: FeatureContract,
    features: list[str] | None = None,
) -> dict[str, object]:
    """Non-blocking diagnostic report comparing Extractor A (V4 base) against UNB V3 CSV."""
    n_a = len(a_df)
    n_u = len(unb_df)
    row_diff_ratio = abs(n_a - n_u) / max(n_a, n_u, 1)
    target_features = features if features is not None else [
        name for name in contract.feature_names() if name in a_df.columns and name in unb_df.columns
    ]
    merged = _align_frames_by_five_tuple(a_df, unb_df)
    spec_map = contract.by_name()

    per_feature_agree: dict[str, float] = {}
    if len(merged) == 0:
        feature_agree_rate = 0.0
    else:
        all_agree = np.ones(len(merged), dtype=bool)
        for feat in target_features:
            agree = _series_agrees_within_tolerance(
                merged[f"{feat}_left"],
                merged[f"{feat}_right"],
                spec_map[feat],
            )
            per_feature_agree[feat] = float(np.mean(agree))
            all_agree &= agree
        feature_agree_rate = float(np.mean(all_agree))

    note = (
        "Extractor A represents the CICFlowMeter V4 fork base (9d91f721); "
        "differences from published UNB V3 CSV are reported for transparency and are non-blocking."
    )
    return {
        "blocking": False,
        "row_count_a": n_a,
        "row_count_unb": n_u,
        "row_diff_ratio": float(row_diff_ratio),
        "aligned_rows": int(len(merged)),
        "feature_agree_rate": float(feature_agree_rate),
        "per_feature_agree": per_feature_agree,
        "note": note,
    }
