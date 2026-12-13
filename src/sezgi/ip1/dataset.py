"""B-centric downstream dataset assembly separating verified clean and unverified records."""

from __future__ import annotations

import pandas as pd


def _classify_verification_status(row: pd.Series) -> str:
    if not bool(row["s3_verified"]):
        return "unverified"
    # Check confirmed B errors before needs_review so genuine B errors are never masked
    # by unrelated features sharing residual A/B bugs.
    if bool(row["b_has_error"]) or not bool(row["boundary_ok_b"]):
        return "verified_b_error"
    if bool(row["has_needs_review"]):
        return "verified_needs_review"
    return "verified_clean"


def assemble_b_centric_dataset(
    df_b: pd.DataFrame,
    df_a: pd.DataFrame,
    matched_pairs: pd.DataFrame,
    pair_flags: pd.DataFrame,
    manifest_df: pd.DataFrame,
    sampled_pairs: pd.DataFrame,
    pair_verification_summary: pd.DataFrame,
    unmatched_a: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Assemble B-centric dataset, matched-A linked table, and unmatched-A E2 table for IP2/IP3.

    Strictly distinguishes verified clean reference rows ('verified_clean') from
    'verified_b_error', 'verified_needs_review', and 'unverified' B records.
    """
    b_manifest = manifest_df[manifest_df["extractor"] == "extractor_b"][
        ["flow_uid", "group_id", "split"]
    ]
    pair_link_cols = ["pair_id", "flow_uid_a", "flow_uid_b", "direction_flip"]
    pair_links = matched_pairs[pair_link_cols] if len(matched_pairs) else pd.DataFrame(columns=pair_link_cols)

    sample_cols = ["pair_id", "sample_kind"]
    sample_view = sampled_pairs[sample_cols] if len(sampled_pairs) else pd.DataFrame(columns=sample_cols)

    verif_cols = [
        "pair_id",
        "s3_verified",
        "a_has_error",
        "b_has_error",
        "has_needs_review",
        "boundary_ok_b",
        "boundary_violation_type_b",
    ]
    verif_view = (
        pair_verification_summary[[c for c in verif_cols if c in pair_verification_summary.columns]]
        if len(pair_verification_summary)
        else pd.DataFrame(columns=verif_cols)
    )

    b_ds = (
        df_b.merge(b_manifest, on="flow_uid", how="left")
        .merge(pair_links, left_on="flow_uid", right_on="flow_uid_b", how="left")
        .drop(columns=["flow_uid_b"], errors="ignore")
        .merge(pair_flags, on="pair_id", how="left")
        .merge(sample_view, on="pair_id", how="left")
        .merge(verif_view, on="pair_id", how="left")
    )

    b_ds["sample_kind"] = b_ds["sample_kind"].fillna("not_sampled").astype("string")
    for bool_col, default_val in [
        ("s3_verified", False),
        ("a_has_error", False),
        ("b_has_error", False),
        ("has_needs_review", False),
        ("boundary_ok_b", False),
    ]:
        if bool_col not in b_ds.columns:
            b_ds[bool_col] = default_val
        else:
            b_ds[bool_col] = b_ds[bool_col].astype("boolean").fillna(default_val).astype(bool)

    if "boundary_violation_type_b" not in b_ds.columns:
        b_ds["boundary_violation_type_b"] = pd.Series([None] * len(b_ds), dtype="object")

    b_ds["verification_status"] = (
        b_ds.apply(_classify_verification_status, axis=1).astype("string")
    )

    # Linked matched-A table keyed by pair_id and flow_uid_b for IP2/IP3 paired inspection.
    matched_a_linked = pair_links.merge(
        df_a, left_on="flow_uid_a", right_on="flow_uid", how="inner"
    ).drop(columns=["flow_uid"], errors="ignore")

    # Separate unmatched-A table for E2 flow-boundary analysis, linked to split/group manifest.
    a_manifest = manifest_df[manifest_df["extractor"] == "extractor_a"][
        ["flow_uid", "group_id", "split"]
    ]
    unmatched_a_e2 = unmatched_a.merge(a_manifest, on="flow_uid", how="left")

    return b_ds, matched_a_linked, unmatched_a_e2
