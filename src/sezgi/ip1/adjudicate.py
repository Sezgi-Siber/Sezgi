"""Five-way independent adjudication, needs_review gating, and S3 verified-flow counting."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from sezgi.ip1.contract import FeatureContract, FeatureSpec


@dataclass(frozen=True)
class AdjudicationOutput:
    """Outputs of independent packet-level adjudication across sampled pairs."""

    verified_errors: pd.DataFrame
    pair_verification_summary: pd.DataFrame
    feature_report: pd.DataFrame
    verified_pair_count: int
    features_needing_review: list[str]


def _values_equal(left: float, right: float, spec: FeatureSpec) -> bool:
    if np.isnan(left) and np.isnan(right):
        return True
    if np.isposinf(left) and np.isposinf(right):
        return True
    if np.isneginf(left) and np.isneginf(right):
        return True
    if not (np.isfinite(left) and np.isfinite(right)):
        return False
    if spec.sentinel_values and (left in spec.sentinel_values or right in spec.sentinel_values):
        return bool(left == right)
    diff = abs(left - right)
    tol = max(spec.tolerance_abs, spec.tolerance_rel * max(abs(left), abs(right)))
    return bool(diff <= tol)


def _error_metrics(val: float, ref: float, spec: FeatureSpec) -> tuple[float, float]:
    if not (np.isfinite(val) and np.isfinite(ref)):
        return float("nan"), float("nan")
    abs_err = abs(val - ref)
    rel_err = abs_err / (abs(ref) + spec.epsilon)
    return float(abs_err), float(rel_err)


def adjudicate_value(
    x_a: float,
    x_b: float,
    x_ref_a: float,
    x_ref_b: float,
    spec: FeatureSpec,
) -> dict[str, Any]:
    """Adjudicate a single (pair, feature) comparing each extractor against its own dpkt reference."""
    a_ok = _values_equal(float(x_a), float(x_ref_a), spec)
    b_ok = _values_equal(float(x_b), float(x_ref_b), spec)
    ab_agree = _values_equal(float(x_a), float(x_b), spec)

    if a_ok and b_ok:
        label = "both_correct"
        needs_review = False
        usable = True
    elif b_ok and not a_ok:
        label = "a_error"
        needs_review = False
        usable = True
    elif a_ok and not b_ok:
        label = "b_error"
        needs_review = False
        usable = True
    elif ab_agree:
        # Both extractors agree against reference -> likely definition mismatch or shared residual bug.
        label = "both_error_agree"
        needs_review = True
        usable = False
    else:
        label = "three_way_disagree"
        needs_review = True
        usable = False

    abs_a, rel_a = _error_metrics(float(x_a), float(x_ref_a), spec)
    abs_b, rel_b = _error_metrics(float(x_b), float(x_ref_b), spec)
    return {
        "adjudication": label,
        "a_ok": a_ok,
        "b_ok": b_ok,
        "needs_review": needs_review,
        "usable_as_error_label": usable,
        "abs_err_a": abs_a,
        "rel_err_a": rel_a,
        "abs_err_b": abs_b,
        "rel_err_b": rel_b,
    }


def run_adjudication(
    sampled_pairs: pd.DataFrame,
    df_a: pd.DataFrame,
    df_b: pd.DataFrame,
    ref_a: dict[str, dict[str, Any]],
    ref_b: dict[str, dict[str, Any]],
    contract: FeatureContract,
    verifiable_features: list[str] | None = None,
    needs_review_threshold: float = 0.05,
) -> AdjudicationOutput:
    """Run 5-way adjudication over sampled pairs and compute strict S3 verified-pair count."""
    target_features = (
        verifiable_features
        if verifiable_features is not None
        else contract.verifiable_feature_names()
    )
    spec_map = contract.by_name()
    a_indexed = df_a.set_index("flow_uid")
    b_indexed = df_b.set_index("flow_uid")

    error_rows: list[dict[str, Any]] = []
    pair_rows: list[dict[str, Any]] = []
    verified_pair_count = 0

    for pair in sampled_pairs[["pair_id", "flow_uid_a", "flow_uid_b"]].to_dict("records"):
        pid = str(pair["pair_id"])
        uid_a = str(pair["flow_uid_a"])
        uid_b = str(pair["flow_uid_b"])

        ra = ref_a.get(uid_a)
        rb = ref_b.get(uid_b)
        ra_feats = ra.get("features", {}) if ra else {}
        rb_feats = rb.get("features", {}) if rb else {}

        all_computed = all((f in ra_feats) and (f in rb_feats) for f in target_features)
        s3_verified = bool(
            ra is not None
            and rb is not None
            and ra.get("self_check_passed", False)
            and rb.get("self_check_passed", False)
            and all_computed
        )
        if s3_verified:
            verified_pair_count += 1

        a_has_error = False
        b_has_error = False
        has_needs_review = False

        for feat in target_features:
            if not s3_verified:
                continue
            spec = spec_map[feat]
            xa = float(a_indexed.loc[uid_a, feat])
            xb = float(b_indexed.loc[uid_b, feat])
            xra = float(ra_feats[feat])
            xrb = float(rb_feats[feat])

            res = adjudicate_value(xa, xb, xra, xrb, spec)
            adj = res["adjudication"]
            if adj == "a_error":
                a_has_error = True
            elif adj == "b_error":
                b_has_error = True
            if res["needs_review"]:
                has_needs_review = True

            error_rows.append(
                {
                    "pair_id": pid,
                    "feature": feat,
                    "extractor": "extractor_a",
                    "x": xa,
                    "x_ref": xra,
                    "abs_err": res["abs_err_a"],
                    "rel_err": res["rel_err_a"],
                    "adjudication": adj,
                    "is_error": bool(adj == "a_error"),
                    "needs_review": bool(res["needs_review"]),
                    "usable_as_error_label": bool(res["usable_as_error_label"]),
                }
            )
            error_rows.append(
                {
                    "pair_id": pid,
                    "feature": feat,
                    "extractor": "extractor_b",
                    "x": xb,
                    "x_ref": xrb,
                    "abs_err": res["abs_err_b"],
                    "rel_err": res["rel_err_b"],
                    "adjudication": adj,
                    "is_error": bool(adj == "b_error"),
                    "needs_review": bool(res["needs_review"]),
                    "usable_as_error_label": bool(res["usable_as_error_label"]),
                }
            )

        pair_rows.append(
            {
                "pair_id": pid,
                "s3_verified": s3_verified,
                "a_has_error": a_has_error,
                "b_has_error": b_has_error,
                "has_needs_review": has_needs_review,
                "boundary_ok_a": bool(ra.get("boundary_ok", False)) if ra else False,
                "boundary_violation_type_a": ra.get("boundary_violation_type") if ra else "missing_ref",
                "boundary_ok_b": bool(rb.get("boundary_ok", False)) if rb else False,
                "boundary_violation_type_b": rb.get("boundary_violation_type") if rb else "missing_ref",
            }
        )

    verified_errors = pd.DataFrame(
        error_rows,
        columns=[
            "pair_id",
            "feature",
            "extractor",
            "x",
            "x_ref",
            "abs_err",
            "rel_err",
            "adjudication",
            "is_error",
            "needs_review",
            "usable_as_error_label",
        ],
    )
    pair_summary = pd.DataFrame(
        pair_rows,
        columns=[
            "pair_id",
            "s3_verified",
            "a_has_error",
            "b_has_error",
            "has_needs_review",
            "boundary_ok_a",
            "boundary_violation_type_a",
            "boundary_ok_b",
            "boundary_violation_type_b",
        ],
    )

    # Summarize per feature using extractor_a view (1 row per S3-verified pair & feature).
    feat_rows: list[dict[str, Any]] = []
    features_needing_review: list[str] = []
    per_pair_view = verified_errors[verified_errors["extractor"] == "extractor_a"]
    for feat in target_features:
        sub = per_pair_view[per_pair_view["feature"] == feat]
        n = len(sub)
        if n == 0:
            review_rate = 0.0
            counts = {}
        else:
            counts = sub["adjudication"].value_counts().to_dict()
            review_rate = float(sub["needs_review"].mean())
        exceeds = review_rate > needs_review_threshold
        if exceeds:
            features_needing_review.append(feat)
        feat_rows.append(
            {
                "feature": feat,
                "group": spec_map[feat].group,
                "n_verified_pairs": int(n),
                "both_correct": int(counts.get("both_correct", 0)),
                "a_error": int(counts.get("a_error", 0)),
                "b_error": int(counts.get("b_error", 0)),
                "both_error_agree": int(counts.get("both_error_agree", 0)),
                "three_way_disagree": int(counts.get("three_way_disagree", 0)),
                "needs_review_rate": review_rate,
                "exceeds_review_threshold": exceeds,
            }
        )

    feature_report = pd.DataFrame(feat_rows)
    return AdjudicationOutput(
        verified_errors=verified_errors,
        pair_verification_summary=pair_summary,
        feature_report=feature_report,
        verified_pair_count=verified_pair_count,
        features_needing_review=features_needing_review,
    )
