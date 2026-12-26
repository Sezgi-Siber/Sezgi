"""SOLID Protocol contracts, validated immutable result dataclasses, and anti-leakage guards for IP3."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Protocol, runtime_checkable

import numpy as np
import pandas as pd

from sezgi.ip2.features import FORBIDDEN_MODEL_COLUMNS, assert_no_forbidden_columns
from sezgi.ip3.config import IP3Config


def _assert_unit_interval(arr: np.ndarray, name: str) -> None:
    if not np.all(np.isfinite(arr)):
        raise ValueError(f"{name} must contain only finite values.")
    if arr.size > 0 and (float(np.min(arr)) < 0.0 or float(np.max(arr)) > 1.0):
        raise ValueError(
            f"{name} values must lie in [0, 1], got [{float(np.min(arr))}, {float(np.max(arr))}]"
        )


@dataclass(frozen=True)
class PreparedFeatureMatrices:
    """Cleanly separated runtime views keeping URG in schema/R10 while excluding URG & non_verifiable from GBDT."""

    schema_df: pd.DataFrame
    gbdt_df: pd.DataFrame
    urg_df: pd.DataFrame
    non_verifiable_present: tuple[str, ...]


@dataclass(frozen=True)
class RuleEvaluationResult:
    """Output contract of the 48-rule consistency engine (Task 2 — Ömer -> Pipeline/DAG/Combiner)."""

    violations: np.ndarray
    rule_ids: tuple[str, ...]
    feature_names: tuple[str, ...]
    feature_suspicion: np.ndarray
    feature_violation_count: np.ndarray
    r33_enabled: bool
    rules_sha256: str

    def __post_init__(self) -> None:
        if self.violations.ndim != 2:
            raise ValueError(f"violations must be 2D (N, R), got shape {self.violations.shape}")
        n_rows, n_rules = self.violations.shape
        if n_rules != len(self.rule_ids):
            raise ValueError(
                f"violations column count ({n_rules}) != len(rule_ids) ({len(self.rule_ids)})"
            )
        if len(set(self.rule_ids)) != len(self.rule_ids):
            raise ValueError("rule_ids must contain unique rule identifiers.")
        if self.feature_suspicion.shape != (n_rows, len(self.feature_names)):
            raise ValueError(
                f"feature_suspicion shape {self.feature_suspicion.shape} != ({n_rows}, {len(self.feature_names)})"
            )
        if self.feature_violation_count.shape != (n_rows, len(self.feature_names)):
            raise ValueError(
                f"feature_violation_count shape {self.feature_violation_count.shape} != "
                f"({n_rows}, {len(self.feature_names)})"
            )
        _assert_unit_interval(self.violations, "violations")
        _assert_unit_interval(self.feature_suspicion, "feature_suspicion")
        if self.feature_violation_count.size > 0 and int(np.min(self.feature_violation_count)) < 0:
            raise ValueError("feature_violation_count must be non-negative.")


@dataclass(frozen=True)
class ConditionalPrediction:
    """Output contract of the 63 full-(x_-j) + 27 Clique-T cross-group OOF conditional predictors."""

    feature_names_66: tuple[str, ...]
    clique_t_names_27: tuple[str, ...]
    g_hat_full_transformed: np.ndarray
    sigma_hat_full_transformed: np.ndarray
    s_full: np.ndarray
    g_hat_full_orig: np.ndarray
    sigma_hat_full_orig: np.ndarray
    g_hat_cross_transformed: np.ndarray
    sigma_hat_cross_transformed: np.ndarray
    s_cross: np.ndarray

    def __post_init__(self) -> None:
        if self.s_full.ndim != 2 or self.s_full.shape[1] != len(self.feature_names_66):
            raise ValueError(
                f"s_full shape {self.s_full.shape} incompatible with {len(self.feature_names_66)} features."
            )
        n_rows = self.s_full.shape[0]
        if self.s_cross.shape != (n_rows, len(self.clique_t_names_27)):
            raise ValueError(
                f"s_cross shape {self.s_cross.shape} != ({n_rows}, {len(self.clique_t_names_27)})"
            )


@dataclass(frozen=True)
class ConformalMethodMeta:
    """Explicit theoretical classification preventing C2 from being mislabeled as guaranteed conformal (D-IP3-3)."""

    method_id: str
    theoretical_status: str
    is_theoretically_guaranteed: bool
    w_cap: float | None = None

    def __post_init__(self) -> None:
        if self.method_id not in {"C0", "C1", "C2"}:
            raise ValueError(f"Unknown conformal method_id '{self.method_id}'. Expected C0, C1, or C2.")
        if self.method_id == "C2" and (
            self.is_theoretically_guaranteed or self.theoretical_status != "exploratory_heuristic"
        ):
            raise ValueError(
                "D-IP3-3 violation: C2 is an exploratory heuristic and must have "
                "theoretical_status='exploratory_heuristic' and is_theoretically_guaranteed=False."
            )


@dataclass(frozen=True)
class ConformalResult:
    """Output contract of conformal scoring (p-values + IP4 counterfactual repair intervals)."""

    method_meta: ConformalMethodMeta
    p_values_full: np.ndarray
    p_values_cross: np.ndarray
    conformal_intervals_95: np.ndarray

    def __post_init__(self) -> None:
        _assert_unit_interval(self.p_values_full, "p_values_full")
        _assert_unit_interval(self.p_values_cross, "p_values_cross")
        n_rows, n_feat = self.p_values_full.shape
        if self.conformal_intervals_95.shape != (n_rows, n_feat, 2):
            raise ValueError(
                f"conformal_intervals_95 shape {self.conformal_intervals_95.shape} != ({n_rows}, {n_feat}, 2)"
            )


@dataclass(frozen=True)
class RootCauseResult:
    """Output contract of DAG error propagation and weighted Greedy Set Cover attribution."""

    dag_root_score: np.ndarray
    dag_desc_anom_frac: np.ndarray
    dag_parent_anom_max: np.ndarray
    top3_features: list[tuple[str, str, str]]
    top3_groups: list[tuple[str, str, str]]

    def __post_init__(self) -> None:
        if self.dag_root_score.ndim != 2:
            raise ValueError(f"dag_root_score must be 2D, got {self.dag_root_score.shape}")
        n_rows = self.dag_root_score.shape[0]
        if len(self.top3_features) != n_rows or len(self.top3_groups) != n_rows:
            raise ValueError("top3_features and top3_groups lengths must match N rows.")


@dataclass(frozen=True)
class ReliabilityOutput:
    """Frozen IP3 -> IP4 interface contract (r_j, U, p_j, repair intervals [L_j, U_j], Top-3, non_verifiable)."""

    feature_names_66: tuple[str, ...]
    r_matrix: np.ndarray
    u_score: np.ndarray
    p_values_full: np.ndarray
    p_values_cross: np.ndarray
    g_hat: np.ndarray
    sigma_hat: np.ndarray
    conformal_intervals_95: np.ndarray
    root_cause_top3_features: list[tuple[str, str, str]]
    root_cause_top3_groups: list[tuple[str, str, str]]
    non_verifiable_features: tuple[str, ...]
    provenance: dict[str, Any]

    def __post_init__(self) -> None:
        if self.r_matrix.ndim != 2 or self.r_matrix.shape[1] != len(self.feature_names_66):
            raise ValueError(
                f"r_matrix shape {self.r_matrix.shape} incompatible with {len(self.feature_names_66)} features."
            )
        n_rows, n_feat = self.r_matrix.shape
        _assert_unit_interval(self.r_matrix, "r_matrix")
        _assert_unit_interval(self.u_score, "u_score")
        if self.u_score.shape != (n_rows,):
            raise ValueError(f"u_score shape {self.u_score.shape} != ({n_rows},)")
        if self.conformal_intervals_95.shape != (n_rows, n_feat, 2):
            raise ValueError(
                f"conformal_intervals_95 shape {self.conformal_intervals_95.shape} != ({n_rows}, {n_feat}, 2)"
            )
        if len(self.non_verifiable_features) != 10:
            raise ValueError(
                f"Expected 10 preserved non_verifiable_features, got {len(self.non_verifiable_features)}"
            )


@runtime_checkable
class RuleEngineProtocol(Protocol):
    """Interface contract for the 48-rule consistency engine (Task 2 — Ömer)."""

    @property
    def rule_ids(self) -> tuple[str, ...]:
        ...

    @property
    def enable_r33(self) -> bool:
        ...

    @property
    def rules_sha256(self) -> str:
        ...

    def evaluate(
        self, df: pd.DataFrame, *, enable_r33: bool | None = None
    ) -> RuleEvaluationResult:
        ...


@runtime_checkable
class ConditionalEstimatorProtocol(Protocol):
    """Interface contract for the 63 full + 27 Clique-T OOF conditional predictors (Task 4)."""

    def predict(self, df: pd.DataFrame) -> ConditionalPrediction:
        ...


@runtime_checkable
class ConformalCalibratorProtocol(Protocol):
    """Interface contract for C0/C1/C2 conformal scoring (Task 5 — label-free & day-free at inference)."""

    def score(
        self,
        s_full: np.ndarray,
        s_cross: np.ndarray,
        protocol: np.ndarray,
        *,
        method: str = "C0",
        w_cap: float | None = None,
    ) -> ConformalResult:
        ...


@runtime_checkable
class ReliabilityScorerProtocol(Protocol):
    """End-to-end label-free IP3 scoring interface consumed by IP4 and IP5."""

    def score_batch(
        self,
        df: pd.DataFrame,
        *,
        enable_r33: bool | None = None,
        conformal_method: str | None = None,
        w_cap: float | None = None,
    ) -> ReliabilityOutput:
        ...


def extract_schema_and_gbdt_matrices(
    df: pd.DataFrame,
    cfg: IP3Config,
    *,
    allow_extra_metadata: bool = False,
) -> PreparedFeatureMatrices:
    """Validate runtime flow DataFrame and split into 67-col schema, 64-col URG-free GBDT, and 3-col URG views.

    By default (`allow_extra_metadata=False`), fails closed if ANY forbidden identifier, timestamp,
    mask, or label column is present in `df`.
    """
    if not allow_extra_metadata:
        forbidden_found = sorted(c for c in df.columns if c in FORBIDDEN_MODEL_COLUMNS)
        if forbidden_found:
            raise ValueError(
                f"Forbidden metadata/mask/label column(s) passed to IP3 runtime input: {forbidden_found}"
            )

    missing_schema = [c for c in cfg.schema_universe_67 if c not in df.columns]
    if missing_schema:
        raise ValueError(f"Missing required IP3 schema column(s): {missing_schema}")

    assert_no_forbidden_columns(cfg.schema_universe_67)
    assert_no_forbidden_columns(cfg.gbdt_universe_64)

    schema_df = df.loc[:, list(cfg.schema_universe_67)].copy()
    gbdt_df = df.loc[:, list(cfg.gbdt_universe_64)].copy()
    urg_df = df.loc[:, list(cfg.constant_zero_urg_3)].copy()
    non_ver_present = tuple(c for c in cfg.non_verifiable_10 if c in df.columns)

    # Structural invariant: URG & non_verifiable must never enter the GBDT matrix
    if not set(cfg.constant_zero_urg_3).isdisjoint(gbdt_df.columns):
        raise ValueError("URG feature leaked into GBDT input matrix.")
    if not set(cfg.non_verifiable_10).isdisjoint(gbdt_df.columns):
        raise ValueError("Non-verifiable feature leaked into GBDT input matrix.")

    return PreparedFeatureMatrices(
        schema_df=schema_df,
        gbdt_df=gbdt_df,
        urg_df=urg_df,
        non_verifiable_present=non_ver_present,
    )


def assert_no_test_split_in_t1(splits: Iterable[str]) -> None:
    """Fail-closed guard ensuring T1 pilot workflows never evaluate or ingest 'test' split rows."""
    seen = {str(s).strip().lower() for s in splits}
    if "test" in seen:
        raise ValueError(
            "Test split ('test') is strictly forbidden during T1 development/pilot "
            "(D-IP3-6: freeze T1 artifacts before one-shot T2 evaluation)."
        )
