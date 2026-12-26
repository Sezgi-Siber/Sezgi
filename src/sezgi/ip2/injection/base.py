"""Abstract base types and specifications for controlled error injection (E1, E3, E4, E5)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

OBSERVATIONAL_ONLY_TYPES: frozenset[str] = frozenset({"E2", "E6"})
INJECTABLE_TYPES: frozenset[str] = frozenset({"E1", "E3", "E4", "E5"})
VALID_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high"})
VALID_MODES: frozenset[str] = frozenset({"raw", "physically_consistent"})
VALID_ARITIES: frozenset[str] = frozenset({"single", "multi"})


@dataclass(frozen=True)
class InjectionSpec:
    """Immutable deterministic specification for a single controlled error injection scenario."""

    error_type: str
    rate: float
    severity: str
    mode: str
    arity: str
    seed: int
    scenario_id: str = ""

    def __post_init__(self) -> None:
        if self.error_type in OBSERVATIONAL_ONLY_TYPES:
            raise ValueError(
                f"Observational-only error type '{self.error_type}' cannot be synthetically injected (2209-A Section 2.4)."
            )
        if self.error_type not in INJECTABLE_TYPES:
            raise ValueError(f"Unknown error_type '{self.error_type}'. Expected one of {sorted(INJECTABLE_TYPES)}.")
        if not (0.0 < self.rate <= 1.0):
            raise ValueError(f"Injection rate must be in (0, 1], got {self.rate}")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Unknown severity '{self.severity}'. Expected one of {sorted(VALID_SEVERITIES)}.")
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unknown mode '{self.mode}'. Expected one of {sorted(VALID_MODES)}.")
        if self.arity not in VALID_ARITIES:
            raise ValueError(f"Unknown arity '{self.arity}'. Expected one of {sorted(VALID_ARITIES)}.")
        if not self.scenario_id:
            rate_tag = f"{int(round(self.rate * 100)):02d}"
            object.__setattr__(
                self,
                "scenario_id",
                f"{self.error_type}_r{rate_tag}_{self.severity}_{self.mode}_{self.arity}_s{self.seed}",
            )


@dataclass
class InjectionResult:
    """Deterministic output contract for a single injection scenario (D-IP2-5 & IP3/IP4 contract)."""

    spec: InjectionSpec
    corrupted_df: pd.DataFrame
    is_injected_row: np.ndarray
    target_count: int
    realized_count: int
    target_rate: float
    realized_rate: float
    eligible_pool_size: int
    eligible_pool_insufficient: bool
    affected_flow_ids: list[str]
    root_cause_features: list[str]
    propagated_features: list[str]
    unrecomputable_features: list[str] = field(default_factory=list)
    injected_feature_columns: list[str] = field(default_factory=list)
    natural_b_error_row_count: int = 0
    needs_review_row_count: int = 0


class BaseInjectionOperator(ABC):
    """Strategy interface implemented by E1, E3, E4, and E5 injection operators."""

    error_type: str

    @abstractmethod
    def target_root_features(self, df: pd.DataFrame, severity: str, arity: str) -> list[str]:
        """Return root-cause columns that this operator will mutate for (severity, arity)."""

    @abstractmethod
    def non_noop_mask(self, df: pd.DataFrame, severity: str, arity: str) -> np.ndarray:
        """Boolean mask of rows where applying this operator will genuinely alter at least one root feature."""

    @abstractmethod
    def apply(
        self,
        df: pd.DataFrame,
        row_mask: np.ndarray,
        severity: str,
        arity: str,
        rng: np.random.Generator,
    ) -> tuple[pd.DataFrame, list[str]]:
        """Mutate df[row_mask] in-place copy and return (mutated_df, root_cause_features)."""
