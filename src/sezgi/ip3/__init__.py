"""SEZGI IP3 — Feature Reliability Layer, Conformal Calibration & Error Propagation."""

from sezgi.ip3.baselines import (
    FeatureZScoreBaseline,
    IsolationForestBaseline,
    MahalanobisBaseline,
)
from sezgi.ip3.combiner import (
    EVIDENCE_FEATURE_NAMES,
    ReliabilityCombiner,
    build_evidence_matrix,
)
from sezgi.ip3.conditional import (
    ConditionalRegressorSuite,
    DegenerateConstantEstimator,
    SignedLogTransformer,
    TargetConditionalModel,
    apply_karar1_training_masks,
    build_group_kfold_splits,
    resolve_xgb_device,
    subsample_train_by_sessions,
)
from sezgi.ip3.config import (
    IP3Config,
    compute_config_hash,
    get_cross_gbdt_predictors_for,
    get_full_gbdt_predictors_for,
    load_ip3_config,
)
from sezgi.ip3.conformal import (
    ConformalSuite,
    audit_conformal_coverage,
    compute_capped_day_weights,
    compute_effective_sample_size,
    select_conformal_method_on_val_select,
)
from sezgi.ip3.dag import (
    CANONICAL_DAG_EDGES,
    FeatureDependencyDAG,
    build_feature_dependency_dag,
)
from sezgi.ip3.interfaces import (
    ConditionalEstimatorProtocol,
    ConditionalPrediction,
    ConformalCalibratorProtocol,
    ConformalMethodMeta,
    ConformalResult,
    PreparedFeatureMatrices,
    ReliabilityOutput,
    ReliabilityScorerProtocol,
    RootCauseResult,
    RuleEngineProtocol,
    RuleEvaluationResult,
    assert_no_test_split_in_t1,
    extract_schema_and_gbdt_matrices,
)
from sezgi.ip3.root_cause import (
    RootCauseAttributor,
    combine_effective_p_values,
    compute_anomaly_weights,
    compute_hit_rate_at_k,
)

__all__ = [
    "IP3Config",
    "compute_config_hash",
    "load_ip3_config",
    "get_full_gbdt_predictors_for",
    "get_cross_gbdt_predictors_for",
    "FeatureZScoreBaseline",
    "IsolationForestBaseline",
    "MahalanobisBaseline",
    "EVIDENCE_FEATURE_NAMES",
    "ReliabilityCombiner",
    "build_evidence_matrix",
    "ConditionalRegressorSuite",
    "DegenerateConstantEstimator",
    "SignedLogTransformer",
    "TargetConditionalModel",
    "apply_karar1_training_masks",
    "build_group_kfold_splits",
    "resolve_xgb_device",
    "subsample_train_by_sessions",
    "ConformalSuite",
    "audit_conformal_coverage",
    "compute_capped_day_weights",
    "compute_effective_sample_size",
    "select_conformal_method_on_val_select",
    "CANONICAL_DAG_EDGES",
    "FeatureDependencyDAG",
    "build_feature_dependency_dag",
    "RootCauseAttributor",
    "combine_effective_p_values",
    "compute_anomaly_weights",
    "compute_hit_rate_at_k",
    "RuleEvaluationResult",
    "ConditionalPrediction",
    "ConformalMethodMeta",
    "ConformalResult",
    "RootCauseResult",
    "ReliabilityOutput",
    "PreparedFeatureMatrices",
    "RuleEngineProtocol",
    "ConditionalEstimatorProtocol",
    "ConformalCalibratorProtocol",
    "ReliabilityScorerProtocol",
    "extract_schema_and_gbdt_matrices",
    "assert_no_test_split_in_t1",
]
