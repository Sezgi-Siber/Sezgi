"""Versioned model bundle serialization contract for IP3 and IP4."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from sezgi.ip2.models.calibrate import CalibratorWrapper
from sezgi.ip2.models.preprocess import FlowPreprocessor


@dataclass
class ModelBundle:
    """Self-contained versioned model package consumed by IP2 evaluation, IP3, and IP4."""

    model_name: str
    task: str
    feature_set: str
    class_names: tuple[str, ...]
    preprocessor: FlowPreprocessor
    model: Any
    calibrator: CalibratorWrapper
    decision_threshold: float
    manifest: dict[str, Any]

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        X = self.preprocessor.transform(df)
        raw_p = self.model.predict_proba(X)
        return self.calibrator.transform_proba(raw_p)

    def predict(self, df: pd.DataFrame) -> np.ndarray:
        probs = self.predict_proba(df)
        if self.task == "binary":
            return (probs[:, 1] >= self.decision_threshold).astype(int)
        return np.argmax(probs, axis=1).astype(int)


def save_model_bundle(bundle: ModelBundle, bundle_dir: Path) -> Path:
    """Persist preprocessor, model (UBJ for XGBoost, joblib for LR/RF), calibrator, and JSON manifest."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle.preprocessor, bundle_dir / "preprocessor.joblib", compress=3)
    joblib.dump(bundle.calibrator, bundle_dir / "calibrator.joblib", compress=3)

    if isinstance(bundle.model, XGBClassifier):
        model_file = "model.ubj"
        bundle.model.save_model(str(bundle_dir / model_file))
    else:
        model_file = "model.joblib"
        joblib.dump(bundle.model, bundle_dir / model_file, compress=3)

    manifest = dict(bundle.manifest)
    manifest["model_file"] = model_file
    manifest["decision_threshold"] = float(bundle.decision_threshold)
    manifest["class_names"] = list(bundle.class_names)
    (bundle_dir / "bundle_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return bundle_dir


def load_model_bundle(bundle_dir: Path) -> ModelBundle:
    """Reload a persisted ModelBundle and verify all required contract files exist."""
    manifest_path = bundle_dir / "bundle_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Bundle manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    preprocessor: FlowPreprocessor = joblib.load(bundle_dir / "preprocessor.joblib")
    calibrator: CalibratorWrapper = joblib.load(bundle_dir / "calibrator.joblib")
    model_file = str(manifest["model_file"])

    if model_file.endswith(".ubj"):
        model = XGBClassifier()
        model.load_model(str(bundle_dir / model_file))
    else:
        model = joblib.load(bundle_dir / model_file)

    return ModelBundle(
        model_name=str(manifest["model_name"]),
        task=str(manifest["task"]),
        feature_set=str(manifest["feature_set"]),
        class_names=tuple(manifest["class_names"]),
        preprocessor=preprocessor,
        model=model,
        calibrator=calibrator,
        decision_threshold=float(manifest["decision_threshold"]),
        manifest=manifest,
    )
