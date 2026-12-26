# İP2 Controlled Error Injection & Reference Models Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task **ONLY AFTER** the team/advisor approves `docs/design/ip2_design.md` and this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the reproducible E1/E3/E4/E5 controlled error injection library (with E2/E6 observational-only reporting) and train/calibrate/bundle the leakage-free Logistic Regression, Random Forest, and XGBoost reference models across 5 seeds and port ablations on the IP1 weekly dataset.

**Architecture:** Modular Python package `src/sezgi/ip2/` split by responsibility: contract-driven label mapping (`labels.py`), session-preserving validation partitioning & Karar 1 feature reliability masks (`splits.py`, `features.py`), strategy-pattern injection operators + deterministic physical propagation (`injection/`), leakage-free training/calibration/versioned bundles (`models/`), and CLI experiment orchestration (`experiments.py`, `cli.py`).

**Tech Stack:** Python 3.11 (`sezgi` Conda env), `pandas`, `numpy`, `pyarrow`, `pyyaml`, `scikit-learn`, `xgboost`, `scipy`, `joblib`, `pytest`.

**Spec:** `docs/design/ip2_design.md` and `contracts/label_contract.yaml` (binding reference: `2209/2209A_SON_YUKLENECEK.pdf`).

## Global Constraints

- Do NOT modify any IP1 outputs (`data/processed/weekly/*`, `data/splits/weekly_split_manifest.csv.gz`, `contracts/feature_contract.yaml`, `reports/ip1/*`).
- Fixed 5 seeds: `[42, 123, 2026, 3407, 7777]`; seeds NEVER alter data splits.
- Primary label policy `P1` (`Attempted -> Benign`); `P2` and `P3` implemented and unit-tested but NOT trained in main runs.
- `fail_on_unmapped: true`: unrecognized raw labels MUST raise `ValueError`.
- Attack class labels and feature error labels are strictly separate; injection NEVER alters attack labels.
- `val` split partitioned chronologically by `weekly_group_id` into disjoint `val_select` (50%) and `val_calib` (50%); `test` is NEVER used for tuning, thresholding, or calibration.
- Preprocessing (`±inf -> NaN`, median imputation, scaling, protocol encoding) fit strictly on `train`.
- Class weights only (`balanced` / `scale_pos_weight` / inverse-frequency `sample_weight`); NO SMOTE in main experiments.
- `Heartbleed` (`test_support=0`) explicitly flagged; report both `macro_f1_supported` (8 classes) and `macro_f1_all9` (9 classes).
- Karar 1: `needs_review` and `b_error` never treated as clean reference; verification masks NEVER used as model inputs; `567` `verified_clean` flows evaluated separately as high-confidence control subset.
- Atomic Git commits per file by `Mustafa-Aydin69 <mustafamulti12@gmail.com>` with zero `Co-Authored-By:` lines.

## Review Focus

- Unrecognized/typo raw label string in input DataFrame → `apply_label_contract` raises `ValueError` immediately (no silent `Benign` fallback).
- Zero-duration flow (`flow_duration == 0`) or negative duration (`flow_duration < 0`) during `physically_consistent` E1/E3/E4/E5 propagation → produces deterministic IEEE-754 `inf`/`NaN` without crashing or mutating unrelated rows.
- Attempting to inject `E2` or `E6` synthetically → raises `ValueError("Observational-only error type")` before touching data.
- Passing any forbidden column (`src_ip`, `dst_ip`, `timestamp_str`, `verification_status`, `b_has_error`, `is_injected_row`) into feature allowlist or preprocessor → raises `ValueError`.
- Multiclass evaluation when a training class (`Heartbleed`) has `0` test samples → `compute_multiclass_metrics` succeeds without warnings, flags `Heartbleed` with `zero_test_support=True`, and returns distinct `macro_f1_supported` and `macro_f1_all9`.

---

### Task 1: Dependencies & IP2 Configuration

**Files:**
- Modify: `environment.yml` (add `scikit-learn`, `xgboost`, `scipy`, `matplotlib`, `joblib`)
- Create: `configs/ip2.yaml`
- Create: `src/sezgi/ip2/__init__.py`
- Create: `src/sezgi/ip2/config.py`
- Test: `tests/ip2/test_config.py`

**Interfaces:**
- Consumes: `configs/ip2.yaml`
- Produces: `IP2Config` dataclass and `load_ip2_config(path: Path) -> IP2Config` with fields `seeds: list[int]`, `injection_rates: list[float]`, `severities: list[str]`, `modes: list[str]`, `arities: list[str]`, `label_policy: str`, `feature_sets: list[str]`, `paths: dict[str, Path]`.

- [ ] **Step 1: Install IP2 Python packages into `sezgi` Conda env (after approval)**
  Run: `conda install -n sezgi -y scikit-learn xgboost scipy matplotlib joblib`
  Expected: `python -X utf8 -c "import sklearn, xgboost, scipy, joblib; print('OK')"` prints `OK`.

- [ ] **Step 2: Write failing config tests in `tests/ip2/test_config.py`**
```python
def test_load_ip2_config_pins_seeds_and_grid():
    cfg = load_ip2_config(Path("configs/ip2.yaml"))
    assert cfg.seeds == [42, 123, 2026, 3407, 7777]
    assert cfg.injection_rates == [0.01, 0.05, 0.10, 0.20]
    assert cfg.severities == ["low", "medium", "high"]
    assert cfg.modes == ["raw", "physically_consistent"]
    assert cfg.label_policy == "P1"
```

- [ ] **Step 3: Run test to verify it fails**
  Run: `pytest tests/ip2/test_config.py -v`
  Expected: FAIL (`ModuleNotFoundError: No module named 'sezgi.ip2'`).

- [ ] **Step 4: Create `configs/ip2.yaml`, `src/sezgi/ip2/__init__.py`, and `src/sezgi/ip2/config.py`**
  Implement `IP2Config` and `load_ip2_config(path: Path) -> IP2Config` validating exact required fields and non-empty grids.

- [ ] **Step 5: Run tests and commit each file atomically**
  Run: `pytest tests/ip2/test_config.py -v`
  Expected: PASS. Commit `environment.yml`, `configs/ip2.yaml`, `src/sezgi/ip2/__init__.py`, `src/sezgi/ip2/config.py`, `tests/ip2/test_config.py` individually.

---

### Task 2: Explicit Label Contract Loader & P1/P2/P3 Mapper

**Files:**
- Create: `src/sezgi/ip2/labels.py`
- Test: `tests/ip2/test_labels.py`

**Interfaces:**
- Consumes: `contracts/label_contract.yaml`
- Produces:
  - `LabelContract` dataclass + `load_label_contract(path: Path) -> LabelContract`
  - `apply_label_contract(df: pd.DataFrame, contract: LabelContract, policy: str = "P1", raw_col: str = "label_multiclass") -> pd.DataFrame` returning DataFrame with preserved `label_original`, `attack_family`, `is_attempted`, `label_binary`, `label_multiclass` (and `policy_excluded` / dropped rows under `P3`).

- [ ] **Step 1: Write failing tests in `tests/ip2/test_labels.py`**
```python
def test_all_25_raw_labels_map_explicitly_under_p1_p2_p3(): ...
def test_unmapped_label_raises_value_error(): ...
def test_attempted_maps_to_benign_under_p1_and_preserves_attack_family(): ...
def test_attempted_maps_to_family_under_p2_and_excludes_under_p3(): ...
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `pytest tests/ip2/test_labels.py -v`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/sezgi/ip2/labels.py`**
  Strict lookup against `contract.raw_label_mappings`; raise `ValueError` listing unknown labels if any unmapped value exists; never mutate `label_original` or `attack_family`.

- [ ] **Step 4: Run test to verify it passes and commit atomically**
  Run: `pytest tests/ip2/test_labels.py -v`
  Expected: PASS.

---

### Task 3: Feature Allowlist, Leakage Guard, Validation Partition & Karar 1 Reliability Masks

**Files:**
- Create: `src/sezgi/ip2/features.py`
- Create: `src/sezgi/ip2/splits.py`
- Test: `tests/ip2/test_splits_and_features.py`

**Interfaces:**
- Consumes: `contracts/feature_contract.yaml`, `data/processed/weekly/weekly_b_centric_dataset.parquet`, `data/processed/weekly/weekly_verified_errors.parquet`
- Produces:
  - `get_feature_allowlist(contract_path: Path, feature_set: str) -> list[str]` (`"without_ports"` = 77 cols, `"with_ports"` = 79 cols)
  - `assert_no_forbidden_columns(columns: Iterable[str]) -> None`
  - `partition_val_split(val_df: pd.DataFrame, group_col: str = "weekly_group_id", time_col: str = "start_epoch_us", select_ratio: float = 0.5) -> pd.DataFrame` returning `weekly_pair_id`, `weekly_group_id`, `val_subsplit` (`val_select` | `val_calib`) with zero group overlap
  - `build_feature_reliability_masks(dataset_df: pd.DataFrame, verified_errors_df: pd.DataFrame, contract_path: Path) -> FeatureReliabilityMasks` separating `clean_verified`, `natural_b_error`, `needs_review`, `unverified`, `non_verifiable` and producing per-split availability counts.

- [ ] **Step 1: Write failing tests in `tests/ip2/test_splits_and_features.py`**
```python
def test_without_ports_and_with_ports_allowlist_counts(): ...
def test_forbidden_columns_raise_value_error(): ...
def test_partition_val_split_is_group_disjoint_and_chronological(): ...
def test_reliability_masks_exclude_needs_review_and_b_error_from_clean(): ...
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `pytest tests/ip2/test_splits_and_features.py -v`
  Expected: FAIL.

- [ ] **Step 3: Implement `src/sezgi/ip2/features.py` and `src/sezgi/ip2/splits.py`**
  Enforce explicit forbidden set (IDs, IPs, timestamps, verification masks, error masks, labels); chronological group-level 50/50 split of `val` per day; exact Karar 1 cell classification rules.

- [ ] **Step 4: Run test to verify it passes and commit atomically**
  Run: `pytest tests/ip2/test_splits_and_features.py -v`
  Expected: PASS.

---

### Task 4: Dependency Propagation Graph & Controlled Error Injection Library (`E1, E3, E4, E5`)

**Files:**
- Create: `src/sezgi/ip2/injection/__init__.py`
- Create: `src/sezgi/ip2/injection/base.py`
- Create: `src/sezgi/ip2/injection/propagation.py`
- Create: `src/sezgi/ip2/injection/operators.py`
- Create: `src/sezgi/ip2/injection/engine.py`
- Test: `tests/ip2/test_injection.py`

**Interfaces:**
- Consumes: `contracts/feature_contract.yaml`, `FeatureReliabilityMasks` (Task 3)
- Produces:
  - `InjectionSpec` dataclass (`error_type`, `rate`, `severity`, `mode`, `arity`, `seed`, `scenario_id`)
  - `InjectionResult` dataclass (`corrupted_df`, `is_injected_row`, `root_cause_features`, `propagated_features`, `injected_feature_mask`, `natural_b_error_mask`, `needs_review_mask`, `spec`)
  - `BaseInjectionOperator(ABC)` + concrete `E1DirectionSwapOperator`, `E3NumericalArtifactOperator`, `E4UnitScaleOperator`, `E5SchemaMappingOperator`
  - `propagate_physical_dependencies(df: pd.DataFrame, mutated_cols: set[str], row_mask: np.ndarray) -> tuple[pd.DataFrame, list[str]]`
  - `run_injection(df: pd.DataFrame, spec: InjectionSpec, reliability_masks: FeatureReliabilityMasks | None = None) -> InjectionResult`

- [ ] **Step 1: Write failing tests in `tests/ip2/test_injection.py`**
```python
def test_e2_and_e6_raise_observational_only_error(): ...
def test_injection_is_deterministic_for_same_seed_and_scenario(): ...
def test_injection_never_modifies_attack_labels(): ...
def test_injection_rates_match_target_within_one_row(): ...
def test_e1_raw_vs_physically_consistent_recomputes_down_up_and_pkt_rates(): ...
def test_e3_zero_duration_physically_consistent_sets_rates_inf_or_nan(): ...
def test_e4_unit_scale_physically_consistent_inversely_scales_rates(): ...
def test_e5_schema_swap_low_medium_high_and_propagation(): ...
def test_multi_arity_corrupts_2_to_3_independent_root_features(): ...
def test_karar1_reliability_guard_skips_needs_review_and_b_error_as_clean(): ...
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `pytest tests/ip2/test_injection.py -v`
  Expected: FAIL.

- [ ] **Step 3: Implement `base.py`, `propagation.py`, `operators.py`, and `engine.py`**
  Implement exact mathematical operators from `docs/design/ip2_design.md` Section 6.2; separate `natural_b_error_mask` from `injected_feature_mask`; handle zero/negative duration safely without crashing.

- [ ] **Step 4: Run test to verify 100% pass and commit each file atomically**
  Run: `pytest tests/ip2/test_injection.py -v`
  Expected: PASS (100% of unit tests).

---

### Task 5: Leakage-Free Preprocessor, Reference Models (LR, RF, XGBoost), Calibration & Bundles

**Files:**
- Create: `src/sezgi/ip2/models/__init__.py`
- Create: `src/sezgi/ip2/models/preprocess.py`
- Create: `src/sezgi/ip2/models/metrics.py`
- Create: `src/sezgi/ip2/models/calibrate.py`
- Create: `src/sezgi/ip2/models/bundle.py`
- Create: `src/sezgi/ip2/models/train.py`
- Test: `tests/ip2/test_models.py`

**Interfaces:**
- Consumes: `get_feature_allowlist`, `assert_no_forbidden_columns` (Task 3), `apply_label_contract` (Task 2)
- Produces:
  - `FlowPreprocessor` (`fit(X_train)`, `transform(X)`) handling `±inf -> NaN`, median imputation, one-hot protocol encoding, optional `StandardScaler` (for LR), `float32` output, strict forbidden-column guard.
  - `compute_binary_metrics(y_true, y_pred, y_prob) -> dict` (`macro_f1`, `fpr`, `fnr`, `auroc`, `auprc`, `brier`, `ece`).
  - `compute_multiclass_metrics(y_true, y_pred, y_prob, class_names, zero_test_support_classes) -> dict` returning `macro_f1_supported`, `macro_f1_all9`, per-class F1/recall/support with `zero_test_support` flag.
  - `fit_calibrator(model, X_val_calib, y_val_calib, task: str) -> CalibratedWrapper`
  - `save_model_bundle(bundle_dir: Path, ...) -> Path` and `load_model_bundle(bundle_dir: Path) -> ModelBundle`
  - `train_reference_model(model_name: str, task: str, feature_set: str, seed: int, ...) -> ModelBundle`

- [ ] **Step 1: Write failing tests in `tests/ip2/test_models.py`**
```python
def test_preprocessor_fits_only_on_train_and_handles_inf_nan(): ...
def test_multiclass_metrics_flags_heartbleed_zero_test_support_cleanly(): ...
def test_train_calibrate_save_load_lr_rf_xgb_binary_and_multiclass(): ...
def test_bundle_manifest_contains_required_ip3_ip4_contract_fields(): ...
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `pytest tests/ip2/test_models.py -v`
  Expected: FAIL.

- [ ] **Step 3: Implement `preprocess.py`, `metrics.py`, `calibrate.py`, `bundle.py`, and `train.py`**
  Use class weights (`balanced` / `balanced_subsample` / `scale_pos_weight` / inverse-frequency `sample_weight`); select hyperparameters strictly on `val_select`; fit calibrator strictly on `val_calib`; never touch `test` during training/calibration.

- [ ] **Step 4: Run test to verify it passes and commit each file atomically**
  Run: `pytest tests/ip2/test_models.py -v`
  Expected: PASS.

---

### Task 6: Experiment Runner (EXP-2A..2F), Control Subset Audit, E2/E6 Observational Reporter & CLI

**Files:**
- Create: `src/sezgi/ip2/experiments.py`
- Create: `src/sezgi/ip2/cli.py`
- Create: `src/sezgi/ip2/__main__.py`
- Test: `tests/ip2/test_experiments_and_cli.py`

**Interfaces:**
- Consumes: Tasks 1–5 (`config`, `labels`, `features`, `splits`, `injection`, `models`)
- Produces:
  - CLI commands: `python -m sezgi.ip2 prepare-splits`, `python -m sezgi.ip2 train-models`, `python -m sezgi.ip2 run-injections`, `python -m sezgi.ip2 audit-control-subset`, `python -m sezgi.ip2 report-observational-e2-e6`, `python -m sezgi.ip2 run-all`
  - Reports under `reports/ip2/`: `ip2_reference_model_results.csv`, `ip2_injection_summary.csv`, `ip2_verified_clean_control_report.csv`, `ip2_feature_mask_availability.csv`, `ip2_observational_e2_e6_report.md`.

- [ ] **Step 1: Write failing end-to-end smoke test in `tests/ip2/test_experiments_and_cli.py`**
```python
def test_cli_smoke_runs_mini_train_injection_and_reports(tmp_path): ...
```

- [ ] **Step 2: Run test to verify it fails**
  Run: `pytest tests/ip2/test_experiments_and_cli.py -v`
  Expected: FAIL.

- [ ] **Step 3: Implement `experiments.py`, `cli.py`, and `__main__.py`**
  Stream 960 injection scenarios deterministically in `float32` batches; evaluate `567` `verified_clean` separately with selection-bias comparison; summarize `weekly_unmatched_a_e2.parquet` and A-vs-B discrepancies for observational E2/E6.

- [ ] **Step 4: Run full IP1 + IP2 test suite and commit atomically**
  Run: `pytest tests/ip1/ tests/ip2/ -v`
  Expected: 100% PASS, 0 warnings, 0 IP1 regressions.

- [ ] **Step 5: Execute full IP2 experimental runs (EXP-2A..2F) and verify closure criteria**
  Confirm: 4 error types × 4 rates × 3 severities × 2 modes × 2 arity × 5 seeds, 3 models × 5 seeds × (binary + 9-class) × port ablation, `567` `verified_clean` control report, E2/E6 observational report, and 100% passing test suite.
