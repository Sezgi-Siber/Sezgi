# İP3 Feature Reliability Layer, Conformal Calibration & Error Propagation Implementation Plan

> **For agentic workers:** Implement this plan task-by-task using TDD **ONLY AFTER** the team (Mustafa Aydın & Ömer Faruk Kocabaş) and advisor review and approve `docs/design/ip3_design.md` (Rev. 1.1) and this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and scientifically validate the IP3 Feature Reliability Layer (`src/sezgi/ip3/`) comprising 48 fully documented deterministic consistency rules (`R01`–`R48`), 63 full-$x_{-j}$ + 27 Clique-T cross-group OOF conditional predictors, conformal calibrators (`C0` theoretical reference, `C1` Protocol-Mondrian reference, and exploratory `C2` capped day-weighted heuristic with `w_cap` sensitivity), a 66-node dependency DAG with weighted Greedy Set Cover root-cause attribution, a leakage-free Logistic Regression reliability combiner (Eqs. 4 & 8), Isolation Forest & Mahalanobis baselines, and the IP4 counterfactual repair contract — under strict **T1 (`val_select`-only, zero `test` access) → Freeze Gate → T2 (one-shot sealed `test`)** isolation.

**Architecture:** Modular Python package `src/sezgi/ip3/` decoupled by `Protocol` interfaces (`interfaces.py`) so Ömer (`contracts/consistency_rules.yaml`, `rules.py`, `test_rules.py`) and Mustafa (`config.py`, `dag.py`, `root_cause.py`, `conditional.py`, `conformal.py`, `combiner.py`, `baselines.py`, `pipeline.py`, `evaluate.py`, `cli.py`) work in parallel without blocking. Reuses frozen IP2 utilities (`FeatureReliabilityMasks`, `FORBIDDEN_MODEL_COLUMNS`, `OPERATOR_REGISTRY`, `attach_four_way_split`) by import only — zero edits to IP1/IP2.

**Tech Stack:** Existing `sezgi` Conda env (Python 3.11): `pandas`, `numpy`, `pyarrow`, `pyyaml`, `scikit-learn 1.6.1`, `xgboost 2.1.4` (`tree_method="hist"`, GPU RTX 4070/5060 or CPU), `scipy 1.15.2`, `joblib 1.6.0`, `pytest`. **Zero new package installations required.**

**Spec:** `docs/design/ip3_design.md` (Rev. 1.3; binding reference: `2209/2209A_SON_YUKLENECEK.pdf` and approved/revised decisions `D-IP3-1`–`D-IP3-6`).

---

## Global Constraints

- **Immutability:** Do NOT modify any IP1 (`src/sezgi/ip1/*`, `data/processed/weekly/*`, `data/splits/weekly_split_manifest.csv.gz`, `contracts/feature_contract.yaml`, `reports/ip1/*`) or IP2 (`src/sezgi/ip2/*`, `data/splits/ip2_val_partition.parquet`, `contracts/label_contract.yaml`, `models/ip2/*`, `reports/ip2/*`) files.
- **`D-IP3-1` & Exact Schema vs GBDT Matrix Separation (URG Exclusion):**
  - `76` canonical = `66` verifiable ($V_{\text{ver}}$) + `10` non-verifiable ($V_{\text{nonver}}$, `bulk` 6 + `subflow` 4, preserved in output, excluded from predictors/targets/verified ground truth).
  - `66` verifiable = `63` active GBDT targets ($V_{\text{active}}$) + `3` constant-zero URG features ($V_{\text{urg}}$, deterministic rule `R10`).
  - **Schema contract layer:** $P_{\text{universe,schema}} = V_{\text{ver}} \cup \{\text{protocol}\}$ (`67` columns; `3` URG preserved in schema & `R10`).
  - **GBDT model input matrix layer (URG strictly excluded!):** $X_{\text{gbdt\_universe}} = V_{\text{active}} \cup \{\text{protocol}\}$ (`64` columns; `|X_gbdt_universe ∩ V_urg| = 0`).
  - Every full-$x_{-j}$ GBDT model consumes strictly $X_{\text{full}}(j) = (V_{\text{active}} \setminus \{j\}) \cup \{\text{protocol}\}$ (**`63` active predictors**; `j ∉ X_full(j)` AND `V_urg ∩ X_full(j) = ∅` verified by automated unit tests for all 63 targets).
- **`D-IP3-2` Fixed Clique-T (`27`), `40`-Col Schema Contract vs `37` Active GBDT Predictors:**
  - $\mathcal{C}_T$ (`27` features) = `duration_iat (15) ∪ rates (4) ∪ active_idle (8)` (exact list in `ip3_design.md` §2.2A).
  - Schema contract: $P_{\text{cross,schema}} = (V_{\text{ver}} \setminus \mathcal{C}_T) \cup \{\text{protocol}\}$ = **`40` columns** (`36` active + `3` URG + `1` `protocol`; $27 + 40 = 67$).
  - **GBDT cross-group input matrix:** $X_{\text{cross}} = (V_{\text{active}} \setminus \mathcal{C}_T) \cup \{\text{protocol}\}$ = **`37` active GBDT predictors** (`36` active non-temporal + `1` `protocol`; $|\mathcal{C}_T \cap X_{\text{cross}}| = 0$, $|X_{\text{cross}} \cap V_{\text{urg}}| = 0$, $27 + 37 = 64$).
  - Normal vs cross-group evaluated under identical conditions and reported in dedicated ablation columns.
- **`D-IP3-3` Conformal Calibration & Exploratory `C2` Classification:**
  - `C0` Marginal = **theoretical reference method** (finite-sample guarantee under exchangeability).
  - `C1` Protocol-Mondrian (`n_min_group = 500`, logged fallback to `C0` — verified `Other` has `n=145 < 500` in `val_calib`, triggering fallback!) = **group-conditional conformal reference** (under within-protocol exchangeability).
  - `C2` Capped Day-Balanced Weighted (`w_cap = 10.0`, `ess_min_group = 300`, sensitivity over `w_cap ∈ {2, 5, 10, 20, ∞}`) = **explicitly classified as exploratory / heuristic shift-mitigation method (`is_theoretically_guaranteed = False`)**, NEVER presented as theoretically guaranteed weighted conformal! (Confirmed `UDP` has `0` Friday rows and `Other` has `ESS=64.9 < 300` in `val_calib`.)
  - Report `n_raw`, weight quantiles (`min/median/p95/max`), analytical & empirical `ESS`, and fallback flags per `(method, w_cap, protocol)`.
  - Method selection strictly on `val_select`; final coverage evaluation strictly on sealed `test` in T2 with separate **day-wise** and **protocol-wise** tables.
- **Honest Test Access Provenance & Strict T1 Feature/Prediction Ban (`T1` → Mandatory Freeze → `T2`):**
  - **Do NOT claim `test` was "completely untouched":** Aggregate `test` split/day/adjudication counts (`420.041` flows, `906` verified pairs, `6.334` `a_error`, `34` `b_error`) were audited during IP1/IP2/IP3-design for zero-leakage and power checks, while **`0` `test` feature values ($X_{\text{test}}$) and `0` IP3 predictions/metrics have ever been inspected** (`feature-unseen & IP3-prediction-unseen`, see `ip3_design.md` §2.4).
  - **T1 (20 Dec Pazar):** Strictly forbid loading/using `test` feature values, predictions, or performance results (`four_way_split != "test"` filter before feature load; programmatic assertion inside `eval-t1-pilot`).
  - **Mandatory Freeze Gate:** Lock all code, 48 rules, thresholds, hyperparameters, conformal selection, and trained models via `git tag ip3-t1-frozen-v1.0` + SHA-256 manifest before T2.
  - **T2 (27 Dec Pazar):** Unlock `test` **EXACTLY ONCE** for final evaluation. ZERO tuning or re-selection afterwards.
- **Strict Separation of H2 Synthetic Targets, `unbiased` Real-Data Validation & Multi-Scenario Clustered Bootstrap (`D-IP3-4`):**
  - **Primary Binding 2209-A H2 Criteria (Synthetic Injections `EXP-3A` ONLY):** **`AUROC ≥ 0.90`** and **`Root Cause Hit Rate@3 ≥ %80`** on independent synthetic injection scenarios (T1 `val_select` 96 scenarios; T2 `test` 960 scenarios).
  - **Separate Real-Data Validation (`EXP-3B` — Extractor A, zero-shot):** Primary real-data evaluation uses **ONLY `sample_kind == "unbiased"`** (`val_select`: `256` pairs / `1.833` `a_error`; `test`: `706` pairs / `4.910` `a_error`); **`sample_kind == "error_enriched"`** (`val_select`: `252` pairs / `1.887` `a_error`; `test`: `200` pairs / `1.424` `a_error`) is reported strictly as a **separate exploratory result** in BOTH T1 and T2. **`AUROC ≥ 0.80`** is strictly the **T1 pilot feasibility threshold** on `val_select` `unbiased`, NEVER shown as a success target.
  - **Separate Exploratory Plan B (`EXP-3B` — Extractor B):** `val_select` (`15` `unbiased` / `12` `enriched`) and `test` (`25` `unbiased` / `9` `enriched`) `b_error` cells.
  - **No Merging Rule:** Synthetic (`EXP-3A`), real `unbiased`, real `error_enriched`, and Plan B metrics are **NEVER combined or averaged under a single AUROC**.
  - **Independent `dpkt` Ground Truth:** Uses `weekly_verified_errors.parquet` (`16` cols, long format `2 × 346.764 = 693.528` rows, `usable_as_error_label == True` & `is_error`, verified `0` cross-split overlap across `train 3.192`, `val_select 508`, `val_calib 648`, `test 906`); A/B discrepancy alone is NEVER treated as an error label.
  - **Flow/Session-Clustered Multi-Scenario Bootstrap:** The `66` feature cells within a flow are NEVER treated as independent observations. Confidence intervals resample base session clusters (`weekly_group_id`) with replacement (`T1: B=2.000`, `T2: B=10.000`), keeping all `66` cells of a flow AND **all synthetic scenarios (`96` or `960`) derived from the same base flow/session inside the exact same bootstrap cluster** (shared cluster multiplicity weight $m_g^{(b)}$).
- **`D-IP3-5` `R33 (down_up_ratio)` Policy:** Active (`enable_r33=True`) on real Extractor A (`EXP-3B`). Synthetic `EXP-3A` reports `enable_r33=False` (**primary**) and `enable_r33=True` (**sensitivity analysis**). `propagation.py` is NEVER modified.
- **Rules Provenance:** All 48 rules (`R01`–`R48`) fully specified in `contracts/consistency_rules.yaml` with all 8 mandatory metadata fields; ZERO thresholds learned from `test`.
- **Git Discipline:** Branch `ip3` ONLY; atomic commits per logical file by `Mustafa-Aydin69 <mustafamulti12@gmail.com>` with zero `Co-Authored-By:`; NEVER merge to `main` without team & advisor approval.

---

## Review Focus (Critical Automated Guardrails)

- **Target-in-Predictors & URG-Exclusion Leak Tests:** For EVERY target $j \in V_{\text{active}}$ (`63` full models) and EVERY target $j \in \mathcal{C}_T$ (`27` cross-group models), assert `j not in X_gbdt_predictors(j)`, `len(set(X_gbdt_predictors) & V_urg) == 0`, `len(set(X_gbdt_predictors) & V_nonver) == 0`, `len(P_cross_schema) == 40`, `len(X_cross_gbdt) == 37`, `len(X_full_gbdt(j)) == 63`, `len(C_T & X_cross_gbdt) == 0`, and `len(C_T | X_cross_gbdt) == 64`.
- **T1 Test-File & Split Isolation Guard:** T1 split loader strictly filters out `test` before reading feature payloads; passing `"test"` to `load_ip3_development_splits(...)` or any `test` row to `run_t1_pilot(...)` raises `ValueError("Test split/files are strictly sealed and unreadable during T1 pilot")`.
- **T2 Freeze-Manifest Guard:** Running `eval-t2-full` without a valid `--frozen-manifest` whose SHA-256 hashes match the active config, rules, and model bundles raises `ValueError("T2 requires frozen T1 manifest")`.
- **C2 Honest-Status Guard:** `ConformalMethodMeta("C2").theoretical_status == "exploratory_heuristic"` and `is_theoretically_guaranteed is False`; `C1` falls back to `C0` when `n_group < 500`; `C2` falls back when `ESS_group < 300`.
- **A/B Discrepancy Anti-Shortcut Guard:** Evaluating real errors requires `adjudication` column from independent `dpkt` verification (`weekly_verified_errors.parquet`); `both_error_agree` and `three_way_disagree` MUST be dropped from $\Omega$, and `n_sessions`, `n_flows`, `n_cells` MUST all be logged.
- **Clean-Cache Bit-Equivalence:** `score_scenario_with_clean_cache` matches naive full-DataFrame scoring within `atol=1e-6`.

---

## Parallel Task Breakdown (`T1` Core & `val_select` Pilot → Freeze Gate → `T2` One-Shot Sealed Test)

### Task 1: IP3 Configuration, Exact Feature-Set Partitions & Protocol Interfaces *(Owner: Mustafa — Phase T1)*

**Files:**
- Create: `configs/ip3.yaml`
- Create: `src/sezgi/ip3/__init__.py`
- Create: `src/sezgi/ip3/config.py`
- Create: `src/sezgi/ip3/interfaces.py`
- Test: `tests/ip3/test_config_and_interfaces.py`

**Interfaces:**
- Consumes: `contracts/feature_contract.yaml`, `configs/ip3.yaml`
- Produces:
  - `IP3Config` & `load_ip3_config(path: Path) -> IP3Config` pinning exact ordered tuples: `verifiable_66`, `non_verifiable_10`, `constant_zero_urg_3`, `active_targets_63`, `clique_t_27`, `non_temporal_verifiable_39`, `clique_t_schema_40` (`36` active + `3` URG + `1` `protocol`), `clique_t_gbdt_predictors_37` (`36` active + `1` `protocol`, URG excluded!), `schema_universe_67`, `gbdt_universe_64`, conformal settings (`c1_n_min_group=500`, `c2_w_cap_default=10.0`, `c2_w_cap_grid=[2.0, 5.0, 10.0, 20.0, inf]`, `c2_ess_min_group=300`, `alphas=[0.01, 0.05, 0.10]`), `seeds=[42, 123, 2026, 3407, 7777]`, `config_sha256`.
  - Helper functions `get_full_gbdt_predictors_for(target: str, cfg: IP3Config) -> tuple[str, ...]` (`63` cols) and `get_cross_gbdt_predictors_for(target: str, cfg: IP3Config) -> tuple[str, ...]` (`37` cols) enforcing `target not in predictors` AND `set(V_urg).isdisjoint(predictors)`.
  - `Protocol` contracts (`RuleEngineProtocol`, `ConditionalEstimatorProtocol`, `ConformalCalibratorProtocol`, `ReliabilityScorerProtocol`) and dataclasses (`RuleEvaluationResult`, `ConditionalPrediction`, `ConformalResult`, `RootCauseResult`, `ReliabilityOutput`).
  - `extract_schema_and_gbdt_matrices(df: pd.DataFrame, contract_path: Path)` enforcing `assert_no_forbidden_columns`, keeping `3` URG in schema (`67` cols) for `R10`, isolating `10 non_verifiable`, and returning the strictly URG-free GBDT matrix (`64` cols).

- [ ] **Step 1: Write failing tests in `tests/ip3/test_config_and_interfaces.py`**
```python
def test_feature_set_cardinalities_unions_and_intersections(): ...
def test_schema_40_vs_gbdt_37_and_27_plus_40_67_vs_27_plus_37_64(): ...
def test_urg_features_preserved_in_schema_but_excluded_from_all_gbdt_matrices(): ...
def test_target_feature_never_in_own_predictors_all_63_full_and_27_cross(): ...
def test_non_verifiable_10_features_excluded_from_predictor_universe(): ...
def test_extract_matrices_blocks_forbidden_columns(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_config_and_interfaces.py -v`)**
- [ ] **Step 3: Implement `configs/ip3.yaml`, `__init__.py`, `config.py`, `interfaces.py`**
- [ ] **Step 4: Verify 100% PASS and commit atomically** *(Unblocks Task 2 for Ömer!)*

---

### Task 2: 48 Fully Specified Deterministic Consistency Rules (`R01`–`R48`) *(Owner: Ömer — Phase T1, Parallel with Tasks 3–4)*

**Files:**
- Create: `contracts/consistency_rules.yaml`
- Create: `src/sezgi/ip3/rules.py`
- Test: `tests/ip3/test_rules.py`

**Interfaces:**
- Consumes: `contracts/consistency_rules.yaml`, `contracts/feature_contract.yaml`, `interfaces.RuleEngineProtocol`
- Produces:
  - `contracts/consistency_rules.yaml`: All 48 rules (`R01`–`R48`) with 8 required fields per rule (`id`, `expression`, `features`, `protocol_condition`, `tolerance`, `error_types`, `exceptions`, `verification_source`), zero thresholds from `test`.
  - `ConsistencyRuleEngine(contract_path: Path, enable_r33: bool = True)` implementing `RuleEngineProtocol`: vectorized NumPy `evaluate(df) -> RuleEvaluationResult` returning `violations (N, 48)`, `feature_suspicion (N, 66)`, `feature_violation_count (N, 66)`, `r33_enabled`, `rules_sha256`.

- [ ] **Step 1: Write failing tests in `tests/ip3/test_rules.py`**
```python
def test_yaml_defines_exact_48_rules_r01_to_r48_with_all_8_metadata_fields(): ...
def test_all_rule_feature_names_exist_in_canonical_verifiable_66(): ...
def test_clean_synthetic_tcp_and_udp_flows_produce_zero_violations(): ...
def test_each_of_48_rules_triggers_on_targeted_violation(): ...
def test_r10_catches_nonzero_urg_flags_and_r33_toggle_isolates_down_up_ratio(): ...
def test_nan_and_inf_return_severity_one_with_zero_warnings(): ...
def test_udp_init_win_zero_passes_and_tcp_minus_one_triggers_r42(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_rules.py -v`)**
- [ ] **Step 3: Author `contracts/consistency_rules.yaml` (all 48 rules matching `ip3_design.md` §4.1) and implement `src/sezgi/ip3/rules.py`**
- [ ] **Step 4: Run tests + clean `train` & `val_select` 0-FP audit (ZERO `test` access!) and commit atomically**

---

### Task 3: 66-Node Feature Dependency DAG & Weighted Greedy Set Cover *(Owner: Mustafa — Phase T1, Parallel with Task 2)*

**Files:**
- Create: `src/sezgi/ip3/dag.py`
- Create: `src/sezgi/ip3/root_cause.py`
- Test: `tests/ip3/test_dag_root_cause.py`

**Interfaces:**
- Consumes: `contracts/feature_contract.yaml`, `src/sezgi/ip2/injection/propagation.PHYSICAL_DEPENDENCIES`
- Produces:
  - `FeatureDependencyDAG`: 66 verifiable nodes, Kahn topological sort (0 cycles), `reachability_set(u)`, `descendants(u)`, `ancestors(u)`, `in_degree(u)`, `feature_to_group` (7 verifiable groups).
  - `RootCauseAttributor(dag, alpha_rc, tau_rc, beta, gamma, k_max=5)` returning `RootCauseResult` (`dag_root_score`, `dag_desc_anom_frac`, `dag_parent_anom_max`, `top3_features`, `top3_groups`).
  - `compute_hit_rate_at_k(pred_top_k, true_sets, k=3)` returning `any_root_hit_at_k` and `all_root_recall_at_k`.

- [ ] **Step 1: Write failing tests in `tests/ip3/test_dag_root_cause.py`**
```python
def test_dag_66_nodes_acyclic_and_superset_of_ip2_physical_dependencies(): ...
def test_greedy_set_cover_recovers_flow_duration_on_rate_cascade(): ...
def test_greedy_set_cover_selects_leaf_rate_on_single_rate_corruption(): ...
def test_group_hit_at_3_single_and_multi_root_cross_group_swaps(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_dag_root_cause.py -v`)**
- [ ] **Step 3: Implement `dag.py` and `root_cause.py`**
- [ ] **Step 4: Verify 100% PASS and commit atomically**

---

### Task 4: Two-Stage 3-Fold OOF Conditional Predictors (`63` Full-$x_{-j}$ + `27` Cross-Group Clique-T) & Karar 1 Masking *(Owner: Mustafa — Phase T1)*

**Files:**
- Create: `src/sezgi/ip3/conditional.py`
- Test: `tests/ip3/test_conditional_conformal.py` *(Part 1)*

**Interfaces:**
- Consumes: `IP3Config`, `FeatureReliabilityMasks` (from `sezgi.ip2.features`), `get_full_gbdt_predictors_for` (`63` cols), `get_cross_gbdt_predictors_for` (`37` cols)
- Produces:
  - `SignedLogTransformer` (`fit`, `transform`, `inverse_transform` — fit on `train` only).
  - `ConditionalRegressorSuite(cfg, device="auto")`:
    - `fit(train_df, group_ids, reliability_masks, max_rows=250_000, seed=42)` — stratified session subsample, Karar 1 masking (drop `natural_b_error`/`needs_review`/non-finite target; `NaN`-mask bad predictor cells), 3-fold `GroupKFold` OOF mean (`reg:absoluteerror`) + OOF residual scale (`reg:pseudohubererror`) for all `63` full-$x_{-j}$ targets (`63` GBDT predictors each, URG excluded) AND all `27` Clique-T cross-group targets (`37` GBDT predictors each, URG excluded) under identical folds/masks/hyperparameters, plus `3` `DegenerateConstantEstimator` stubs for URG.
    - `predict(df) -> ConditionalPrediction`, `save(out_dir)`, `load(out_dir)`.

- [ ] **Step 1: Write failing conditional tests in `tests/ip3/test_conditional_conformal.py`**
```python
def test_signed_log_exact_roundtrip(): ...
def test_karar1_masking_drops_bad_target_and_nans_bad_predictors(): ...
def test_group_kfold_oof_zero_session_overlap(): ...
def test_fitted_boosters_never_include_target_urg_or_non_verifiable_columns(): ...
def test_clique_t_cross_models_use_exact_37_active_non_temporal_gbdt_predictors(): ...
def test_constant_zero_urg_and_nonfinite_target_handling(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_conditional_conformal.py -v`)**
- [ ] **Step 3: Implement `src/sezgi/ip3/conditional.py`**
- [ ] **Step 4: Verify 100% PASS and commit atomically**

---

### Task 5: Conformal Calibrators (`C0` Ref, `C1` Mondrian, Exploratory `C2` + `w_cap` Sensitivity) *(Owner: Mustafa — Phase T1)*

**Files:**
- Create: `src/sezgi/ip3/conformal.py`
- Test: `tests/ip3/test_conditional_conformal.py` *(Part 2)*

**Interfaces:**
- Consumes: `ConditionalPrediction` on `val_calib`, `protocol`, `day` (calibration-time ONLY), `FeatureReliabilityMasks`
- Produces:
  - `ConformalSuite(c1_n_min_group=500, c2_w_cap_grid=(2.0, 5.0, 10.0, 20.0, float("inf")), c2_default_w_cap=10.0, c2_ess_min_group=300.0, alphas=(0.01, 0.05, 0.10))`:
    - Explicit method metadata: `C0` (`theoretical_marginal_reference`, `is_theoretically_guaranteed=True` under exchangeability), `C1` (`protocol_mondrian_reference`, `is_theoretically_guaranteed=True` under within-protocol exchangeability), `C2` (`exploratory_weighted_heuristic`, **`is_theoretically_guaranteed=False`**!).
    - `fit(...)` computes & logs per-(method, `w_cap`, feature, protocol): `n_raw`, `w_min`, `w_median`, `w_p95`, `w_max`, `ess`, `ess_ratio`, `fallback_to_global`, quantiles $q_{1-\alpha}$.
    - `score(s_full, s_cross, protocol, method="C0", w_cap=10.0, ...) -> ConformalResult` (NEVER accepts `day` or `label` at inference!) + IP4 conformal intervals $[L_{j,0.95}, U_{j,0.95}]$.
  - `audit_coverage(p_values, protocol, day, attack_family=None, alphas=(0.01, 0.05, 0.10))` returning marginal, **day-wise**, **protocol-wise**, and attack-family coverage tables.

- [ ] **Step 1: Add failing conformal tests to `tests/ip3/test_conditional_conformal.py`**
```python
def test_c0_marginal_p_values_monotone_and_iid_coverage_valid(): ...
def test_c1_mondrian_enforces_n_min_group_and_logs_c0_fallback(): ...
def test_c2_is_classified_exploratory_heuristic_not_guaranteed(): ...
def test_c2_w_cap_sensitivity_computes_exact_ess_and_weight_quantiles(): ...
def test_c2_triggers_fallback_when_group_ess_below_threshold(): ...
def test_conformal_score_never_accepts_test_day_or_labels(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_conditional_conformal.py -v`)**
- [ ] **Step 3: Implement `src/sezgi/ip3/conformal.py`**
- [ ] **Step 4: Verify 100% PASS and commit atomically**

---

### Task 6: Logistic Regression Reliability Combiner (Eqs. 4 & 8) & Anomaly Baselines *(Owner: Mustafa — Phase T1)*

**Files:**
- Create: `src/sezgi/ip3/combiner.py`
- Create: `src/sezgi/ip3/baselines.py`
- Test: `tests/ip3/test_combiner_and_baselines.py`

**Interfaces:**
- Consumes: `RuleEvaluationResult`, `ConformalResult`, `RootCauseResult`, `OPERATOR_REGISTRY`
- Produces:
  - `build_evidence_matrix(rule_res, conf_res, rc_res, x_verifiable, use_cross_group=True) -> np.ndarray (N, 66, 10)`.
  - `ReliabilityCombiner(use_cross_group=True, c_grid=(0.01, 0.1, 1.0, 10.0))` fit strictly on `train` synthetic cells (0 rows from `val_calib`, `test`, or `extractor_a`); selects `C` on `val_select`; checks Platt/Temperature transfer (`val_select -> val_calib`, NO Isotonic, explicit `Identity` flag if transfer fails); outputs `r_matrix (N, 66)` in `[0, 1]` (with deterministic `R10` URG override) and `u_score (N,) = max_j(1 - r_j)`.
  - `IsolationForestBaseline`, `MahalanobisBaseline` (`LedoitWolf`), and `FeatureZScoreBaseline` fit strictly on clean `train`.

- [ ] **Step 1: Write failing tests in `tests/ip3/test_combiner_and_baselines.py`**
```python
def test_combiner_r_bounds_and_u_score_exact_max(): ...
def test_combiner_forbids_isotonic_and_flags_identity_calibration(): ...
def test_combiner_urg_override_and_use_cross_group_ablation_flag(): ...
def test_baselines_fit_only_on_clean_train_and_handle_nonfinite(): ...
def test_combiner_and_baselines_joblib_roundtrip_determinism(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_combiner_and_baselines.py -v`)**
- [ ] **Step 3: Implement `combiner.py` and `baselines.py`**
- [ ] **Step 4: Verify 100% PASS and commit atomically**

---

### Task 7: End-to-End `ReliabilityPipeline`, Test-Seal Guarded Evaluator, CLI & Immutability Suite *(Owner: Mustafa + Ömer Integration — Phase T1)*

**Files:**
- Create: `src/sezgi/ip3/pipeline.py`
- Create: `src/sezgi/ip3/evaluate.py`
- Create: `src/sezgi/ip3/cli.py`
- Create: `src/sezgi/ip3/__main__.py`
- Test: `tests/ip3/test_pipeline_and_immutability.py`

**Interfaces:**
- Consumes: Tasks 1–6 + IP2 `run_injection`, `weekly_verified_errors.parquet`, `matched_a_features.parquet`
- Produces:
  - `ReliabilityPipeline`: `fit()`, `calibrate()`, `score_batch(df, enable_r33=..., conformal_method=..., w_cap=...) -> ReliabilityOutput`, `save(dir)`, `load(dir)`.
  - `score_scenario_with_clean_cache(...)` — bit-exact injected-slice scoring (~10× speedup).
  - `build_real_error_eval_table(verified_errors_df, dataset_meta_df, split_name)` — builds exact `y_cell` from independent `dpkt` `adjudication` (`a_error` / `b_error`), excludes `needs_review` & `10 non_verifiable`, never uses `x_A != x_B`, and emits separate `n_sessions`, `n_flows`, `n_cells` counts per split and `unbiased` / `error_enriched` stratum.
  - **Strict Phase Guards:**
    - `load_ip3_development_splits(...)` strictly loads ONLY `train`, `val_select`, and `val_calib` (filtering out `test` prior to feature read — `test` files/rows are NEVER loaded or read during T1!).
    - `run_t1_pilot(...)` asserts `"test" not in splits` and emits strictly separate `synthetic_h2` vs `real_extractor_a` vs `plan_b_extractor_b` result tables (never merged into a single AUROC!).
    - `write_freeze_manifest(...)` writes `reports/ip3/ip3_t1_freeze_manifest.json` with SHA-256 of config, rules, pipeline models, and `git rev-parse HEAD`.
    - `run_t2_sealed_test(..., frozen_manifest_path)` verifies all SHA-256 hashes before unlocking `test` for one-shot evaluation.
  - CLI commands: `python -m sezgi.ip3 {check-rules, train, calibrate, eval-t1-pilot, freeze-t1, eval-t2-full}`.

- [ ] **Step 1: Write failing integration, test-seal guard, `dpkt` ground-truth, multi-scenario clustered bootstrap, clean-cache & immutability tests in `tests/ip3/test_pipeline_and_immutability.py`**
```python
def test_pipeline_end_to_end_smoke_and_ip4_output_contract(tmp_path): ...
def test_t1_loader_and_pilot_refuse_reading_or_evaluating_test_features(): ...
def test_t2_full_requires_valid_matching_frozen_manifest(): ...
def test_synthetic_h2_unbiased_real_and_enriched_real_are_never_merged(): ...
def test_real_error_table_uses_dpkt_usable_flag_and_splits_unbiased_vs_enriched(): ...
def test_clustered_bootstrap_keeps_66_cells_and_all_scenarios_of_same_base_session_together(): ...
def test_clean_cache_injected_slice_matches_full_scoring_bit_for_bit(): ...
def test_ip1_and_ip2_frozen_contracts_and_reports_unmodified(): ...
```
- [ ] **Step 2: Verify tests fail (`pytest tests/ip3/test_pipeline_and_immutability.py -v`)**
- [ ] **Step 3: Implement `pipeline.py`, `evaluate.py`, `cli.py`, `__main__.py`**
- [ ] **Step 4: Run FULL test suite (`IP1 + IP2 + IP3`) and commit atomically**
  Run: `pytest tests/ip1/ tests/ip2/ tests/ip3/ -v`
  Expected: `104` IP1/IP2 + `≥ 55` IP3 = **`≥ 159` tests 100% PASS**, 0 IP1/IP2 regressions.

---

### Task 8: Two-Phase Experimental Execution (`T1` `val_select` Pilot → Freeze Gate → `T2` One-Shot Sealed `test`) *(Owner: Mustafa & Ömer — `D-IP3-6`)*

#### Phase T1 — Development, Calibration & `val_select`-Only Pilot *(Target: 20 Aralık 2026 Pazar — `test` Files/Rows NEVER Loaded or Read!)*
- [ ] **T1.1 — Rule Audit (`check-rules`):** Verify all 48 rules on clean `train` and `val_select` (`FPR <= 0.1%`, excluding natural E6 negative IAT/duration); save `reports/ip3/ip3_rules_train_audit.csv`.
- [ ] **T1.2 — Conditional & Baseline Training (`train`):** Train `63` full-$x_{-j}$ (`63` active GBDT predictors) + `27` Klik-T cross-group (`37` active GBDT predictors, URG excluded) 3-fold OOF GBDT models + `IsolationForest`/`Mahalanobis`/`Z-score` baselines + `train`-only synthetic combiner strictly on `train`; save `models/ip3/` + `reports/ip3/ip3_conditional_oof_summary.csv`.
- [ ] **T1.3 — Conformal Calibration & `w_cap` Sensitivity (`calibrate`):** Fit `C0` (reference), `C1` (`n_min_group=500`; `Other n=145` fallback), and exploratory `C2` (`w_cap ∈ {2, 5, 10, 20, ∞}`, `ess_min_group=300`) strictly on `val_calib`; save `n_raw`, weight quantiles, `ESS`, fallback flags to `reports/ip3/ip3_conformal_calibration_audit.csv`; select conformal method, `w_cap`, DAG $(\alpha_{\text{rc}}, \beta, \gamma)$, and combiner $C$ strictly on **`val_select`**.
- [ ] **T1.4 — `val_select`-Only Pilot (`eval-t1-pilot`, `test` Features/Predictions/Metrics STRICTLY Forbidden):**
  - **Birincil H2 Pilot (`EXP-3A-Pilot`):** `96` deterministic synthetic scenarios strictly on **`val_select`** (`R33` OFF primary + `R33` ON sensitivity; normal vs cross-group) — check `AUROC ≥ 0.90` & `Hit@3 ≥ %80` with multi-scenario session-clustered bootstrap (`B=2.000`).
  - **Ayrı Gerçek Veri Pilotu (`EXP-3B-Pilot`):** Zero-shot real Extractor A (`R33` ON) on **`val_select` `unbiased` PRIMARY (`256` pairs / `256` sessions / `16.896` cells / `1.833` `a_error`)** — check **`AUROC ≥ 0.80` T1 pilot feasibility threshold** (NOT a success target, NEVER merged with synthetic AUROC!). Report **`val_select` `error_enriched` (`252` pairs / `1.887` `a_error`)** in a separate exploratory table; report Extractor B (`15` `unbiased` / `12` `enriched`) in a separate Plan B table.
  - `EXP-3C-Pilot`, `EXP-3D-Pilot` (9-arm ablation, multi-scenario session-clustered `B=2.000` bootstrap), `EXP-3E-Pilot` (`val_select` day/protocol coverage & `w_cap` curves).
- [ ] **T1.5 — T1 Report, Presentation & Mandatory Freeze Gate (`freeze-t1`):** Write `reports/ip3/ip3_t1_pilot_report.md` (clearly stating `val_select` development results + §2.4 `test` access provenance, NEVER claiming `test` was untouched), prepare Sunday presentation, commit & push to `origin/ip3`, and cryptographically freeze all code, rules, thresholds, hyperparameters, conformal selection, and models via `reports/ip3/ip3_t1_freeze_manifest.json` + tag `ip3-t1-frozen-v1.0` before T2.

#### Phase T2 — One-Shot `feature-unseen` `test` Evaluation & Scientific Closure *(Target: 21–27 Aralık 2026 Pazar)*
- [ ] **T2.1 — One-Shot `test` Unlock (`eval-t2-full --frozen-manifest reports/ip3/ip3_t1_freeze_manifest.json`):**
  - **Birincil H2 Değerlendirmesi (`EXP-3A` — Full `960` Synthetic Scenarios on `test` `420.041`):** Clean-cache + injected-slice scoring; `R33` OFF (primary) & `R33` ON (sensitivity); normal vs cross-group; verify binding 2209-A H2 targets **`AUROC ≥ 0.90`** and **`Hit Rate@3 ≥ %80`**.
  - **Ayrı Gerçek Veri Doğrulaması (`EXP-3B` — `test` `dpkt`-Verified Pairs):**
    - **Primary real-data validation (`unbiased` ONLY):** `706` pairs / `706` sessions / `46.596` cells / `4.910` `a_error` (`R33` ON, zero-shot; NEVER merged with synthetic H2 AUROC!).
    - **Separate exploratory real-data table (`error_enriched`):** `200` pairs / `200` sessions / `13.200` cells / `1.424` `a_error`.
    - **Separate exploratory Plan B (Extractor B):** `25` `unbiased` + `9` `enriched` `b_error` cells.
  - **`EXP-3C` (`n=105` `test-only verified_clean`), `EXP-3D` (Final 9-Arm Ablation), `EXP-3E` (Independent `test` Day-Wise & Protocol-Wise Coverage for `C0`, `C1`, exploratory `C2` + 63-Feature Plan B Unobservable Audit).**
  - **ZERO hyperparameter, threshold, rule, or method modifications after seeing `test`!**
- [ ] **T2.2 — Multi-Scenario Session-Clustered Statistical Audit:** Compute `B=10.000` `weekly_group_id`-clustered bootstrap 95% CIs (keeping all 66 cells and all 960 scenarios derived from the same base session in the exact same bootstrap cluster!) and Holm-Bonferroni corrected p-values (`reports/ip3/ip3_clustered_statistical_audit.md`).
- [ ] **T2.3 — Independent IP3 Scientific Audit & Closure Package:** Author `reports/ip3/ip3_scientific_audit.md` and `reports/ip3/ip3_closure_report.md`, verify `≥ 159` passing tests + IP1/IP2 immutability + IP4 output contract, push to `origin/ip3`, and open Draft PR `ip3 -> main` (NO merge without explicit team & advisor approval).
