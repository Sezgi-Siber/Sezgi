# İP1 Pilot — Paired Multi-Extractor Reference Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and execute the reproducible İP1 pilot pipeline on `Wednesday-WorkingHours.pcap` using Dockerized original (A) and Engelen-fixed (B) CICFlowMeter extractors, producing the canonical feature contract, ≥90%-matched flow pairs with $\delta_j$, leakage-free 60/20/20 split manifest, ≥1,000 independently `dpkt`-verified flows (with separated unbiased and error-enriched test strata), and the B-centric downstream dataset for İP2/İP3.

**Architecture:** Modular Python 3.11 package (`src/sezgi/ip1/`) driven by declarative YAML configs (`configs/ip1.yaml`, `contracts/feature_contract.yaml`), paired with a single parameterized `linux/amd64` Dockerfile building pinned-commit extractors A and B with identical output-only patches. Pure domain transforms (contract validation, matching, $\delta_j$, session grouping/splitting, sampling, `dpkt` feature recomputation, 3-way adjudication, B-centric dataset assembly) are cleanly separated from CLI/IO orchestration so every component is unit-tested on synthetic fixtures before touching the 13 GB pilot PCAP.

**Tech Stack:** Python 3.11 (`sezgi` Conda env), pandas, pyarrow, numpy, dpkt, pydantic v2, PyYAML, pytest, Docker (`linux/amd64`, JDK 8 + Gradle/Maven + jnetpcap).

**Spec:** [2026-12-13-ip1-paired-reference-design.md](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/docs/superpowers/specs/2026-12-13-ip1-paired-reference-design.md)

## Global Constraints

- Primary scientific reference is `2209/2209A_SON_YUKLENECEK.pdf`; no methodological change without explicit team approval.
- Out of scope forever: LLM explanations, automatic traffic blocking, adversarial attacks. Out of scope for this plan: NFStream/Zeek, İP2–İP6, multi-day execution (runs after pilot gates pass).
- Never treat Extractor B as automatically ground-truth for either feature values or flow boundaries; ground truth comes solely from independent `dpkt` recomputation against contract definitions.
- Pinned a priori parameters (never tuned on data/test): `flow_timeout_s = 120`, `activity_timeout_s = 5`, `match_window_s = 1.0`, `split_ratios = (0.60, 0.20, 0.20)`, `random_seed = 42`, count tolerance `0`, time tolerance `1.0` µs, float relative tolerance `1e-6`, `needs_review_threshold = 0.05`.
- Blocking gates for pilot completion: B ↔ DistriNet `row_diff <= 0.01` and `feature_agree >= 0.99`; TÜBİTAK S2 `match_rate >= 0.90` (denominator = B flows); S3 `verified_flows >= 1000` (with test targets `unbiased >= 300`, `delta_exceed >= 100` or transparent shortfall report); zero group leakage across splits.
- Strictly separate `sample_kind` (`unbiased` vs `error_enriched`) and `verification_status` (`verified_clean`, `verified_b_error`, `verified_needs_review`, `unverified`).
- Extractor A & B patches must be output/build-only, identical across both images, touching zero flow-construction or feature-calculation logic, with patches, dependency versions, commit SHAs, and artifact SHA-256 hashes logged in `reports/ip1/extractor_provenance.json`.
- Code, identifiers, tests, and commit messages in English; git author `Mustafa-Aydin69 <mustafamulti12@gmail.com>`; never include `Co-Authored-By` or AI co-author lines.
- Host is Windows 11 (PowerShell 5.1); large datasets (`data/raw/`, `data/interim/`, `data/processed/`, `*.pcap`) and `2209/` stay gitignored; `data/manifest.yaml`, `configs/`, `contracts/`, `reports/ip1/`, `docker/cicflowmeter/patches/` are git-tracked.

## Review Focus

1. **Duplicate / whitespace-padded CICFlowMeter headers** (e.g., `" Fwd Header Length"` and `"Fwd Header Length.1"` in CIC-IDS2017 CSVs): contract loader must strip whitespace and handle/reject duplicate mapped columns explicitly rather than silently overwriting a feature — pinned in Task 2.
2. **Timezone / ADT-vs-UTC mismatch between CSV strings and raw PCAP epochs**: CICFlowMeter's default string timestamps depend on local timezone, which breaks PCAP window slicing; output-only epoch-µs columns must emit raw packet epoch timestamps directly, and `pcap_reader` must match in UTC epoch µs — pinned in Tasks 4 and 10.
3. **Zero-duration flows producing `Inf`/`NaN` (E3) and `-1` sentinel values (e.g., `Init_Win_bytes_forward`)**: numeric $\delta_j$ and relative-error adjudication must never collapse `Inf`/`NaN` into false equality or silently treat `-1` sentinels as regular byte counts — pinned in Tasks 7 and 11.
4. **Same 5-tuple reused hours apart vs contiguous timeout-split/appendix flows**: matching must be strictly 1:1 greedy nearest-time within ±1 s, and session grouping must merge overlapping/contiguous intervals without collapsing unrelated sessions hours apart into one mega-group — pinned in Tasks 6 and 8.
5. **Non-IPv4, 802.1Q VLAN-tagged, or truncated/malformed packets inside 13 GB PCAPs**: single-pass `dpkt` reader must unwrap VLAN tags, skip non-IP/malformed packets without crashing, and return explicit skip counts — pinned in Task 10.

---

## File Structure Map

```
Sezgi/
├─ .gitignore                                   # Task 1: ignore data blobs, caches, keep manifest/reports
├─ environment.yml                              # Task 1: Python 3.11 sezgi Conda env
├─ pyproject.toml                               # Task 1: src-layout package + pytest config
├─ configs/
│  ├─ ip1.yaml                                  # Task 1: pinned a priori IP1 parameters
│  └─ cicids2017_attack_windows.yaml            # Task 5: DistriNet WTMC2021 attack windows & IPs
├─ contracts/
│  └─ feature_contract.yaml                     # Task 2: canonical schema, tolerances, groups, definitions
├─ docker/cicflowmeter/
│  ├─ Dockerfile                                # Task 4: parameterized linux/amd64 builder for A & B
│  ├─ entrypoint.sh                             # Task 4: headless PCAP->CSV runner (120s/5s timeouts)
│  └─ patches/                                  # Task 4: identical output-only/build patches + README
├─ docs/superpowers/specs/
│  └─ tcp-boundary-semantics.md                 # Task 4: source-verified TCP rules for A & B
├─ data/
│  └─ manifest.yaml                             # Task 3: SHA-256 dataset provenance (git-tracked)
├─ reports/ip1/                                 # Tasks 3–12: small JSON/MD audit & gate reports
├─ src/sezgi/
│  ├─ __init__.py                               # Task 1
│  └─ ip1/
│     ├─ __init__.py                            # Task 1
│     ├─ config.py                              # Task 1: IP1Config Pydantic model & loader
│     ├─ contract.py                            # Task 2: FeatureContract loader & strict CSV validator
│     ├─ acquire.py                             # Task 3: SHA-256 manifest manager & timestamp auditor
│     ├─ extract.py                             # Task 4: Docker runner, provenance, B/A consistency gates
│     ├─ label.py                               # Task 5: DistriNet WTMC2021 flow labeler (incl. Attempted)
│     ├─ match.py                               # Task 6: 5-tuple + ±1s greedy 1:1 matcher & reason codes
│     ├─ delta.py                               # Task 7: Equation (1) delta_j & E3 status tracker
│     ├─ split.py                               # Task 8: interval-based session grouping & 60/20/20 split
│     ├─ sample.py                              # Task 9: separated unbiased & error-enriched sampling
│     ├─ pcap_reader.py                         # Task 10: single-pass dpkt packet slicer (VLAN/malformed safe)
│     ├─ reference_features.py                  # Task 10: independent feature recomputer & TCP boundary audit
│     ├─ adjudicate.py                          # Task 11: 5-way adjudication, needs_review & S3 counting
│     ├─ dataset.py                             # Task 12: B-centric dataset & E2 table assembler
│     └─ cli.py                                 # Task 12: CLI entrypoints & pilot gate runner
└─ tests/ip1/                                   # Tasks 1–12: unit & integration tests per module
```

---

### Task 1: Project Scaffolding, Conda Environment & IP1 Config

**Files:**
- Modify: `.gitignore`
- Create: `environment.yml`, `pyproject.toml`, `configs/ip1.yaml`
- Create: `src/sezgi/__init__.py`, `src/sezgi/ip1/__init__.py`, `src/sezgi/ip1/config.py`
- Test: `tests/ip1/test_config.py`

**Interfaces:**
- Consumes: none
- Produces:
  - `IP1Config` (Pydantic `BaseModel` with `pilot_day: str`, `flow_timeout_s: int`, `activity_timeout_s: int`, `match_window_s: float`, `split_ratios: tuple[float, float, float]`, `random_seed: int`, `min_match_rate: float`, `min_verified_flows: int`, `test_unbiased_min: int`, `test_delta_exceed_target: int`, `distrinet_max_row_diff: float`, `distrinet_min_feature_agree: float`, `needs_review_threshold: float`, `session_gap_s: float`, `extractors: dict[str, ExtractorSpec]`)
  - `load_ip1_config(path: Path) -> IP1Config`

- [ ] **Step 1: Create `.gitignore` entries, `environment.yml`, `pyproject.toml`, and `configs/ip1.yaml`**

Update `.gitignore` to keep `2209/` ignored and add `data/raw/`, `data/interim/`, `data/processed/`, `*.pcap`, `*.pcapng`, `*.csv.gz` (except `!reports/**` and `!data/splits/**`), `.pytest_cache/`, `__pycache__/`, `*.egg-info/`, `docker/cicflowmeter/build/`.
Create `environment.yml` (`name: sezgi`, `python=3.11`, `pandas>=2.2`, `pyarrow>=15`, `numpy>=1.26`, `dpkt>=1.9.8`, `pyyaml>=6.0`, `pydantic>=2.6`, `pytest>=8.0`, `requests>=2.31`).
Create `pyproject.toml` with `src/` layout (`sezgi` package, `pytest` `testpaths = ["tests"]`).
Create `configs/ip1.yaml` with the exact pinned Global Constraints values and placeholder commit fields for `extractor_a` (`ahlashkari/CICFlowMeter`) and `extractor_b` (`GintsEngelen/CICFlowMeter`) to be locked in Task 4.

- [ ] **Step 2: Create the `sezgi` Conda environment and install package in editable mode**

Run:
```powershell
conda env create -f environment.yml
conda run -n sezgi pip install -e . --no-deps
conda run -n sezgi python --version
```
Expected: `Python 3.11.x` and editable `sezgi` installed cleanly.

- [ ] **Step 3: Write the failing test in `tests/ip1/test_config.py`**

```python
from pathlib import Path
import pytest
from sezgi.ip1.config import IP1Config, load_ip1_config

def test_load_default_ip1_config_matches_pinned_spec_values():
    cfg = load_ip1_config(Path("configs/ip1.yaml"))
    assert isinstance(cfg, IP1Config)
    assert cfg.pilot_day == "wednesday"
    assert cfg.flow_timeout_s == 120
    assert cfg.activity_timeout_s == 5
    assert cfg.match_window_s == 1.0
    assert cfg.split_ratios == (0.60, 0.20, 0.20)
    assert cfg.min_match_rate == 0.90
    assert cfg.min_verified_flows == 1000
    assert cfg.test_unbiased_min == 300
    assert cfg.test_delta_exceed_target == 100
    assert cfg.distrinet_max_row_diff == 0.01
    assert cfg.distrinet_min_feature_agree == 0.99
    assert cfg.needs_review_threshold == 0.05

def test_invalid_split_ratios_rejected(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(Path("configs/ip1.yaml").read_text().replace("0.60, 0.20, 0.20", "0.50, 0.20, 0.20"))
    with pytest.raises(ValueError, match="sum to 1.0"):
        load_ip1_config(bad)
```

- [ ] **Step 4: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_config.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'sezgi.ip1.config'`

- [ ] **Step 5: Implement `src/sezgi/__init__.py`, `src/sezgi/ip1/__init__.py`, and `src/sezgi/ip1/config.py`**

Define `ExtractorSpec` and `IP1Config` using Pydantic v2 (`ConfigDict(frozen=True)`) with validators asserting `abs(sum(split_ratios) - 1.0) < 1e-9`, positive timeouts/windows, and `0 < min_match_rate <= 1.0`. Implement `load_ip1_config(path: Path) -> IP1Config`.

- [ ] **Step 6: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_config.py -v`
Expected: `2 passed`

- [ ] **Step 7: Commit**

```powershell
git add .gitignore environment.yml pyproject.toml configs/ip1.yaml src/sezgi tests/ip1/test_config.py docs/superpowers/specs/2026-12-13-ip1-paired-reference-design.md docs/superpowers/plans/2026-12-13-ip1-pilot-implementation.md
git commit -m "chore: scaffold sezgi ip1 package, conda env, and pinned config"
```

---

### Task 2: Canonical Feature Contract & Strict Schema Validator

**Files:**
- Create: `contracts/feature_contract.yaml`
- Create: `src/sezgi/ip1/contract.py`
- Test: `tests/ip1/test_contract.py`

**Interfaces:**
- Consumes: none
- Produces:
  - `FeatureSpec` (Pydantic model: `name`, `source_columns: dict[str, str]`, `dtype`, `unit`, `definition`, `definition_source: Literal["engelen_2021", "cic_official", "team"]`, `direction: Literal["forward", "backward", "both", "none"]`, `aggregation`, `missing_behavior`, `sentinel_values: list[float]`, `epsilon: float`, `tolerance_abs: float`, `tolerance_rel: float`, `group: str`, `role: Literal["feature", "identifier", "label", "timestamp_meta"]`, `verifiable: bool`)
  - `FeatureContract` (`version: str`, `features: list[FeatureSpec]`, helpers `by_name()`, `feature_names()`, `verifiable_feature_names()`, `identifier_names()`)
  - `load_contract(path: Path) -> FeatureContract`
  - `map_and_validate_frame(df: pd.DataFrame, contract: FeatureContract, source_key: str) -> pd.DataFrame`

- [ ] **Step 1: Write `contracts/feature_contract.yaml`**

Define all canonical CICFlowMeter columns (identifiers: `flow_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `timestamp_str`; output-patch timestamps: `start_epoch_us`, `end_epoch_us`; labels: `raw_label`; and all ~77–79 numeric flow features grouped into `duration_iat`, `fwd_bwd_counts`, `length_stats`, `flags`, `rates`, `header_window`, `bulk`, `active_idle`, `subflow`).
Pin a priori tolerances per spec: counts `tolerance_abs=0.0, tolerance_rel=0.0`, timestamps/durations/IAT `tolerance_abs=1.0` (µs), derived floats `tolerance_rel=1e-6, tolerance_abs=epsilon`.
Set `verifiable: true` for at least: `flow_duration`, `tot_fwd_pkts`, `tot_bwd_pkts`, `totlen_fwd_pkts`, `totlen_bwd_pkts`, fwd/bwd/overall packet length min/max/mean/std/var, flow/fwd/bwd IAT sum/mean/std/max/min, TCP flag counts (FIN/SYN/RST/PSH/ACK/URG/CWE/ECE), `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `down_up_ratio`, `fwd_header_len`, `bwd_header_len`, `init_fwd_win_byts`, `init_bwd_win_byts`.
Explicitly mark duplicate raw column `Fwd Header Length.1` (present in UNB CSV) as `ignored_duplicate_columns` per `source_key` rather than silently overwriting.
Document `sentinel_values: [-1]` on `init_fwd_win_byts` and `init_bwd_win_byts`.

- [ ] **Step 2: Write the failing tests in `tests/ip1/test_contract.py`**

```python
from pathlib import Path
import pandas as pd
import pytest
from sezgi.ip1.contract import load_contract, map_and_validate_frame

def test_contract_forbids_identifiers_as_features():
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    features = set(contract.feature_names())
    forbidden = {"flow_id", "src_ip", "dst_ip", "src_port", "dst_port", "timestamp_str", "start_epoch_us", "end_epoch_us"}
    assert features.isdisjoint(forbidden)
    assert len(contract.verifiable_feature_names()) >= 30

def test_unmapped_column_raises_schema_error():
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    df = pd.DataFrame({"Unknown Surprise Col": [1]})
    with pytest.raises(ValueError, match="Unmapped columns"):
        map_and_validate_frame(df, contract, source_key="extractor_b")

def test_duplicate_and_whitespace_columns_handled_explicitly():
    # Review Focus #1: whitespace headers and duplicate Fwd Header Length columns
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    sample_cols = {spec.source_columns["extractor_a"]: [0] for spec in contract.features if "extractor_a" in spec.source_columns}
    # Add leading/trailing spaces to a header and inject a duplicate collision
    spaced = {f" {k} ": v for k, v in sample_cols.items()}
    df = pd.DataFrame(spaced)
    mapped = map_and_validate_frame(df, contract, source_key="extractor_a")
    assert "flow_duration" in mapped.columns
    # Explicit collision must raise instead of silently overwriting
    df_dup = pd.concat([df, df.iloc[:, [0]]], axis=1)
    with pytest.raises(ValueError, match="Duplicate"):
        map_and_validate_frame(df_dup, contract, source_key="extractor_a")
```

- [ ] **Step 3: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_contract.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 4: Implement `src/sezgi/ip1/contract.py`**

Implement Pydantic v2 models (`FeatureSpec`, `FeatureContract`) with model validators asserting:
- No identifier name (`flow_id`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `timestamp_str`, `start_epoch_us`, `end_epoch_us`) has `role == "feature"`.
- `epsilon > 0`, `tolerance_abs >= 0`, `tolerance_rel >= 0`, unique canonical `name`.
Implement `map_and_validate_frame`: strip column whitespace, reject duplicate normalized column names unless explicitly listed in `ignored_duplicate_columns[source_key]` (and verify ignored duplicates match primary if present or drop explicitly), reject any unmapped columns (fail-fast against E5), rename to canonical names, and coerce numeric columns with `errors="raise"` while preserving `NaN`/`Inf`/`-Inf` intact for E3 tracking.

- [ ] **Step 5: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_contract.py -v`
Expected: `3 passed`

- [ ] **Step 6: Commit**

```powershell
git add contracts/feature_contract.yaml src/sezgi/ip1/contract.py tests/ip1/test_contract.py
git commit -m "feat(ip1): add canonical feature contract and strict schema validator"
```

---

### Task 3: Data Acquisition Manifest & CSV Timestamp Auditor

**Files:**
- Create: `src/sezgi/ip1/acquire.py`, `data/manifest.yaml`
- Test: `tests/ip1/test_acquire.py`

**Interfaces:**
- Consumes: none
- Produces:
  - `FileManifestEntry` (`artifact_id`, `relative_path`, `source_url`, `downloaded_at_utc`, `size_bytes`, `sha256`, `day`, `kind: Literal["pcap", "unb_csv", "distrinet_csv"]`)
  - `compute_sha256(path: Path) -> str`
  - `register_artifact(manifest_path: Path, entry: FileManifestEntry) -> None`
  - `verify_manifest(manifest_path: Path, data_root: Path) -> list[str]` (returns list of mismatch errors; empty = pass)
  - `audit_csv_timestamps(csv_path: Path, column: str = "Timestamp", sample_limit: int | None = None) -> dict` (reports detected formats, missing seconds ratio, AM/PM presence, min/max parsed values, unparseable count)

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_acquire.py`**

```python
from pathlib import Path
from sezgi.ip1.acquire import FileManifestEntry, audit_csv_timestamps, compute_sha256, register_artifact, verify_manifest

def test_manifest_roundtrip_and_tamper_detection(tmp_path: Path):
    f = tmp_path / "raw" / "sample.bin"
    f.parent.mkdir(parents=True)
    f.write_bytes(b"hello-pcap")
    manifest = tmp_path / "manifest.yaml"
    entry = FileManifestEntry(
        artifact_id="wed_pcap",
        relative_path="raw/sample.bin",
        source_url="https://example.org/wed.pcap",
        downloaded_at_utc="2026-12-13T18:00:00Z",
        size_bytes=f.stat().st_size,
        sha256=compute_sha256(f),
        day="wednesday",
        kind="pcap",
    )
    register_artifact(manifest, entry)
    assert verify_manifest(manifest, tmp_path) == []
    f.write_bytes(b"corrupted")
    errors = verify_manifest(manifest, tmp_path)
    assert len(errors) == 1 and "sha256" in errors[0].lower()

def test_audit_csv_timestamps_detects_missing_seconds_and_mixed_formats(tmp_path: Path):
    csv = tmp_path / "unb.csv"
    csv.write_text(" Timestamp \n05/07/2017 08:42\n05/07/2017 08:42:15 AM\n05/07/2017 13:05:10\n")
    report = audit_csv_timestamps(csv)
    assert report["total_rows"] == 3
    assert report["missing_seconds_count"] == 1
    assert report["has_ampm_count"] == 1
    assert len(report["pattern_counts"]) == 3
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_acquire.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/acquire.py` and initialize `data/manifest.yaml`**

Stream SHA-256 in 4 MiB chunks (safe for 13 GB PCAPs). Classify timestamp strings via regex buckets (`DD/MM/YYYY HH:MM`, `DD/MM/YYYY HH:MM:SS`, `DD/MM/YYYY HH:MM:SS AM/PM`, `YYYY-MM-DD HH:MM:SS.ffffff`, `other`) reading only the timestamp column in chunks. Initialize empty `data/manifest.yaml` (`schema_version: 1`, `artifacts: []`).

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_acquire.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/acquire.py data/manifest.yaml tests/ip1/test_acquire.py
git commit -m "feat(ip1): add SHA-256 data manifest manager and CSV timestamp auditor"
```

---

### Task 4: Dockerized Extractors A & B, Output-Only Patches, Provenance & TCP Semantics Audit

**Files:**
- Create: `docker/cicflowmeter/Dockerfile`, `docker/cicflowmeter/entrypoint.sh`, `docker/cicflowmeter/patches/README.md`, `docker/cicflowmeter/patches/*.patch`
- Create: `docs/superpowers/specs/tcp-boundary-semantics.md`
- Modify: `configs/ip1.yaml` (lock exact verified `commit_sha` for A and B)
- Create: `src/sezgi/ip1/extract.py`
- Test: `tests/ip1/test_extract.py`

**Interfaces:**
- Consumes: `IP1Config` (Task 1), `FeatureContract` (Task 2), `compute_sha256` (Task 3)
- Produces:
  - `ExtractorProvenance` (records `extractor_name`, `repo_url`, `commit_sha`, `docker_image_id`, `java_version`, `patch_hashes: dict[str, str]`, `jar_sha256`, `flow_timeout_s`, `activity_timeout_s`, `output_csv_sha256`)
  - `write_provenance(path: Path, records: list[ExtractorProvenance]) -> None`
  - `run_docker_extractor(image_tag: str, pcap_path: Path, output_dir: Path, flow_timeout_s: int, activity_timeout_s: int) -> Path`
  - `check_distrinet_consistency(b_df: pd.DataFrame, distrinet_df: pd.DataFrame, contract: FeatureContract, max_row_diff: float, min_feature_agree: float, features: list[str] | None = None) -> dict` (defaults `features` to `contract.feature_names()`; returns `passed: bool` and exact diff/agreement stats)
  - `report_unb_comparison(a_df: pd.DataFrame, unb_df: pd.DataFrame, contract: FeatureContract, features: list[str] | None = None) -> dict` (non-blocking diagnostic report)

- [ ] **Step 1: Inspect `GintsEngelen/CICFlowMeter` and `ahlashkari/CICFlowMeter` git history to pin exact commits and verify TCP boundary semantics**

Clone both repos into a temporary build dir (gitignored) or inspect via git to:
1. Identify the exact merge-base commit `COMMIT_A` in `ahlashkari/CICFlowMeter` from which `GintsEngelen/CICFlowMeter` forked, and the exact target commit `COMMIT_B` in `GintsEngelen/CICFlowMeter`.
2. Record `COMMIT_A` and `COMMIT_B` in `configs/ip1.yaml`.
3. Read `FlowGenerator.java` / `BasicFlow.java` in both commits and write `docs/superpowers/specs/tcp-boundary-semantics.md` documenting exact TCP FIN/RST/timeout/activity-timeout semantics, packet length definitions, and direction-assignment logic (Approval Condition 5).

- [ ] **Step 2: Author identical output-only / build-fix patches and parameterized `docker/cicflowmeter/Dockerfile`**

Create patches in `docker/cicflowmeter/patches/` applied identically to A and B:
- Build/dependency patch (Gradle/Maven jnetpcap local install & headless CLI target, if needed).
- Output-format patch appending `Start Epoch Us` and `End Epoch Us` computed directly from `BasicFlow`'s raw microsecond `flowStartTime` / `flowLastSeen` packet epoch timestamps (Review Focus #2: eliminates ADT/UTC timezone drift completely, without touching flow logic).
Verify via `git diff` inside the container build that ZERO flow-termination or feature-formula lines are modified; document every patch in `docker/cicflowmeter/patches/README.md`.
Create `docker/cicflowmeter/Dockerfile` (`FROM --platform=linux/amd64 ...`) and `entrypoint.sh` accepting explicit `FLOW_TIMEOUT_S=120` and `ACTIVITY_TIMEOUT_S=5`.

- [ ] **Step 3: Build both Docker images (`sezgi-cfm-a:pinned` and `sezgi-cfm-b:pinned`) and smoke-test on a generated 5-packet PCAP**

Generate a deterministic 5-packet TCP PCAP in `data/interim/smoke.pcap` using a short Python `dpkt` one-liner, then build and run both images:
```powershell
docker build --platform linux/amd64 --build-arg EXTRACTOR_NAME=extractor_a --build-arg REPO_URL=... --build-arg COMMIT_SHA=... -t sezgi-cfm-a:pinned docker/cicflowmeter
docker build --platform linux/amd64 --build-arg EXTRACTOR_NAME=extractor_b --build-arg REPO_URL=... --build-arg COMMIT_SHA=... -t sezgi-cfm-b:pinned docker/cicflowmeter
```
Expected: Both images build cleanly, emit CSV with `Start Epoch Us` and `End Epoch Us` in UTC epoch microseconds matching the smoke PCAP packets, and write `reports/ip1/extractor_provenance.json`.

- [ ] **Step 4: Write the failing tests in `tests/ip1/test_extract.py`**

```python
import pandas as pd
from pathlib import Path
from sezgi.ip1.contract import load_contract
from sezgi.ip1.extract import check_distrinet_consistency, report_unb_comparison

def test_distrinet_consistency_gate_passes_and_fails_at_spec_thresholds():
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    b_df = pd.DataFrame({
        "src_ip": ["10.0.0.1"] * 100, "src_port": list(range(1000, 1100)),
        "dst_ip": ["10.0.0.2"] * 100, "dst_port": [80] * 100, "protocol": [6] * 100,
        "start_epoch_us": [1_000_000 * i for i in range(100)],
        "flow_duration": [500.0] * 100, "tot_fwd_pkts": [5] * 100,
    })
    d_ok = b_df.copy()
    res_ok = check_distrinet_consistency(b_df, d_ok, contract, max_row_diff=0.01, min_feature_agree=0.99, features=["flow_duration", "tot_fwd_pkts"])
    assert res_ok["passed"] is True
    # Break >1% rows (2 rows dropped out of 100 = 2%)
    res_row_fail = check_distrinet_consistency(b_df, d_ok.iloc[:-2], contract, max_row_diff=0.01, min_feature_agree=0.99, features=["flow_duration", "tot_fwd_pkts"])
    assert res_row_fail["passed"] is False
    # Break 2% feature values -> 98% < 99%
    d_feat_bad = d_ok.copy()
    d_feat_bad.loc[[0, 1], "tot_fwd_pkts"] = 999
    res_feat_fail = check_distrinet_consistency(b_df, d_feat_bad, contract, max_row_diff=0.01, min_feature_agree=0.99, features=["flow_duration", "tot_fwd_pkts"])
    assert res_feat_fail["passed"] is False

def test_unb_comparison_is_non_blocking_report():
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    a_df = pd.DataFrame({"src_ip": ["10.0.0.1"], "src_port": [1234], "dst_ip": ["10.0.0.2"], "dst_port": [80], "protocol": [6], "start_epoch_us": [1_500_000_000_000_000], "tot_fwd_pkts": [4]})
    unb_df = pd.DataFrame({"src_ip": ["10.0.0.1"], "src_port": [1234], "dst_ip": ["10.0.0.2"], "dst_port": [80], "protocol": [6], "timestamp_minute": ["2017-07-05 08:42"], "tot_fwd_pkts": [9]})
    rep = report_unb_comparison(a_df, unb_df, contract, features=["tot_fwd_pkts"])
    assert rep["blocking"] is False
    assert "row_count_a" in rep and "row_count_unb" in rep
```

- [ ] **Step 5: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_extract.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 6: Implement `src/sezgi/ip1/extract.py`**

Implement Docker invocation wrapper, SHA-256 provenance recorder (`write_provenance`), blocking `check_distrinet_consistency` (computing `row_diff_ratio` and matched-flow feature agreement within contract tolerances), and non-blocking `report_unb_comparison`.

- [ ] **Step 7: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_extract.py -v`
Expected: `2 passed`

- [ ] **Step 8: Commit**

```powershell
git add docker/cicflowmeter docs/superpowers/specs/tcp-boundary-semantics.md configs/ip1.yaml src/sezgi/ip1/extract.py tests/ip1/test_extract.py
git commit -m "feat(ip1): add pinned docker extractors A/B, provenance tracking, and consistency gates"
```

---

### Task 5: DistriNet WTMC2021 Labeling Module

**Files:**
- Create: `configs/cicids2017_attack_windows.yaml`
- Create: `src/sezgi/ip1/label.py`
- Test: `tests/ip1/test_label.py`

**Interfaces:**
- Consumes: canonical B-flow DataFrame (Task 2)
- Produces:
  - `label_flows_distrinet(df: pd.DataFrame, day: str, schedule_path: Path) -> pd.DataFrame` (adds `label_multiclass: str` and `label_binary: str` (`"Benign"` | `"Attack"`), plus `is_attempted: bool`, faithfully reproducing `GintsEngelen/WTMC2021-Code` Wednesday + full-week rules without dropping `"Attempted"` information)

- [ ] **Step 1: Verify exact Wednesday (and full-week) attack windows, attacker/victim IPs, and `"Attempted"` payload rules from `GintsEngelen/WTMC2021-Code` and encode in `configs/cicids2017_attack_windows.yaml`**

Include all Wednesday attacks: `DoS slowloris`, `DoS Slowhttptest`, `DoS Hulk`, `DoS GoldenEye`, `Heartbleed`, their UTC epoch-µs time windows, attacker/victim IP pairs, and payload-requirement flags for `"<Attack> - Attempted"`.

- [ ] **Step 2: Write the failing tests in `tests/ip1/test_label.py`**

```python
from pathlib import Path
import pandas as pd
from sezgi.ip1.label import label_flows_distrinet

def test_wednesday_dos_hulk_successful_vs_attempted_and_benign():
    df = pd.DataFrame([
        # Successful DoS Hulk (attacker -> victim during Hulk window, payload > 0)
        {"src_ip": "172.16.0.1", "dst_ip": "192.168.10.50", "dst_port": 80, "protocol": 6,
         "start_epoch_us": 1_499_262_000_000_000, "totlen_fwd_pkts": 350, "totlen_bwd_pkts": 1200},
        # Attempted DoS Hulk (same window & IPs, zero forward payload)
        {"src_ip": "172.16.0.1", "dst_ip": "192.168.10.50", "dst_port": 80, "protocol": 6,
         "start_epoch_us": 1_499_262_001_000_000, "totlen_fwd_pkts": 0, "totlen_bwd_pkts": 0},
        # Benign traffic outside attacker IP
        {"src_ip": "192.168.10.5", "dst_ip": "192.168.10.50", "dst_port": 80, "protocol": 6,
         "start_epoch_us": 1_499_262_002_000_000, "totlen_fwd_pkts": 200, "totlen_bwd_pkts": 400},
    ])
    out = label_flows_distrinet(df, day="wednesday", schedule_path=Path("configs/cicids2017_attack_windows.yaml"))
    assert out.loc[0, "label_multiclass"] == "DoS Hulk"
    assert out.loc[0, "is_attempted"] == False
    assert out.loc[1, "label_multiclass"] == "DoS Hulk - Attempted"
    assert out.loc[1, "is_attempted"] == True
    assert out.loc[2, "label_multiclass"] == "Benign"
    assert out.loc[2, "label_binary"] == "Benign"
```

- [ ] **Step 3: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_label.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 4: Implement `src/sezgi/ip1/label.py`**

Load schedule YAML, match each flow against day windows on attacker/victim IP + port/protocol + `[start_epoch_us, end_epoch_us]`, apply DistriNet's payload-check rule for `" - Attempted"`, and emit `label_multiclass`, `label_binary`, and `is_attempted`. Preserve `"Attempted"` explicitly so İP2 decides binary mapping policy.

- [ ] **Step 5: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_label.py -v`
Expected: `1 passed`

- [ ] **Step 6: Commit**

```powershell
git add configs/cicids2017_attack_windows.yaml src/sezgi/ip1/label.py tests/ip1/test_label.py
git commit -m "feat(ip1): implement DistriNet WTMC2021 flow labeling with Attempted preservation"
```

---

### Task 6: Flow Matching (5-Tuple + ±1 s) & Unmatched Reason Taxonomy

**Files:**
- Create: `src/sezgi/ip1/match.py`
- Test: `tests/ip1/test_match.py`

**Interfaces:**
- Consumes: canonical A and B DataFrames with `flow_uid`, 5-tuple, `start_epoch_us`, `end_epoch_us` (Task 2), `match_window_s=1.0` (Task 1)
- Produces:
  - `MatchOutput` dataclass (`matched_pairs: pd.DataFrame`, `unmatched_a: pd.DataFrame`, `unmatched_b: pd.DataFrame`, `report: dict`)
  - `match_flows(df_a: pd.DataFrame, df_b: pd.DataFrame, match_window_s: float = 1.0) -> MatchOutput`
  - Columns on `matched_pairs`: `pair_id`, `flow_uid_a`, `flow_uid_b`, `direction_flip: bool`, `start_diff_us: float`, plus canonical 5-tuple & timestamps.
  - Columns on `unmatched_a` / `unmatched_b`: `unmatched_reason` in `{"tcp_appendix", "split_flow", "no_candidate", "time_out_of_window"}` and `parent_flow_uid_b` (when `tcp_appendix` or `split_flow`).

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_match.py`**

```python
import pandas as pd
from sezgi.ip1.match import match_flows

def _flow(uid, sip, sp, dip, dp, proto, start_s, end_s):
    return {"flow_uid": uid, "src_ip": sip, "src_port": sp, "dst_ip": dip, "dst_port": dp,
            "protocol": proto, "start_epoch_us": int(start_s * 1e6), "end_epoch_us": int(end_s * 1e6)}

def test_exact_match_direction_flip_and_tcp_appendix_classification():
    df_b = pd.DataFrame([
        _flow("b1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.0, 110.0),
        _flow("b2", "10.0.0.3", 6000, "10.0.0.4", 443, 6, 200.0, 205.0),
    ])
    df_a = pd.DataFrame([
        _flow("a1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.2, 105.0),   # matches b1
        _flow("a1_app", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 106.0, 109.5),  # TCP appendix inside b1
        _flow("a2_flip", "10.0.0.4", 443, "10.0.0.3", 6000, 6, 200.1, 205.0), # reversed 5-tuple -> direction_flip
    ])
    res = match_flows(df_a, df_b, match_window_s=1.0)
    assert res.report["match_rate_b"] == 1.0
    assert len(res.matched_pairs) == 2
    flip_row = res.matched_pairs.set_index("flow_uid_b").loc["b2"]
    assert bool(flip_row["direction_flip"]) is True
    assert len(res.unmatched_a) == 1
    assert res.unmatched_a.iloc[0]["unmatched_reason"] == "tcp_appendix"
    assert res.unmatched_a.iloc[0]["parent_flow_uid_b"] == "b1"

def test_reused_five_tuple_greedy_one_to_one_nearest_time():
    # Review Focus #4: reused 5-tuple must match 1:1 to nearest start_epoch_us within ±1s
    df_b = pd.DataFrame([
        _flow("b1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.0, 101.0),
        _flow("b2", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.8, 102.0),
    ])
    df_a = pd.DataFrame([
        _flow("a1", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.75, 101.9),
        _flow("a2", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 100.05, 101.0),
        _flow("a_far", "10.0.0.1", 5000, "10.0.0.2", 80, 6, 500.0, 501.0),
    ])
    res = match_flows(df_a, df_b, match_window_s=1.0)
    pairs = dict(zip(res.matched_pairs["flow_uid_b"], res.matched_pairs["flow_uid_a"]))
    assert pairs == {"b1": "a2", "b2": "a1"}
    assert res.unmatched_a.iloc[0]["unmatched_reason"] == "time_out_of_window"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_match.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/match.py`**

Index candidate A flows by exact 5-tuple (pass 1, `direction_flip=False`) and reversed 5-tuple (pass 2, `direction_flip=True`, remaining unmatched B & A only). Within each bucket, collect all candidate `(a_idx, b_idx, abs_diff_us)` with `abs_diff_us <= match_window_s * 1e6`, sort ascending by `abs_diff_us`, and assign greedily 1:1.
Classify unmatched A flows (checking both forward and reverse 5-tuple against B intervals):
- `tcp_appendix` if protocol == 6 (TCP) and `[a.start, a.end]` falls inside an existing B flow's `[b.start, b.end + 1e6]` (linking `parent_flow_uid_b`).
- `split_flow` if non-TCP or partially overlapping a B flow interval.
- `time_out_of_window` if same unordered 5-tuple exists in B outside ±1 s.
- `no_candidate` otherwise.
Classify unmatched B flows similarly (`time_out_of_window` vs `no_candidate`). Report `match_rate_b = len(matched_pairs) / len(df_b)` and `passes_s2 = match_rate_b >= 0.90`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_match.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/match.py tests/ip1/test_match.py
git commit -m "feat(ip1): implement 5-tuple ±1s greedy flow matcher and unmatched taxonomy"
```

---

### Task 7: Relative Discrepancy ($\delta_j$) Calculator & E3 Artifact Tracking

**Files:**
- Create: `src/sezgi/ip1/delta.py`
- Test: `tests/ip1/test_delta.py`

**Interfaces:**
- Consumes: `matched_pairs`, canonical A & B DataFrames, `FeatureContract` (Tasks 2, 6)
- Produces:
  - `DeltaOutput` dataclass (`deltas_long: pd.DataFrame`, `pair_flags: pd.DataFrame`, `feature_summary: pd.DataFrame`)
  - `compute_deltas(matched_pairs: pd.DataFrame, df_a: pd.DataFrame, df_b: pd.DataFrame, contract: FeatureContract, features: list[str] | None = None) -> DeltaOutput` (defaults `features` to `contract.feature_names()`)
  - `deltas_long` columns: `pair_id`, `feature`, `x_a`, `x_b`, `delta`, `exceeds_tolerance: bool`, `status` in `{"ok", "nan_a", "nan_b", "inf_a", "inf_b", "both_nonfinite", "sentinel_mismatch"}`.
  - `pair_flags` columns: `pair_id`, `has_delta_exceed: bool`, `n_features_exceed: int`, `max_delta: float`, `has_e3_nonfinite: bool`.

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_delta.py`**

```python
import math
from pathlib import Path
import numpy as np
import pandas as pd
from sezgi.ip1.contract import load_contract
from sezgi.ip1.delta import compute_deltas

def test_equation_1_and_nonfinite_and_sentinel_values_tracked_as_status():
    # Review Focus #3: Equation (1), NaN/Inf E3 artifacts, and -1 sentinel values
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    pairs = pd.DataFrame({"pair_id": ["p1", "p2", "p3"], "flow_uid_a": ["a1", "a2", "a3"], "flow_uid_b": ["b1", "b2", "b3"]})
    df_a = pd.DataFrame({"flow_uid": ["a1", "a2", "a3"], "tot_fwd_pkts": [10.0, 5.0, 5.0], "flow_byts_s": [100.0, np.inf, np.nan], "init_fwd_win_byts": [8192.0, -1.0, -1.0]})
    df_b = pd.DataFrame({"flow_uid": ["b1", "b2", "b3"], "tot_fwd_pkts": [8.0, 5.0, 5.0], "flow_byts_s": [100.0, 50.0, np.nan], "init_fwd_win_byts": [8192.0, 64240.0, -1.0]})
    res = compute_deltas(pairs, df_a, df_b, contract, features=["tot_fwd_pkts", "flow_byts_s", "init_fwd_win_byts"])
    d = res.deltas_long.set_index(["pair_id", "feature"])
    eps_pkt = contract.by_name()["tot_fwd_pkts"].epsilon
    assert math.isclose(d.loc[("p1", "tot_fwd_pkts"), "delta"], abs(10.0 - 8.0) / (8.0 + eps_pkt), rel_tol=1e-9)
    assert bool(d.loc[("p1", "tot_fwd_pkts"), "exceeds_tolerance"]) is True
    assert d.loc[("p2", "flow_byts_s"), "status"] == "inf_a"
    assert pd.isna(d.loc[("p2", "flow_byts_s"), "delta"])
    assert bool(d.loc[("p2", "flow_byts_s"), "exceeds_tolerance"]) is True
    assert d.loc[("p3", "flow_byts_s"), "status"] == "both_nonfinite"
    assert d.loc[("p2", "init_fwd_win_byts"), "status"] == "sentinel_mismatch"
    assert d.loc[("p3", "init_fwd_win_byts"), "status"] == "ok"
    assert bool(d.loc[("p3", "init_fwd_win_byts"), "exceeds_tolerance"]) is False
    pf = res.pair_flags.set_index("pair_id")
    assert bool(pf.loc["p2", "has_e3_nonfinite"]) is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_delta.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/delta.py`**

Vectorize per feature over aligned A and B series:
- Detect non-finite values first (`nan_a`, `nan_b`, `inf_a`, `inf_b`, `both_nonfinite`) leaving `delta = NaN` and marking `exceeds_tolerance = True` whenever exactly one side is non-finite (or both differ in non-finite kind).
- Detect sentinel values (`spec.sentinel_values`): equal sentinels → `status="ok", delta=0.0, exceeds_tolerance=False`; one side sentinel and the other real → `status="sentinel_mismatch", delta=NaN, exceeds_tolerance=True`.
- For finite non-sentinel pairs: compute $\delta_j = |x_j^A - x_j^B| / (|x_j^B| + \varepsilon_j)$ and `exceeds_tolerance = |x_a - x_b| > max(spec.tolerance_abs, spec.tolerance_rel * max(|x_a|, |x_b|))`.
- Aggregate `pair_flags` and `feature_summary`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_delta.py -v`
Expected: `1 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/delta.py tests/ip1/test_delta.py
git commit -m "feat(ip1): implement equation-1 delta calculator and E3 non-finite tracking"
```

---

### Task 8: Session Grouping & Leakage-Free Temporal Split Manifest

**Files:**
- Create: `src/sezgi/ip1/split.py`
- Test: `tests/ip1/test_split.py`

**Interfaces:**
- Consumes: labeled B flows, matched A pairs, unmatched A flows (`parent_flow_uid_b`), `split_ratios=(0.60, 0.20, 0.20)`, `session_gap_s` (Tasks 1, 5, 6)
- Produces:
  - `assign_session_groups(flows: pd.DataFrame, session_gap_s: float = 5.0) -> pd.Series` (returns `group_id` per `flow_uid`, merging overlapping or contiguous intervals within `session_gap_s` on the same unordered 5-tuple AND linking any `parent_flow_uid_b` appendixes into the same group)
  - `create_split_manifest(df_b: pd.DataFrame, matched_pairs: pd.DataFrame, unmatched_a: pd.DataFrame, split_ratios: tuple[float, float, float], session_gap_s: float, random_seed: int, input_hashes: dict[str, str]) -> tuple[pd.DataFrame, dict]`
  - `verify_no_group_leakage(manifest_df: pd.DataFrame) -> None` (raises `AssertionError` if any `group_id` appears in >1 split or any pair's A & B have different splits)

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_split.py`**

```python
import pandas as pd
import pytest
from sezgi.ip1.split import create_split_manifest, verify_no_group_leakage

def test_distant_same_five_tuple_sessions_stay_separate_while_contiguous_merge():
    # Review Focus #4: contiguous/overlapping flows merge; hours-apart sessions stay separate
    rows_b = []
    for i in range(10):
        t0 = 1_000 + i * 3600  # 1 hour apart -> 10 separate sessions on same 5-tuple
        rows_b.append({"flow_uid": f"b{i}", "src_ip": "10.0.0.1", "src_port": 5000, "dst_ip": "10.0.0.2", "dst_port": 80,
                       "protocol": 6, "start_epoch_us": t0 * 1_000_000, "end_epoch_us": (t0 + 10) * 1_000_000, "label_multiclass": "Benign"})
    # Add a contiguous continuation 2s after b0 -> must join b0's group
    rows_b.append({"flow_uid": "b0_cont", "src_ip": "10.0.0.1", "src_port": 5000, "dst_ip": "10.0.0.2", "dst_port": 80,
                   "protocol": 6, "start_epoch_us": 1_012 * 1_000_000, "end_epoch_us": 1_020 * 1_000_000, "label_multiclass": "Benign"})
    df_b = pd.DataFrame(rows_b)
    matched = pd.DataFrame({"pair_id": ["p0"], "flow_uid_a": ["a0"], "flow_uid_b": ["b0"]})
    unmatched_a = pd.DataFrame({"flow_uid": ["a0_app"], "src_ip": ["10.0.0.1"], "src_port": [5000], "dst_ip": ["10.0.0.2"], "dst_port": [80],
                                "protocol": [6], "start_epoch_us": [1_005 * 1_000_000], "end_epoch_us": [1_009 * 1_000_000],
                                "unmatched_reason": ["tcp_appendix"], "parent_flow_uid_b": ["b0"]})
    manifest_df, meta = create_split_manifest(df_b, matched, unmatched_a, (0.60, 0.20, 0.20), session_gap_s=5.0, random_seed=42, input_hashes={"b": "abc"})
    verify_no_group_leakage(manifest_df)
    idx = manifest_df.set_index("flow_uid")
    assert idx.loc["b0", "group_id"] == idx.loc["b0_cont", "group_id"] == idx.loc["a0", "group_id"] == idx.loc["a0_app", "group_id"]
    assert idx.loc["b0", "group_id"] != idx.loc["b5", "group_id"]
    # Temporal order preserved within Benign: train start <= val start <= test start
    b_only = manifest_df[manifest_df["extractor"] == "extractor_b"].merge(df_b[["flow_uid", "start_epoch_us"]], on="flow_uid")
    assert b_only[b_only["split"] == "train"]["start_epoch_us"].max() < b_only[b_only["split"] == "val"]["start_epoch_us"].min()
    assert b_only[b_only["split"] == "val"]["start_epoch_us"].max() < b_only[b_only["split"] == "test"]["start_epoch_us"].min()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_split.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/split.py`**

Canonicalize unordered 5-tuple (`min((sip, sp), (dip, dp)), max((sip, sp), (dip, dp)), proto`), sort intervals by `start_epoch_us`, merge intervals where `next_start <= current_max_end + session_gap_s * 1e6`, and unify matched A and `parent_flow_uid_b` appendixes via union-find. Compute each group's majority `label_multiclass` (recording `multi_label_groups` count in metadata) and earliest `group_start_us`. Within each majority label, sort groups ascending by `group_start_us` and slice into `train` / `val` / `test` by cumulative B-flow count matching `(0.60, 0.20, 0.20)`. Implement `verify_no_group_leakage`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_split.py -v`
Expected: `1 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/split.py tests/ip1/test_split.py
git commit -m "feat(ip1): implement leakage-free session grouping and temporal split manifest"
```

---

### Task 9: Separated Unbiased & Error-Enriched Stratified Sampling

**Files:**
- Create: `src/sezgi/ip1/sample.py`
- Test: `tests/ip1/test_sample.py`

**Interfaces:**
- Consumes: `matched_pairs`, `pair_flags` (`has_delta_exceed`), `manifest_df` (`split`), labeled `df_b` (`label_multiclass`, `protocol`), `unmatched_a` (Tasks 5–8)
- Produces:
  - `SampleOutput` dataclass (`sampled_pairs: pd.DataFrame`, `sampled_appendixes: pd.DataFrame`, `report: dict`)
  - `build_verification_sample(matched_pairs: pd.DataFrame, pair_flags: pd.DataFrame, manifest_df: pd.DataFrame, df_b: pd.DataFrame, unmatched_a: pd.DataFrame, min_total: int = 1000, test_unbiased_min: int = 300, test_delta_exceed_target: int = 100, appendix_sample_max: int = 50, random_seed: int = 42) -> SampleOutput`
  - `sampled_pairs` contains explicit `sample_kind` in `{"unbiased", "error_enriched"}` (Approval Condition 4: strictly separated!).
  - `report` explicitly records `test_delta_exceed_achieved`, `test_delta_exceed_shortfall` (transparent shortfall reporting when < 100 exist).

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_sample.py`**

```python
import pandas as pd
from sezgi.ip1.sample import build_verification_sample

def _make_synthetic_pool(n_test_exceed: int):
    rows_b, pairs, flags, manifest = [], [], [], []
    for i in range(1500):
        split = "train" if i < 900 else ("val" if i < 1200 else "test")
        label = "DoS Hulk" if i % 3 == 0 else "Benign"
        proto = 6 if i % 5 != 0 else 17
        uid_b, uid_a, pid = f"b{i}", f"a{i}", f"p{i}"
        rows_b.append({"flow_uid": uid_b, "label_multiclass": label, "protocol": proto})
        pairs.append({"pair_id": pid, "flow_uid_a": uid_a, "flow_uid_b": uid_b})
        exceed = (split == "test" and (i - 1200) < n_test_exceed) or (split != "test" and i % 4 == 0)
        flags.append({"pair_id": pid, "has_delta_exceed": exceed})
        manifest.append({"flow_uid": uid_b, "extractor": "extractor_b", "group_id": f"g{i}", "split": split})
    unmatched_a = pd.DataFrame({"flow_uid": ["app1", "app2"], "unmatched_reason": ["tcp_appendix", "tcp_appendix"]})
    return pd.DataFrame(pairs), pd.DataFrame(flags), pd.DataFrame(manifest), pd.DataFrame(rows_b), unmatched_a

def test_sampling_separates_unbiased_and_error_enriched_and_hits_targets():
    args = _make_synthetic_pool(n_test_exceed=140)
    out = build_verification_sample(*args, min_total=1000, test_unbiased_min=300, test_delta_exceed_target=100, random_seed=42)
    sp = out.sampled_pairs
    assert len(sp) >= 1000
    assert set(sp["sample_kind"].unique()) <= {"unbiased", "error_enriched"}
    test_unbiased = sp[(sp["split"] == "test") & (sp["sample_kind"] == "unbiased")]
    assert len(test_unbiased) >= 300
    test_exceed = sp[(sp["split"] == "test") & (sp["has_delta_exceed"])]
    assert len(test_exceed) >= 100
    assert out.report["test_delta_exceed_shortfall"] == 0

def test_sampling_reports_transparent_shortfall_when_fewer_than_100_exceed_exist():
    args = _make_synthetic_pool(n_test_exceed=25)
    out = build_verification_sample(*args, min_total=1000, test_unbiased_min=300, test_delta_exceed_target=100, random_seed=42)
    assert out.report["test_delta_exceed_achieved"] == 25
    assert out.report["test_delta_exceed_shortfall"] == 75
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_sample.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/sample.py`**

Three deterministic stages using `np.random.default_rng(random_seed)`:
1. **`unbiased` test stratum:** Draw `min(test_unbiased_min, len(test_pool))` pairs from `test` stratified ONLY by `(label_multiclass, protocol_bucket)` (NO `has_delta_exceed` conditioning, preserving natural distribution), tagging `sample_kind = "unbiased"`.
2. **`error_enriched` test top-up:** Count how many `unbiased` test pairs already have `has_delta_exceed == True`. If below `test_delta_exceed_target`, sample the remaining needed count from remaining `test` pairs with `has_delta_exceed == True` and tag `sample_kind = "error_enriched"`. Record exact `test_delta_exceed_achieved` and `test_delta_exceed_shortfall` transparently.
3. **Train/val stratified allocation:** Draw remaining pairs needed to reach `>= min_total` across `train` and `val`, stratified by `(split, label_multiclass, has_delta_exceed, protocol_bucket)` (taking all pairs from rare strata ≤ 5), tagged `unbiased` for natural strata or `error_enriched` for delta-conditioned top-ups, plus up to `appendix_sample_max` `tcp_appendix` rows from `unmatched_a`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_sample.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/sample.py tests/ip1/test_sample.py
git commit -m "feat(ip1): add stratified sampler separating unbiased and error-enriched test sets"
```

---

### Task 10: Independent `dpkt` Single-Pass PCAP Reader, Feature Recomputer & TCP Boundary Auditor

**Files:**
- Create: `src/sezgi/ip1/pcap_reader.py`
- Create: `src/sezgi/ip1/reference_features.py`
- Test: `tests/ip1/test_pcap_verification.py`

**Interfaces:**
- Consumes: `FeatureContract` (Task 2), `tcp-boundary-semantics.md` (Task 4), sampled flow windows `(flow_uid, src_ip, src_port, dst_ip, dst_port, protocol, start_epoch_us, end_epoch_us)` (Task 9)
- Produces:
  - `PacketRecord` (frozen dataclass: `ts_us: int`, `src_ip: str`, `src_port: int`, `dst_ip: str`, `dst_port: int`, `protocol: int`, `ip_len: int`, `ip_hdr_len: int`, `l4_hdr_len: int`, `payload_len: int`, `tcp_flags: int`, `tcp_win: int`)
  - `extract_packets_for_windows(pcap_path: Path, windows: pd.DataFrame, pad_us: int = 1_000_000) -> tuple[dict[str, list[PacketRecord]], dict]` (single-pass `dpkt` reader returning per-`flow_uid` packet lists + scan stats including skipped non-IPv4/malformed frame counts)
  - `recompute_flow_features(packets: list[PacketRecord], flow_meta: dict, contract: FeatureContract, flow_timeout_s: int = 120, activity_timeout_s: int = 5) -> dict` (returns `features: dict[str, float]`, `self_check_passed: bool`, `self_check_errors: list[str]`, `boundary_ok: bool`, `boundary_violation_type: str | None`)

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_pcap_verification.py`**

Include helper building a real in-memory/temp `.pcap` with `dpkt.pcap.Writer` containing:
1. A clean bidirectional TCP handshake + data + mutual FIN/ACK flow (in UTC epoch µs, testing Review Focus #2).
2. A TCP flow truncated prematurely on first FIN (must trigger `boundary_ok == False`, `boundary_violation_type == "premature_single_fin"`).
3. A VLAN-tagged (802.1Q) TCP packet, an ARP frame, and a truncated garbage Ethernet frame (Review Focus #5).

```python
from pathlib import Path
import dpkt
import pandas as pd
from sezgi.ip1.contract import load_contract
from sezgi.ip1.pcap_reader import extract_packets_for_windows
from sezgi.ip1.reference_features import recompute_flow_features

def test_pcap_reader_skips_non_ipv4_vlan_and_malformed_frames_without_crashing(tmp_path: Path):
    # Review Focus #5 + #2 (UTC epoch microsecond alignment)
    pcap_path = _write_synthetic_pcap(tmp_path / "test.pcap")
    windows = pd.DataFrame([{
        "flow_uid": "f_clean", "src_ip": "10.0.0.1", "src_port": 50000,
        "dst_ip": "10.0.0.2", "dst_port": 80, "protocol": 6,
        "start_epoch_us": 1_500_000_000_000_000, "end_epoch_us": 1_500_000_005_000_000,
    }])
    pkts_by_flow, stats = extract_packets_for_windows(pcap_path, windows)
    assert stats["skipped_non_ipv4"] >= 1
    assert stats["skipped_malformed"] >= 1
    assert len(pkts_by_flow["f_clean"]) == 6  # includes unwrapped 802.1Q VLAN packet

def test_reference_recomputes_features_and_audits_tcp_boundaries_independently(tmp_path: Path):
    contract = load_contract(Path("contracts/feature_contract.yaml"))
    pcap_path = _write_synthetic_pcap(tmp_path / "test.pcap")
    windows = pd.DataFrame([
        {"flow_uid": "f_clean", "src_ip": "10.0.0.1", "src_port": 50000, "dst_ip": "10.0.0.2", "dst_port": 80,
         "protocol": 6, "start_epoch_us": 1_500_000_000_000_000, "end_epoch_us": 1_500_000_005_000_000},
        {"flow_uid": "f_early_fin", "src_ip": "10.0.0.1", "src_port": 50000, "dst_ip": "10.0.0.2", "dst_port": 80,
         "protocol": 6, "start_epoch_us": 1_500_000_000_000_000, "end_epoch_us": 1_500_000_003_000_000},
    ])
    pkts_by_flow, _ = extract_packets_for_windows(pcap_path, windows)
    res_clean = recompute_flow_features(pkts_by_flow["f_clean"], windows.iloc[0].to_dict(), contract)
    assert res_clean["self_check_passed"] is True
    assert res_clean["boundary_ok"] is True
    assert res_clean["features"]["tot_fwd_pkts"] == 3
    assert res_clean["features"]["tot_bwd_pkts"] == 3
    assert res_clean["features"]["fin_flag_cnt"] == 2
    res_early = recompute_flow_features(pkts_by_flow["f_early_fin"], windows.iloc[1].to_dict(), contract)
    assert res_early["boundary_ok"] is False
    assert res_early["boundary_violation_type"] == "premature_single_fin"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_pcap_verification.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/pcap_reader.py` and `src/sezgi/ip1/reference_features.py`**

- `pcap_reader.py`: build an O(1) lookup dict mapping unordered 5-tuple → list of `(flow_uid, start_us, end_us, pad_end_us)` where `pad_end_us = end_us + pad_us`. Stream `dpkt.pcap.Reader` in one pass, collecting packets with `start_us <= ts_us <= pad_end_us` into `pkts_by_flow[flow_uid]`; handle Ethernet (`DLT_EN10MB`), Linux SLL (`DLT_LINUX_SLL`), and 802.1Q VLAN headers; wrap parsing in `try/except (dpkt.UnpackError, ValueError)` incrementing `skipped_malformed` / `skipped_non_ipv4`. Match timestamps strictly in integer UTC microseconds `int(round(ts * 1_000_000))`.
- `reference_features.py`: partition `packets` into `in_window = [p for p in packets if start_us <= p.ts_us <= end_us]` (for feature recomputation on each extractor's own boundaries) and `post_window = [p for p in packets if p.ts_us > end_us]` (for independent boundary audit). Compute all `verifiable: true` features on `in_window` purely from `contracts/feature_contract.yaml` definitions, run internal consistency checks (`tot_pkts == tot_fwd_pkts + tot_bwd_pkts`, `totlen == totlen_fwd + totlen_bwd`, `min <= mean <= max`), and audit TCP termination across `in_window + post_window` (`mutual_fin`, `rst_in_either_direction`, `post_close_packets`, `timeout_exceeded`, `premature_single_fin`) aligned with `docs/superpowers/specs/tcp-boundary-semantics.md`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_pcap_verification.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/pcap_reader.py src/sezgi/ip1/reference_features.py tests/ip1/test_pcap_verification.py
git commit -m "feat(ip1): implement single-pass dpkt verifier and independent TCP boundary auditor"
```

---

### Task 11: Three-Way Adjudication & Verified-Error Labeling

**Files:**
- Create: `src/sezgi/ip1/adjudicate.py`
- Test: `tests/ip1/test_adjudicate.py`

**Interfaces:**
- Consumes: `FeatureContract` (Task 2), recomputed reference outputs for A and B (Task 10)
- Produces:
  - `AdjudicationOutput` dataclass (`verified_errors: pd.DataFrame`, `pair_verification_summary: pd.DataFrame`, `feature_report: pd.DataFrame`, `verified_pair_count: int`, `features_needing_review: list[str]`)
  - `adjudicate_value(x_a: float, x_b: float, x_ref_a: float, x_ref_b: float, spec: FeatureSpec) -> dict`
  - `run_adjudication(sampled_pairs: pd.DataFrame, df_a: pd.DataFrame, df_b: pd.DataFrame, ref_a: dict[str, dict], ref_b: dict[str, dict], contract: FeatureContract, needs_review_threshold: float = 0.05) -> AdjudicationOutput`
  - Adjudication labels: `both_correct`, `a_error`, `b_error`, `both_error_agree` (tagged `needs_review=True`), `three_way_disagree` (tagged `needs_review=True`), `unverifiable`.

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_adjudicate.py`**

```python
from pathlib import Path
import numpy as np
from sezgi.ip1.adjudicate import adjudicate_value
from sezgi.ip1.contract import load_contract

def test_five_way_adjudication_and_needs_review_rules():
    spec = load_contract(Path("contracts/feature_contract.yaml")).by_name()["tot_fwd_pkts"]
    assert adjudicate_value(10, 10, 10, 10, spec)["adjudication"] == "both_correct"
    assert adjudicate_value(12, 10, 10, 10, spec)["adjudication"] == "a_error"
    assert adjudicate_value(10, 12, 10, 10, spec)["adjudication"] == "b_error"
    both_agree = adjudicate_value(12, 12, 10, 10, spec)
    assert both_agree["adjudication"] == "both_error_agree"
    assert both_agree["needs_review"] is True
    assert both_agree["usable_as_error_label"] is False
    three_way = adjudicate_value(12, 15, 10, 10, spec)
    assert three_way["adjudication"] == "three_way_disagree"
    assert three_way["needs_review"] is True
    assert three_way["usable_as_error_label"] is False

def test_adjudication_handles_nonfinite_and_sentinel_values():
    # Review Focus #3
    contract = load_contract(Path("contracts/feature_contract.yaml")).by_name()
    rate_spec = contract["flow_byts_s"]
    res_inf = adjudicate_value(np.inf, 0.0, 0.0, 0.0, rate_spec)
    assert res_inf["adjudication"] == "a_error"
    win_spec = contract["init_fwd_win_byts"]
    res_sent = adjudicate_value(-1.0, 64240.0, 64240.0, 64240.0, win_spec)
    assert res_sent["adjudication"] == "a_error"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_adjudicate.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/adjudicate.py`**

Compare `x_a` against `x_ref_a` and `x_b` against `x_ref_b` using `spec.tolerance_abs`, `spec.tolerance_rel`, non-finite checks, and sentinel rules. Emit `both_error_agree` / `three_way_disagree` with `needs_review = True, usable_as_error_label = False`.
Count a pair as S3-verified ONLY if both `ref_a[uid_a]["self_check_passed"]` and `ref_b[uid_b]["self_check_passed"]` are `True` AND every `verifiable: true` feature succeeded. Flag any feature whose `needs_review` rate exceeds `needs_review_threshold` (`0.05`) in `features_needing_review`.

- [ ] **Step 4: Run test to verify it passes**

Run: `conda run -n sezgi pytest tests/ip1/test_adjudicate.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```powershell
git add src/sezgi/ip1/adjudicate.py tests/ip1/test_adjudicate.py
git commit -m "feat(ip1): implement 5-way adjudication, needs_review gating, and S3 verification count"
```

---

### Task 12: B-Centric Downstream Dataset Assembler, Pilot CLI & Pilot Execution Gate

**Files:**
- Create: `src/sezgi/ip1/dataset.py`
- Create: `src/sezgi/ip1/cli.py`
- Test: `tests/ip1/test_dataset_and_cli.py`
- Generated (pilot run): `reports/ip1/pilot_gate_report.json`, `reports/ip1/match_report.json`, `reports/ip1/verification_report.json`, `reports/ip1/extractor_provenance.json`, `data/splits/pilot_wednesday_split_manifest.csv.gz`

**Interfaces:**
- Consumes: outputs of Tasks 1–11
- Produces:
  - `assemble_b_centric_dataset(df_b, df_a, matched_pairs, pair_flags, manifest_df, sampled_pairs, pair_verification_summary, unmatched_a) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]`
    - Primary B-centric table (`b_centric_dataset.parquet`): all B columns + `pair_id`, `flow_uid_a`, `direction_flip`, `has_delta_exceed`, `n_features_exceed`, `max_delta`, `has_e3_nonfinite`, `group_id`, `split`, `sample_kind` (`unbiased` | `error_enriched` | `not_sampled`), `verification_status` (`verified_clean`, `verified_b_error`, `verified_needs_review`, `unverified`), `boundary_ok_b`, `boundary_violation_type_b` — strictly distinguishing verified clean reference from unverified B records (Approval Condition 6).
    - Linked matched-A table (`matched_a_features.parquet`): canonical A features keyed by `pair_id` and `flow_uid_b` (joined with `deltas.parquet` and `verified_errors.parquet` on `pair_id`).
    - Separate E2 table (`unmatched_a_e2.parquet`): unmatched A fragments linked to `group_id`, `split`, `parent_flow_uid_b`, and `unmatched_reason`.
  - CLI entrypoint `python -m sezgi.ip1` with subcommands: `audit-data`, `extract`, `run-pilot` (runs full pilot pipeline and writes `reports/ip1/pilot_gate_report.json` evaluating S1–S5 + B ↔ DistriNet gate).

- [ ] **Step 1: Write the failing tests in `tests/ip1/test_dataset_and_cli.py`**

```python
import pandas as pd
from sezgi.ip1.dataset import assemble_b_centric_dataset

def test_b_centric_dataset_distinguishes_verified_clean_from_unverified_b():
    # Approval Condition 6: verified clean reference vs unverified B records explicitly separated
    df_b = pd.DataFrame([
        {"flow_uid": "b1", "flow_duration": 100.0, "label_multiclass": "Benign", "label_binary": "Benign"},
        {"flow_uid": "b2", "flow_duration": 200.0, "label_multiclass": "DoS Hulk", "label_binary": "Attack"},
        {"flow_uid": "b3", "flow_duration": 300.0, "label_multiclass": "Benign", "label_binary": "Benign"},
    ])
    df_a = pd.DataFrame([
        {"flow_uid": "a1", "flow_duration": 100.0},
        {"flow_uid": "a2", "flow_duration": 250.0},
    ])
    matched = pd.DataFrame([
        {"pair_id": "p1", "flow_uid_a": "a1", "flow_uid_b": "b1", "direction_flip": False},
        {"pair_id": "p2", "flow_uid_a": "a2", "flow_uid_b": "b2", "direction_flip": False},
    ])
    pair_flags = pd.DataFrame([
        {"pair_id": "p1", "has_delta_exceed": False, "n_features_exceed": 0, "max_delta": 0.0, "has_e3_nonfinite": False},
        {"pair_id": "p2", "has_delta_exceed": True, "n_features_exceed": 1, "max_delta": 0.25, "has_e3_nonfinite": False},
    ])
    manifest = pd.DataFrame([
        {"flow_uid": "b1", "extractor": "extractor_b", "group_id": "g1", "split": "test"},
        {"flow_uid": "b2", "extractor": "extractor_b", "group_id": "g2", "split": "test"},
        {"flow_uid": "b3", "extractor": "extractor_b", "group_id": "g3", "split": "train"},
        {"flow_uid": "a_app", "extractor": "extractor_a", "group_id": "g1", "split": "test"},
    ])
    sampled = pd.DataFrame([
        {"pair_id": "p1", "sample_kind": "unbiased"},
        {"pair_id": "p2", "sample_kind": "error_enriched"},
    ])
    verif = pd.DataFrame([
        {"pair_id": "p1", "s3_verified": True, "b_has_error": False, "has_needs_review": False, "boundary_ok_b": True},
        {"pair_id": "p2", "s3_verified": True, "b_has_error": True, "has_needs_review": False, "boundary_ok_b": True},
    ])
    unmatched_a = pd.DataFrame([{"flow_uid": "a_app", "unmatched_reason": "tcp_appendix", "parent_flow_uid_b": "b1"}])

    b_ds, a_linked_ds, e2_ds = assemble_b_centric_dataset(df_b, df_a, matched, pair_flags, manifest, sampled, verif, unmatched_a)
    idx = b_ds.set_index("flow_uid")
    assert idx.loc["b1", "verification_status"] == "verified_clean"
    assert idx.loc["b1", "sample_kind"] == "unbiased"
    assert idx.loc["b2", "verification_status"] == "verified_b_error"
    assert idx.loc["b2", "sample_kind"] == "error_enriched"
    assert idx.loc["b3", "verification_status"] == "unverified"
    assert idx.loc["b3", "sample_kind"] == "not_sampled"
    assert set(a_linked_ds["pair_id"]) == {"p1", "p2"}
    assert len(e2_ds) == 1 and e2_ds.iloc[0]["split"] == "test"

def test_cli_help_and_subcommands_registered():
    from sezgi.ip1.cli import build_parser
    parser = build_parser()
    args = parser.parse_args(["run-pilot", "--config", "configs/ip1.yaml"])
    assert args.command == "run-pilot"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `conda run -n sezgi pytest tests/ip1/test_dataset_and_cli.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement `src/sezgi/ip1/dataset.py` and `src/sezgi/ip1/cli.py`**

- `dataset.py`: left-join `df_b` with `matched_pairs`, `pair_flags`, `manifest_df` (B rows), `sampled_pairs`, and `pair_verification_summary`; assign `verification_status` deterministically:
  - not sampled or `s3_verified == False` → `"unverified"`
  - `has_needs_review == True` → `"verified_needs_review"`
  - `b_has_error == True` or `boundary_ok_b == False` → `"verified_b_error"`
  - otherwise → `"verified_clean"`
- `cli.py`: `argparse` CLI invoking each step cleanly, stopping immediately if B ↔ DistriNet blocking gate fails, and emitting `reports/ip1/pilot_gate_report.json` summarizing S1–S5, `test_unbiased_count`, `test_delta_exceed_achieved`, `test_delta_exceed_shortfall`, `features_needing_review`, and `all_pilot_gates_passed`.

- [ ] **Step 4: Run full unit test suite**

Run: `conda run -n sezgi pytest tests/ip1/ -v`
Expected: All tests PASS with 0 failures.

- [ ] **Step 5: Commit code & tests**

```powershell
git add src/sezgi/ip1/dataset.py src/sezgi/ip1/cli.py tests/ip1/test_dataset_and_cli.py
git commit -m "feat(ip1): add B-centric dataset assembler and pilot CLI pipeline"
```

- [ ] **Step 6: Execute Pilot Run on `Wednesday-WorkingHours.pcap` and Verify All Gates**

1. Acquire `Wednesday-WorkingHours.pcap`, UNB Wednesday `GeneratedLabelledFlows` CSV, and DistriNet Wednesday CSV into `data/raw/wednesday/`; register SHA-256 hashes in `data/manifest.yaml`.
2. Run `conda run -n sezgi python -m sezgi.ip1 run-pilot --config configs/ip1.yaml`.
3. Inspect `reports/ip1/pilot_gate_report.json` and confirm:
   - B ↔ DistriNet gate passed (`row_diff <= 0.01`, `feature_agree >= 0.99`)
   - S2 passed (`match_rate_b >= 0.90`)
   - S3 passed (`verified_pair_count >= 1000`, `test_unbiased >= 300`, `test_delta_exceed` achieved or transparently reported)
   - S5 passed (zero group leakage)
   - `features_needing_review` reviewed if non-empty
4. Commit the lightweight git-tracked artifacts (`data/manifest.yaml`, `data/splits/pilot_wednesday_split_manifest.csv.gz`, `reports/ip1/*.json`).
5. **Stop for team review before expanding to Monday, Tuesday, Thursday, and Friday.**
