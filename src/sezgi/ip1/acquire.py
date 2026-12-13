"""SHA-256 dataset manifest management and published CSV timestamp auditing."""

from __future__ import annotations

import csv
import hashlib
import re
from collections import Counter
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

_CHUNK_SIZE_BYTES = 4 * 1024 * 1024

_TIMESTAMP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dmy_hm_no_seconds", re.compile(r"^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}$")),
    ("dmy_hms_24h", re.compile(r"^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}$")),
    ("dmy_hms_ampm", re.compile(r"^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[APap][Mm]$")),
    ("dmy_hm_ampm", re.compile(r"^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+[APap][Mm]$")),
    ("iso_datetime", re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")),
)


class FileManifestEntry(BaseModel):
    """Immutable provenance record for a single acquired raw dataset artifact."""

    model_config = ConfigDict(frozen=True)

    artifact_id: str
    relative_path: str
    source_url: str
    downloaded_at_utc: str
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    day: Literal["monday", "tuesday", "wednesday", "thursday", "friday"]
    kind: Literal["pcap", "unb_csv", "distrinet_csv"]


class DataManifest(BaseModel):
    """Top-level data manifest stored in Git (without binary data files)."""

    schema_version: int = 1
    artifacts: list[FileManifestEntry] = Field(default_factory=list)


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest streaming in 4 MiB chunks for multi-GB PCAP files."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def load_manifest(manifest_path: Path) -> DataManifest:
    """Load an existing data manifest or return an empty manifest if absent."""
    if not manifest_path.exists():
        return DataManifest()
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not raw:
        return DataManifest()
    return DataManifest.model_validate(raw)


def register_artifact(manifest_path: Path, entry: FileManifestEntry) -> None:
    """Insert or replace a manifest artifact entry by artifact_id."""
    manifest = load_manifest(manifest_path)
    filtered = [item for item in manifest.artifacts if item.artifact_id != entry.artifact_id]
    filtered.append(entry)
    filtered.sort(key=lambda item: item.artifact_id)
    updated = DataManifest(schema_version=manifest.schema_version, artifacts=filtered)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        yaml.safe_dump(updated.model_dump(mode="json"), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )


def verify_manifest(manifest_path: Path, data_root: Path) -> list[str]:
    """Verify file existence, size, and SHA-256 digest for every registered artifact."""
    manifest = load_manifest(manifest_path)
    errors: list[str] = []
    for entry in manifest.artifacts:
        target = data_root / entry.relative_path
        if not target.exists():
            errors.append(f"[{entry.artifact_id}] Missing file: {target}")
            continue
        actual_size = target.stat().st_size
        if actual_size != entry.size_bytes:
            errors.append(
                f"[{entry.artifact_id}] Size mismatch: expected {entry.size_bytes}, got {actual_size}"
            )
            continue
        actual_sha = compute_sha256(target)
        if actual_sha.lower() != entry.sha256.lower():
            errors.append(
                f"[{entry.artifact_id}] SHA256 mismatch: expected {entry.sha256}, got {actual_sha}"
            )
    return errors


def _classify_timestamp(value: str) -> str:
    for label, pattern in _TIMESTAMP_PATTERNS:
        if pattern.match(value):
            return label
    return "unrecognized"


def audit_csv_timestamps(
    csv_path: Path,
    column: str = "Timestamp",
    sample_limit: int | None = None,
) -> dict[str, object]:
    """Audit Timestamp column formats, missing seconds, and AM/PM usage in a published CSV."""
    pattern_counts: Counter[str] = Counter()
    examples: dict[str, str] = {}
    total_rows = 0

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        raw_header = next(reader, None)
        if raw_header is None:
            raise ValueError(f"CSV file is empty: {csv_path}")
        stripped_header = [col.strip() for col in raw_header]
        if column not in stripped_header:
            raise ValueError(f"Column '{column}' not found in {csv_path}: {stripped_header}")
        col_idx = stripped_header.index(column)

        for row in reader:
            if sample_limit is not None and total_rows >= sample_limit:
                break
            if col_idx >= len(row):
                bucket = "unrecognized"
                val = ""
            else:
                val = row[col_idx].strip()
                bucket = _classify_timestamp(val)
            pattern_counts[bucket] += 1
            if bucket not in examples:
                examples[bucket] = val
            total_rows += 1

    missing_seconds = pattern_counts["dmy_hm_no_seconds"] + pattern_counts["dmy_hm_ampm"]
    has_ampm = pattern_counts["dmy_hms_ampm"] + pattern_counts["dmy_hm_ampm"]

    return {
        "csv_path": str(csv_path),
        "column": column,
        "total_rows": total_rows,
        "missing_seconds_count": missing_seconds,
        "missing_seconds_ratio": (missing_seconds / total_rows) if total_rows else 0.0,
        "has_ampm_count": has_ampm,
        "unrecognized_count": pattern_counts["unrecognized"],
        "pattern_counts": dict(pattern_counts),
        "pattern_examples": examples,
    }
