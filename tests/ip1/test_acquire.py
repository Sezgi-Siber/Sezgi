from pathlib import Path

from sezgi.ip1.acquire import (
    FileManifestEntry,
    audit_csv_timestamps,
    compute_sha256,
    register_artifact,
    verify_manifest,
)


def test_manifest_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    raw_file = tmp_path / "raw" / "sample.bin"
    raw_file.parent.mkdir(parents=True)
    raw_file.write_bytes(b"hello-pcap-payload")
    manifest = tmp_path / "manifest.yaml"

    entry = FileManifestEntry(
        artifact_id="wed_pcap",
        relative_path="raw/sample.bin",
        source_url="https://example.org/wed.pcap",
        downloaded_at_utc="2026-12-13T18:00:00Z",
        size_bytes=raw_file.stat().st_size,
        sha256=compute_sha256(raw_file),
        day="wednesday",
        kind="pcap",
    )
    register_artifact(manifest, entry)
    assert verify_manifest(manifest, tmp_path) == []

    # Updating the same artifact_id replaces in place rather than duplicating.
    register_artifact(manifest, entry)
    assert verify_manifest(manifest, tmp_path) == []

    # Same-size tampering must be flagged with SHA-256 mismatch.
    raw_file.write_bytes(b"HELLO-PCAP-PAYLOAD")
    errors = verify_manifest(manifest, tmp_path)
    assert len(errors) == 1
    assert "sha256" in errors[0].lower()

    # Different-size tampering must be flagged with size mismatch.
    raw_file.write_bytes(b"short")
    size_errors = verify_manifest(manifest, tmp_path)
    assert len(size_errors) == 1
    assert "size" in size_errors[0].lower()


def test_audit_csv_timestamps_detects_missing_seconds_and_mixed_formats(tmp_path: Path) -> None:
    csv_path = tmp_path / "unb.csv"
    csv_path.write_text(
        "Flow ID, Timestamp \n"
        "f1,05/07/2017 08:42\n"
        "f2,05/07/2017 08:42:15 AM\n"
        "f3,05/07/2017 13:05:10\n"
        "f4,not-a-timestamp\n",
        encoding="utf-8",
    )
    report = audit_csv_timestamps(csv_path)
    assert report["total_rows"] == 4
    assert report["missing_seconds_count"] == 1
    assert report["has_ampm_count"] == 1
    assert report["unrecognized_count"] == 1
    assert len(report["pattern_counts"]) == 4
