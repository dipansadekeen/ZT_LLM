"""Verify the published inputs and retained experiment files without network access."""

import csv
import hashlib
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = PROJECT_ROOT / "logs" / "reference_run" / "manifest.json"


def verify_artifacts():
    """Validate file checksums and the published record-retention limits."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        path = PROJECT_ROOT / entry["path"]
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            raise ValueError(f"Checksum mismatch: {entry['path']}")
        if path.stat().st_size != entry["size_bytes"]:
            raise ValueError(f"Size mismatch: {entry['path']}")
        if path.parent.name == "onos_stats":
            with path.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            sets = len({row["timestamp"] for row in rows})
            if sets > manifest["retention"]["max_timestamp_sets_per_stats_csv"]:
                raise ValueError(f"Too many timestamp sets: {entry['path']}")
            if len(rows) != entry["retained_records"]:
                raise ValueError(f"Record count mismatch: {entry['path']}")
            if sets != entry["retained_timestamp_sets"]:
                raise ValueError(f"Timestamp-set count mismatch: {entry['path']}")
        if path.suffix == ".jsonl":
            with path.open(encoding="utf-8") as stream:
                records = [json.loads(line) for line in stream if line.strip()]
            if "retained_records" in entry:
                if len(records) != entry["retained_records"]:
                    raise ValueError(f"Record count mismatch: {entry['path']}")
                if len(records) > manifest["retention"]["max_records_per_jsonl_log"]:
                    raise ValueError(f"Too many log records: {entry['path']}")
    return len(manifest["files"])


if __name__ == "__main__":
    print(f"Verified {verify_artifacts()} published files and their retention limits.")
