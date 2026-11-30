"""Write experiment records with bounded retention and automatic directories."""

from collections import deque
import json
from pathlib import Path
import tempfile

MAX_LOG_RECORDS = 100
MAX_STATS_SETS = 20


def ensure_parent(filename):
    """Create a destination's parent directory and return its path."""
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def trim_timestamp_sets(records, timestamp_key, limit=MAX_STATS_SETS):
    """Retain all rows belonging to the latest distinct timestamp sets."""
    if limit < 1:
        raise ValueError("The timestamp-set limit must be positive.")
    latest = set(sorted({timestamp_key(row) for row in records})[-limit:])
    kept = [row for row in records if timestamp_key(row) in latest]
    records.clear()
    records.extend(kept)


def append_jsonl_record(filename, record, limit=MAX_LOG_RECORDS):
    """Append one JSON record while retaining at most the latest limit records."""
    if limit < 1:
        raise ValueError("The log-record limit must be positive.")
    encoded = json.dumps(record, ensure_ascii=False) + "\n"
    path = ensure_parent(filename)
    previous = deque(maxlen=limit)
    if path.exists():
        with path.open(encoding="utf-8") as stream:
            previous.extend(line for line in stream if line.strip())
    previous.append(encoded)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.writelines(line.rstrip("\r\n") + "\n" for line in previous)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
