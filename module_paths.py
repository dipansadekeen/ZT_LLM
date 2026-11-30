"""Resolve published inputs and writable experiment outputs from the repository."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
CONFIG_DIR = PROJECT_ROOT / "config"
ARTIFACT_DIR = PROJECT_ROOT / "logs" / "reference_run"

OUTPUT_DIR = Path(
    os.environ.get("REACTIVE_DEFENSE_OUTPUT_DIR", "logs/runs/default")
).expanduser()
if not OUTPUT_DIR.is_absolute():
    OUTPUT_DIR = PROJECT_ROOT / OUTPUT_DIR
OUTPUT_DIR = OUTPUT_DIR.resolve()
if OUTPUT_DIR == ARTIFACT_DIR or ARTIFACT_DIR in OUTPUT_DIR.parents:
    raise ValueError(
        "Choose a run directory outside the published reference artifacts."
    )

TOPOLOGY_FILE = str(CONFIG_DIR / "topology" / "topology_s10.txt")
HOP_LIST_CSV = str(CONFIG_DIR / "routes" / "hop_list.csv")
REFERENCE_EXAMPLES_JSONL = str(PROJECT_ROOT / "examples" / "examples.jsonl")
HOST_META = str(CONFIG_DIR / "topology" / "host_metadata.json")

HOST_CSV = str(OUTPUT_DIR / "onos_stats" / "host_stats_onos.csv")
LINK_CSV = str(OUTPUT_DIR / "onos_stats" / "link_stats_onos.csv")
HOST_SUMMARY_CSV = str(OUTPUT_DIR / "onos_stats" / "onos_host_summary_snapshot_v3.csv")
ROUTE_OVERLAP_CSV = str(
    OUTPUT_DIR / "onos_stats" / "onos_active_flow_route_overlap_v3.csv"
)
IP_HISTORY_FILE = str(OUTPUT_DIR / "histories" / "ip_history.csv")
ROUTE_HISTORY_FILE = str(OUTPUT_DIR / "histories" / "route_history.csv")
SCENE_LOG = str(OUTPUT_DIR / "scenes" / "llm_scene_log.jsonl")
DECISION_LOG = str(OUTPUT_DIR / "scenes" / "llm_decision_log.jsonl")
LINK_SCENE_LOG = str(OUTPUT_DIR / "scenes" / "llm_scene_log_link.jsonl")
LINK_DECISION_LOG = str(OUTPUT_DIR / "scenes" / "llm_decision_log_link.jsonl")
EXAMPLES_JSONL = str(OUTPUT_DIR / "examples" / "examples.jsonl")
PING_LOG = str(OUTPUT_DIR / "diagnostics" / "ping_results.csv")
