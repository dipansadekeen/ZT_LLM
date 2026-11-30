"""Build telemetry summaries, query the decision model, and dispatch mitigations."""

import module_paths as paths
from module_io import append_jsonl_record

from datetime import timedelta
from langchain_ollama import ChatOllama
import numpy as np
import pandas as pd
import requests, time, json
import json, re, time
from datetime import datetime
import csv
import importlib
import mtd_utils
import pandas as pd
import random
from ip_mutate_endpoint import ip_mutate_endpoint
from route_mutate_endpoint import route_shuffle_endpoint
from collections import deque
import os
from collections import defaultdict


from mtd_utils import HostIPQueueManager, RouteHistoryManager, all_hosts
from module_path_selector import *

TOPOLOGY_FILE = paths.TOPOLOGY_FILE


HOST_CSV = paths.HOST_CSV
HOST_META = paths.HOST_META
WINDOW_MINUTES = 5
TREND_POINTS = 10
SCENE_LOG = paths.SCENE_LOG
DECISION_LOG = paths.DECISION_LOG


LINK_CSV = paths.LINK_CSV
WINDOW_MINUTES = 5
TREND_POINTS = 10

SCENE_LOG = paths.LINK_SCENE_LOG
DECISION_LOG = paths.LINK_DECISION_LOG

HOST_CSV = paths.HOST_CSV
LINK_CSV = paths.LINK_CSV
EXAMPLES_JSONL = paths.EXAMPLES_JSONL


def now_iso():
    return datetime.now().isoformat()


def build_host_stats(df, trend_points=10):
    """Build per-host trend summaries from telemetry filtered to a time window."""
    hosts = []
    for mac, g in df.groupby("host_mac"):
        g = g.sort_values("timestamp").tail(trend_points)

        tx_pps = g["tx_pps"].astype(float).values
        rx_pps = g["rx_pps"].astype(float).values

        tx_kbps = g["tx_mbps"].astype(float).values * 1000.0
        rx_kbps = g["rx_mbps"].astype(float).values * 1000.0

        if len(tx_pps) < 2:
            continue

        host_obj = {
            "mac": str(mac),
            "tx_pps_trend": [round(x, 2) for x in tx_pps.tolist()],
            "rx_pps_trend": [round(x, 2) for x in rx_pps.tolist()],
            "tx_kbps_trend": [round(x, 2) for x in tx_kbps.tolist()],
            "rx_kbps_trend": [round(x, 2) for x in rx_kbps.tolist()],
            "tx_pps_mean": round(float(np.mean(tx_pps)), 2),
            "rx_pps_mean": round(float(np.mean(rx_pps)), 2),
            "tx_pps_std": round(float(np.std(tx_pps)), 3),
            "rx_pps_std": round(float(np.std(rx_pps)), 3),
            "tx_pps_max": round(float(np.max(tx_pps)), 2),
            "rx_pps_max": round(float(np.max(rx_pps)), 2),
            "tx_kbps_mean": round(float(np.mean(tx_kbps)), 2),
            "rx_kbps_mean": round(float(np.mean(rx_kbps)), 2),
            "tx_kbps_std": round(float(np.std(tx_kbps)), 3),
            "rx_kbps_std": round(float(np.std(rx_kbps)), 3),
            "tx_kbps_max": round(float(np.max(tx_kbps)), 2),
            "rx_kbps_max": round(float(np.max(rx_kbps)), 2),
            "tx_pps_delta": round(float(tx_pps[-1] - tx_pps[-2]), 2),
            "rx_pps_delta": round(float(rx_pps[-1] - rx_pps[-2]), 2),
            "tx_kbps_delta": round(float(tx_kbps[-1] - tx_kbps[-2]), 2),
            "rx_kbps_delta": round(float(rx_kbps[-1] - rx_kbps[-2]), 2),
        }

        hosts.append(host_obj)

    return hosts


def now_iso():
    return datetime.now().isoformat()


def build_link_stats(df, trend_points=10):
    """Build per-link trend summaries from telemetry filtered to a time window."""
    links = []

    for link_id, g in df.groupby("link_id"):
        g = g.sort_values("timestamp").tail(trend_points)

        rx_pps = g["rx_pps"].astype(float).values
        tx_pps = g["tx_pps"].astype(float).values

        rx_kbps = g["rx_mbps"].astype(float).values * 1000.0
        tx_kbps = g["tx_mbps"].astype(float).values * 1000.0

        if len(rx_pps) < 2:
            continue

        link_obj = {
            "link_id": str(link_id),
            "rx_pps_trend": [round(x, 2) for x in rx_pps.tolist()],
            "tx_pps_trend": [round(x, 2) for x in tx_pps.tolist()],
            "rx_kbps_trend": [round(x, 2) for x in rx_kbps.tolist()],
            "tx_kbps_trend": [round(x, 2) for x in tx_kbps.tolist()],
            "rx_pps_mean": round(float(np.mean(rx_pps)), 2),
            "tx_pps_mean": round(float(np.mean(tx_pps)), 2),
            "rx_pps_std": round(float(np.std(rx_pps)), 3),
            "tx_pps_std": round(float(np.std(tx_pps)), 3),
            "rx_pps_max": round(float(np.max(rx_pps)), 2),
            "tx_pps_max": round(float(np.max(tx_pps)), 2),
            "rx_kbps_mean": round(float(np.mean(rx_kbps)), 2),
            "tx_kbps_mean": round(float(np.mean(tx_kbps)), 2),
            "rx_kbps_std": round(float(np.std(rx_kbps)), 3),
            "tx_kbps_std": round(float(np.std(tx_kbps)), 3),
            "rx_kbps_max": round(float(np.max(rx_kbps)), 2),
            "tx_kbps_max": round(float(np.max(tx_kbps)), 2),
            "rx_pps_delta": round(float(rx_pps[-1] - rx_pps[-2]), 2),
            "tx_pps_delta": round(float(tx_pps[-1] - tx_pps[-2]), 2),
            "rx_kbps_delta": round(float(rx_kbps[-1] - rx_kbps[-2]), 2),
            "tx_kbps_delta": round(float(tx_kbps[-1] - tx_kbps[-2]), 2),
        }

        links.append(link_obj)

    return links


def get_flagged_entities_with_trends(out1, out2):
    """
    Reads host/link LLM outputs, extracts flagged MACs and link_ids,
    then fetches last WINDOW_MINUTES of trend data only for those entities.

    Returns:
        host_report
        link_report
        flagged_macs
        flagged_links
        flagged_host_stats
        flagged_link_stats
    """

    host_report = json.loads(out1) if isinstance(out1, str) else out1
    link_report = json.loads(out2) if isinstance(out2, str) else out2

    flagged_macs = (
        host_report.get("macs_to_shuffle", [])
        if host_report.get("decision") == "ip_shuffle"
        else []
    )
    flagged_links = (
        link_report.get("links_to_avoid", [])
        if link_report.get("decision") == "reroute"
        else []
    )

    flagged_macs_set = set(flagged_macs)
    flagged_links_set = set(flagged_links)

    flagged_host_stats = []
    hdf = pd.read_csv(HOST_CSV)
    hdf["timestamp"] = pd.to_datetime(hdf["timestamp"], errors="coerce")
    hdf = hdf.dropna(subset=["timestamp"])

    if not hdf.empty and flagged_macs_set:
        h_end = hdf["timestamp"].max()
        h_min = h_end - pd.Timedelta(minutes=WINDOW_MINUTES)
        hdfw = hdf[hdf["timestamp"] >= h_min].copy()

        if not hdfw.empty:
            all_hosts = build_host_stats(hdfw, trend_points=TREND_POINTS)
            flagged_host_stats = [
                {
                    "mac": h["mac"],
                    "tx_pps_trend": h["tx_pps_trend"],
                    "rx_pps_trend": h["rx_pps_trend"],
                    "tx_kbps_trend": h["tx_kbps_trend"],
                    "rx_kbps_trend": h["rx_kbps_trend"],
                }
                for h in all_hosts
                if h["mac"] in flagged_macs_set
            ]

    flagged_link_stats = []
    ldf = pd.read_csv(LINK_CSV)
    ldf["timestamp"] = pd.to_datetime(ldf["timestamp"], errors="coerce")
    ldf = ldf.dropna(subset=["timestamp"])

    if not ldf.empty and flagged_links_set:
        l_end = ldf["timestamp"].max()
        l_min = l_end - pd.Timedelta(minutes=WINDOW_MINUTES)
        ldfw = ldf[ldf["timestamp"] >= l_min].copy()

        if not ldfw.empty:
            all_links = build_link_stats(ldfw, trend_points=TREND_POINTS)
            flagged_link_stats = [
                {
                    "link_id": l["link_id"],
                    "rx_pps_trend": l["rx_pps_trend"],
                    "tx_pps_trend": l["tx_pps_trend"],
                    "rx_kbps_trend": l["rx_kbps_trend"],
                    "tx_kbps_trend": l["tx_kbps_trend"],
                }
                for l in all_links
                if l["link_id"] in flagged_links_set
            ]

    return (
        host_report,
        link_report,
        flagged_macs,
        flagged_links,
        flagged_host_stats,
        flagged_link_stats,
    )


# Cloud credentials are supplied by the runtime environment.
CLOUD_URL = os.environ.get("OLLAMA_CLOUD_URL", "https://ollama.com/api/chat")
API_KEY = os.environ.get("OLLAMA_API_KEY", " ").strip()
MODEL_NAME = os.environ.get("OLLAMA_MODEL", "gpt-oss:120b-cloud")


def call_cloud_llm(prompt):
    if not API_KEY:
        raise RuntimeError("Set OLLAMA_API_KEY before requesting a cloud decision.")

    payload = {
        "model": MODEL_NAME,
        "messages": [
            {"role": "system", "content": "Return ONLY valid JSON. No text."},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "options": {"temperature": 0, "top_p": 0.9},
    }

    headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}

    start = time.time()

    r = requests.post(CLOUD_URL, headers=headers, json=payload, timeout=300)
    r.raise_for_status()

    latency = time.time() - start

    out = r.json().get("message", {}).get("content", "").strip()

    return out, latency


def call_cloud_llm_judge(prompt, model_name_1):
    if not API_KEY:
        raise RuntimeError("Set OLLAMA_API_KEY before requesting a cloud decision.")

    payload = {
        "model": model_name_1,
        "messages": [
            {"role": "system", "content": "Return ONLY valid JSON. No text."},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "options": {"temperature": 0, "top_p": 0.9},
    }

    headers = {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}

    start = time.time()

    r = requests.post(CLOUD_URL, headers=headers, json=payload, timeout=300)
    r.raise_for_status()

    latency = time.time() - start

    out = r.json().get("message", {}).get("content", "").strip()

    return out, latency


import itertools
import requests


import itertools
import requests


def get_onos_active_pairs(
    final_obj,
    topology_file=paths.TOPOLOGY_FILE,
    onos_url="http://localhost:8181/onos/v1/flows",
    auth=("onos", "rocks"),
):
    """
    Returns active MAC pairs only.

    Output example:
    [
        {
            "host1": "h2",
            "host2": "h39",
            "src_mac": "00:00:00:00:00:02",
            "dst_mac": "00:00:00:00:00:27"
        }
    ]

    If no ONOS active pair is found, returns [].
    """

    selected_macs = [str(m).upper() for m in final_obj.get("final_macs", [])]

    mac_to_host = {}

    with open(topology_file, "r") as f:
        for line in f:
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = [x.strip() for x in line.split(",")]

            if len(parts) >= 3 and parts[0].startswith("h"):
                mac_to_host[parts[2].upper()] = parts[0]

    try:
        flows = requests.get(onos_url, auth=auth, timeout=3).json().get("flows", [])
    except Exception as e:
        print("[WARN] Could not read ONOS flows:", e)
        return []

    active_pairs = []

    for a, b in itertools.combinations(selected_macs, 2):
        found = False

        for flow in flows:
            src, dst = None, None

            for c in flow.get("selector", {}).get("criteria", []):
                if c.get("type") == "ETH_SRC":
                    src = str(c.get("mac", "")).upper()
                elif c.get("type") == "ETH_DST":
                    dst = str(c.get("mac", "")).upper()

            direct = src == a and dst == b
            reverse = src == b and dst == a

            if direct or reverse:
                packets = int(flow.get("packets", 0))
                bytes_ = int(flow.get("bytes", 0))

                if packets > 0 or bytes_ > 0:
                    found = True
                    break

        if found:
            active_pairs.append(
                {
                    "host1": mac_to_host.get(a, a),
                    "host2": mac_to_host.get(b, b),
                    "src_mac": a,
                    "dst_mac": b,
                }
            )

    print("[DEBUG] flow device:", flow.get("deviceId"))
    print("[DEBUG] state:", flow.get("state"))
    print("[DEBUG] packets:", flow.get("packets"))
    print("[DEBUG] criteria:", flow.get("selector", {}).get("criteria", []))

    print("[INFO] active MAC pairs from ONOS:")
    for p in active_pairs:
        print(f"  {p['host1']}({p['src_mac']}) <-> {p['host2']}({p['dst_mac']})")

    return active_pairs


def get_onos_active_pairs(final_obj=None, topology_file=paths.TOPOLOGY_FILE):
    import requests

    url = "http://localhost:8181/onos/v1/flows"
    r = requests.get(url, auth=("onos", "rocks"), timeout=5)
    data = r.json()

    active_pairs = []
    seen = set()

    for flow in data.get("flows", []):
        state = flow.get("state")
        packets = int(flow.get("packets", 0))

        if state != "ADDED":
            continue

        if packets <= 0:
            continue

        criteria = flow.get("selector", {}).get("criteria", [])

        src_mac = None
        dst_mac = None
        eth_type = None

        for c in criteria:
            ctype = c.get("type")

            if ctype == "ETH_TYPE":
                eth_type = c.get("ethType")

            elif ctype == "ETH_SRC":
                src_mac = c.get("mac") or c.get("value")

            elif ctype == "ETH_DST":
                dst_mac = c.get("mac") or c.get("value")

        if eth_type == "0x806" and not src_mac and not dst_mac:
            continue

        if src_mac and dst_mac:
            src_mac = src_mac.upper()
            dst_mac = dst_mac.upper()

            key = tuple(sorted([src_mac, dst_mac]))

            if key not in seen:
                seen.add(key)
                active_pairs.append(
                    {
                        "src_mac": src_mac,
                        "dst_mac": dst_mac,
                        "packets": packets,
                        "device": flow.get("deviceId"),
                    }
                )

    print("[INFO] active MAC pairs from ONOS:")
    for p in active_pairs:
        print(
            f"   {p['src_mac']} <-> {p['dst_mac']} packets={p['packets']} device={p['device']}"
        )

    return active_pairs


def parse_topology_hosts(topology_file):
    """
    Reads host entries like:
    h1, 10.0.0.1/24, 00:00:00:00:00:01

    Returns:
    mac_to_host = {
        "00:00:00:00:00:01": "h1",
        ...
    }
    """
    mac_to_host = {}

    with open(topology_file, "r") as f:
        for raw in f:
            line = raw.strip()

            if not line or line.startswith("#"):
                continue

            parts = [p.strip() for p in line.split(",")]

            if (
                len(parts) == 3
                and parts[0].startswith("h")
                and "/" in parts[1]
                and ":" in parts[2]
            ):
                host = parts[0]
                mac = parts[2].upper()
                mac_to_host[mac] = host

    return mac_to_host


MAC_TO_HOST = parse_topology_hosts(TOPOLOGY_FILE)


def resolve_hosts_from_macs(macs):
    hosts = []

    for mac in macs:
        host = MAC_TO_HOST.get(mac.upper())
        if host:
            hosts.append(host)
        else:
            print(f"[WARN] MAC not found in topology: {mac}")

    return hosts


def build_ip_octets_for_hosts(hosts):
    """
    Example mapping:
    h1 -> 10
    h2 -> 20
    h3 -> 30
    """
    octets = []

    for h in hosts:
        try:
            num = int(h[1:])
            octet = str(num * 10)
            octets.append(octet)
        except Exception:
            print(f"[WARN] Could not derive octet for host {h}")
            octets.append(str(random.randint(10, 200)))

    return octets


def do_ip_shuffle(macs, ip_manager):
    print("[IP SHUFFLE] Target MACs:", macs)

    hosts = resolve_hosts_from_macs(macs)

    hosts = [h for h in hosts if h != "h1"]

    if not hosts:
        print("[IP SHUFFLE] No hosts resolved from MACs")
        return

    current_ips = ip_manager.get_current_ips()

    used_ips = set()
    for ip in current_ips.values():
        if ip is not None:
            used_ips.add(int(str(ip).split(".")[-1]))

    for h in hosts:
        old_ip = current_ips.get(h)
        if old_ip is not None:
            used_ips.discard(int(str(old_ip).split(".")[-1]))

    available_ips = [i for i in range(1, 256) if i not in used_ips]

    if len(available_ips) < len(hosts):
        print("[IP SHUFFLE] Not enough free IPs")
        return

    new_ips = random.sample(available_ips, len(hosts))
    shuffled_map = dict(zip(hosts, new_ips))

    host_arg = ",".join(hosts)
    ips_arg = ",".join(map(str, new_ips))

    print("[IP SHUFFLE] Calling endpoint:")
    print(f'  host="{host_arg}"')
    print(f'  ips="{ips_arg}"')

    ip_mutate_endpoint(host=host_arg, ips=ips_arg, interval=15, no_block_pid=True)

    for host in all_hosts:
        if host in shuffled_map:
            ip_manager.update_host_queue(host, shuffled_map[host])
        else:
            last_ip = ip_manager.current_ips.get(host)
            if last_ip is not None:
                ip_manager.update_host_queue(host, last_ip)

    ip_manager.save_to_csv()

    print("[IP SHUFFLE] Updated history:")
    print(ip_manager.get_all_host_ips())

    return shuffled_map


def do_rm(links, candidate_paths, route_manager):
    """
    Calls:
    route_shuffle_endpoint(
        specific_multiple=True,
        hosts="h1,h2;h1,h7",
        opt="3;4"
    )
    """
    print("[RM] Avoid links:", links)

    if not candidate_paths:
        print("[RM] No candidate safe path found")
        return

    print("[RM] Candidate safe paths:")
    for p in candidate_paths:
        print(p)

    host_pairs = []
    opt_list = []

    selected_routes = []

    for chosen in candidate_paths:
        host1 = chosen["host1"]
        host2 = chosen["host2"]
        opt = int(chosen["option_number"])

        selected_routes.append((host1, host2, opt))

        host_pairs.append(f"{host1},{host2}")
        opt_list.append(str(opt))

    route_manager.update_cycle(selected_routes)

    hosts_arg = ";".join(host_pairs)
    opt_arg = ";".join(opt_list)

    print("[RM] Calling endpoint:")
    print(f'  hosts="{hosts_arg}"')
    print(f'  opt="{opt_arg}"')

    route_shuffle_endpoint(specific_multiple=True, hosts=hosts_arg, opt=opt_arg)

    route_manager.save_to_csv()
    print("[RM] Updated route history:")

    return candidate_paths


def dispatch_mitigation(final_obj, hoplist_csv, ip_manager, route_manager):
    decision = final_obj.get("final_decision", "do_nothing")
    macs = final_obj.get("final_macs", [])
    links = final_obj.get("final_links", [])

    print("[DECISION]", decision)
    print("MACs:", macs)
    print("Links:", links)

    candidate_paths = []
    ip_result = None
    route_result = None

    if decision == "rm":

        candidate_paths = path_selector(final_obj, hoplist_csv, max_blocked_use=0)

    if decision == "do_nothing":
        print("[ACTION] No action taken")

    elif decision == "ip":

        ip_result = do_ip_shuffle(macs, ip_manager)

    elif decision == "rm":

        route_result = do_rm(links, candidate_paths, route_manager)

    else:
        print("[ERROR] Unknown decision:", decision)

    return ip_result, route_result


def wait_for_next_k_ts(_prepare, csv_file, decision_ts, k=1):
    while True:
        df = _prepare(csv_file)
        ts = sorted(df["timestamp"].unique())
        future = [t for t in ts if t > decision_ts]

        if len(future) >= k:
            return future[:k]

        time.sleep(2)


def validate_effect(
    scene, final_obj, decision_ts, host_csv=HOST_CSV, link_csv=LINK_CSV
):

    HOST_PPS_TH = 1000.0
    LINK_MBPS_TH = 9.0
    IP_DROP_TH = 0.30
    RM_DROP_TH = 0.10

    def _prepare(csv_file):
        df = pd.read_csv(csv_file)
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        return df.dropna(subset=["timestamp"]).copy()

    def mean2(vals):
        return float(sum(vals) / len(vals)) if vals else 0.0

    def weighted_mean(vals):
        if not vals:
            return 0.0
        weights = list(range(1, len(vals) + 1))
        wsum = sum(weights)
        return float(sum(w * x for w, x in zip(weights, vals)) / wsum)

    decision_ts = pd.to_datetime(decision_ts)
    next_two_host = wait_for_next_k_ts(_prepare, host_csv, decision_ts, k=2)
    next_two_link = wait_for_next_k_ts(_prepare, link_csv, decision_ts, k=2)

    host_df = _prepare(host_csv)
    link_df = _prepare(link_csv)

    final_macs = [str(x).upper() for x in final_obj.get("final_macs", [])]
    final_links = [str(x) for x in final_obj.get("final_links", [])]
    decision = final_obj.get("final_decision", "")

    candidate_host_stats = scene.get("flagged_host_stats", [])
    candidate_link_stats = scene.get("flagged_link_stats", [])

    host_candidate_map = {
        str(x.get("mac", "")).upper(): x for x in candidate_host_stats if x.get("mac")
    }
    link_candidate_map = {
        str(x.get("link_id", "")): x for x in candidate_link_stats if x.get("link_id")
    }

    candidate_macs = list(host_candidate_map.keys())
    candidate_links = list(link_candidate_map.keys())

    selected_macs_set = set(final_macs)
    selected_links_set = set(final_links)

    candidate_macs_set = set(candidate_macs)
    candidate_links_set = set(candidate_links)

    other_candidate_macs = sorted(candidate_macs_set - selected_macs_set)
    other_candidate_links = sorted(candidate_links_set - selected_links_set)

    selected_host_scores = []
    selected_link_scores = []
    other_candidate_host_scores = []
    other_candidate_link_scores = []

    host_trace_selected = []
    host_trace_other = []
    link_trace_selected = []
    link_trace_other = []

    def build_host_trace(macs, out_list):
        for macu in macs:
            cand = host_candidate_map.get(macu)
            after_rows = host_df[
                (host_df["host_mac"].astype(str).str.upper() == macu)
                & (host_df["timestamp"].isin(next_two_host))
            ].sort_values("timestamp")

            if cand is None or after_rows.empty:
                continue

            before_tx_pps = float(weighted_mean(cand["tx_pps_trend"]))
            before_rx_pps = float(weighted_mean(cand["rx_pps_trend"]))
            before_tx_mbps = float(weighted_mean(cand["tx_kbps_trend"])) / 1000.0
            before_rx_mbps = float(weighted_mean(cand["rx_kbps_trend"])) / 1000.0

            after_tx_pps = after_rows["tx_pps"].astype(float).tolist()
            after_rx_pps = after_rows["rx_pps"].astype(float).tolist()
            after_tx_mbps = after_rows["tx_mbps"].astype(float).tolist()
            after_rx_mbps = after_rows["rx_mbps"].astype(float).tolist()

            out_list.append(
                {
                    "mac": macu,
                    "before": {
                        "tx_pps": round(before_tx_pps, 4),
                        "rx_pps": round(before_rx_pps, 4),
                        "pps": round(before_tx_pps + before_rx_pps, 4),
                        "mbps": round(before_tx_mbps + before_rx_mbps, 4),
                    },
                    "after_points": {
                        "tx_pps": [round(x, 4) for x in after_tx_pps],
                        "rx_pps": [round(x, 4) for x in after_rx_pps],
                        "pps": [
                            round(a + b, 4) for a, b in zip(after_tx_pps, after_rx_pps)
                        ],
                        "mbps": [
                            round(a + b, 4)
                            for a, b in zip(after_tx_mbps, after_rx_mbps)
                        ],
                    },
                }
            )

    def build_link_trace(links, out_list):
        for link_id in links:
            cand = link_candidate_map.get(link_id)
            after_rows = link_df[
                (link_df["link_id"].astype(str) == link_id)
                & (link_df["timestamp"].isin(next_two_link))
            ].sort_values("timestamp")

            if cand is None or after_rows.empty:
                continue

            before_tx_mbps = float(max(cand["tx_kbps_trend"][-5:])) / 1000.0
            before_rx_mbps = float(max(cand["rx_kbps_trend"][-5:])) / 1000.0

            after_tx_mbps = after_rows["tx_mbps"].astype(float).tolist()
            after_rx_mbps = after_rows["rx_mbps"].astype(float).tolist()

            out_list.append(
                {
                    "link_id": link_id,
                    "before": {"mbps": round(max(before_tx_mbps, before_rx_mbps), 4)},
                    "after_points": {
                        "mbps": [
                            round(max(a, b), 4)
                            for a, b in zip(after_tx_mbps, after_rx_mbps)
                        ]
                    },
                }
            )

    build_host_trace(final_macs, host_trace_selected)
    build_link_trace(final_links, link_trace_selected)
    build_host_trace(other_candidate_macs, host_trace_other)
    build_link_trace(other_candidate_links, link_trace_other)

    def last_val(item, metric):
        vals = item.get("after_points", {}).get(metric, [])
        return vals[-1] if vals else 0.0

    def drop_ratio(before, after):
        return (before - after) / max(before, 1e-9)

    if decision == "do_nothing":
        host_bad = any(
            last_val(x, "tx_pps") >= HOST_PPS_TH or last_val(x, "rx_pps") >= HOST_PPS_TH
            for x in host_trace_other
        )

        link_bad = any(last_val(x, "mbps") >= LINK_MBPS_TH for x in link_trace_other)

        label = "bad" if host_bad or link_bad else "good"
        selected_score = 0.0
        other_candidate_score = -1.0 if label == "bad" else 1.0
        final_score = other_candidate_score

    elif decision == "ip":

        drops = [
            drop_ratio(x["before"]["rx_pps"], last_val(x, "rx_pps"))
            for x in host_trace_selected
            if x.get("before", {}).get("rx_pps", 0.0) > 0
        ]

        selected_score = mean2(drops)

        other_host_bad = any(
            last_val(x, "tx_pps") >= HOST_PPS_TH or last_val(x, "rx_pps") >= HOST_PPS_TH
            for x in host_trace_other
        )

        other_candidate_score = -1.0 if other_host_bad else 0.0
        final_score = selected_score + 0.25 * other_candidate_score

        if selected_score > 0 and not other_host_bad:
            label = "good"
        elif selected_score > 0:
            label = "neutral"
        else:
            label = "bad"

    elif decision == "rm":
        drops = []

        for x in link_trace_selected:
            before = x.get("before", {}).get("mbps", 0.0)
            after = last_val(x, "mbps")

            if before >= LINK_MBPS_TH:
                drops.append(drop_ratio(before, after))

        selected_score = mean2(drops)

        other_link_bad = any(
            last_val(x, "mbps") >= LINK_MBPS_TH for x in link_trace_other
        )

        other_candidate_score = -1.0 if other_link_bad else 0.0
        final_score = selected_score + 0.25 * other_candidate_score

        if selected_score > 0 and not other_link_bad:
            label = "good"
        elif selected_score > 0:
            label = "neutral"
        else:
            label = "bad"

    else:
        selected_score = 0.0
        other_candidate_score = 0.0
        final_score = 0.0
        label = "bad"

    if decision == "ip":
        result = (
            "ip_shuffle improved the selected targets"
            if label == "good"
            else "ip_shuffle gave limited or weak improvement"
        )
    elif decision == "rm":
        result = (
            "route_mutation improved the selected targets"
            if label == "good"
            else "route_mutation gave limited or weak improvement"
        )

    elif decision == "do_nothing":
        result = (
            "no mitigation was applied; system remained stable"
            if label in ["good", "neutral"]
            else "no mitigation was applied, but the condition worsened"
        )
    else:
        result = "unknown decision"

    return {
        "label": label,
        "result": result,
        "score": round(final_score, 4),
        "selected_score": round(selected_score, 4),
        "other_candidate_score": round(other_candidate_score, 4),
        "validation_trace": {
            "selected_hosts": host_trace_selected,
            "selected_links": link_trace_selected,
            "other_candidate_hosts": host_trace_other,
            "other_candidate_links": link_trace_other,
        },
    }


def make_example(scene, final_obj, validation_out, ip_result, route_result):

    ip_str = ""
    if ip_result:
        ip_str = ", ".join([f"{h}->{ip}" for h, ip in ip_result.items()])

    route_str = ""
    if route_result:
        route_str = ", ".join(
            [f"{r['host1']}-{r['host2']}:{r['option_number']}" for r in route_result]
        )

    return {
        "mtd_action": {"ip_changes": ip_str, "route_changes": route_str},
        "outcome": {
            "result": validation_out["result"],
            "label": validation_out["label"],
            "score": validation_out["score"],
            "selected_score": validation_out["selected_score"],
            "other_candidate_score": validation_out["other_candidate_score"],
        },
        "validation_trace": validation_out.get("validation_trace", {}),
        "candidates": {
            "host_stats": scene.get("flagged_host_stats", []),
            "link_stats": scene.get("flagged_link_stats", []),
        },
        "decision": {
            "final_decision": final_obj.get("final_decision"),
            "final_macs": final_obj.get("final_macs", []),
            "final_links": final_obj.get("final_links", []),
        },
    }


def save_example(example, filename=EXAMPLES_JSONL):
    append_jsonl_record(filename, example)


def json_check(prompt):
    out, latency = call_cloud_llm(prompt)

    try:
        json.loads(out)
        return out, latency
    except:
        print("[RETRY] invalid JSON, calling again...")
        out, latency = call_cloud_llm(prompt)
        return out, latency


def build_llm_history_summary(examples_jsonl=EXAMPLES_JSONL, n=5):
    if not os.path.exists(examples_jsonl):
        return ""

    rows = []
    try:
        with open(examples_jsonl, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
    except Exception as e:
        print("[WARN] could not read examples:", e)
        return ""

    if not rows:
        return ""

    recent = rows[-n:]

    compact = []
    for r in recent:
        compact.append(
            {
                "decision": r.get("decision", {}),
                "mtd_action": r.get("mtd_action", {}),
                "outcome": r.get("outcome", {}),
            }
        )

    prompt = f"""
You are analyzing the recent history of an SDN mitigation system.

You are given the last {n} decision records. Each record contains:
- decision: what was decided (final_decision, final_macs, final_links)
- mtd_action: what action was actually executed (ip_changes, route_changes)
- outcome: what happened after (label, score, result)

Your job:
- Summarize what patterns you see across these decisions.
- Note which MACs and links keep appearing.
- Note whether actions are working (good), neutral, or failing (bad).
- Clearly state which specific decision and action gave a good outcome if any.
- Note if the same action is being repeated without improvement.
- Keep your summary concise and factual, in MAC and link ID language only.
- Do not use host names like h2 or h39.

Return ONLY valid JSON in this exact schema:
{{
  "pattern": "short description of overall pattern",
  "repeated_macs": ["MAC_ADDRESS"],
  "repeated_links": ["LINK_ID"],
  "working": "what decision/action gave good outcome and why",
  "not_working": "what is not working if anything",
}}

Data:
{json.dumps(compact, ensure_ascii=False)}

Return JSON only.
""".strip()

    try:
        out, latency = call_cloud_llm(prompt)
        print(f"[HISTORY SUMMARY] latency={latency:.2f}s")
        parsed = json.loads(out)
        return json.dumps(parsed, ensure_ascii=False)
    except Exception as e:
        print("[WARN] history summary failed:", e)
        return ""
