"""Construct host, link, and final defense decision prompts from telemetry."""

import module_paths as paths
from module_io import append_jsonl_record
from config.internal.prompt_parameters import (
    WINDOW_MINUTES,
    TREND_POINTS,
    RECENT_DECISION_LIMIT,
    HOST_BENIGN_PPS_MIN,
    HOST_BENIGN_PPS_MAX,
    CENTRAL_HOST_BASELINE_PPS,
    CENTRAL_HOST_PEER_COUNT,
    HOST_IP_OVERRIDE_PPS,
    CENTRAL_HOST_NAME,
    CENTRAL_HOST_MAC,
    KBPS_PER_MBPS,
    LINK_CAPACITY_MBPS,
    LINK_CAPACITY_KBPS,
    CONFIDENCE_MIN,
    CONFIDENCE_MAX,
)

import json
import pandas as pd
from datetime import datetime

TOPOLOGY_FILE = paths.TOPOLOGY_FILE
from module_llm_helper import build_host_stats, build_link_stats, now_iso

HOST_CSV = paths.HOST_CSV
HOST_META = paths.HOST_META
SCENE_LOG = paths.SCENE_LOG
DECISION_LOG = paths.DECISION_LOG
LINK_CSV = paths.LINK_CSV


def build_host_scene_and_prompt(
    model_name="gpt-oss:20b-cloud", last_k_decisions=RECENT_DECISION_LIMIT
):

    df = pd.read_csv(HOST_CSV)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])

    if df.empty:
        return None, None

    t_end = df["timestamp"].max()
    t_min = t_end - pd.Timedelta(minutes=WINDOW_MINUTES)
    dfw = df[df["timestamp"] >= t_min].copy()
    if dfw.empty:
        return None, None

    try:
        with open(HOST_META, "r", encoding="utf-8") as f:
            host_meta_obj = json.load(f)
    except FileNotFoundError:
        host_meta_obj = {"note": f"{HOST_META} not found"}

    hosts = build_host_stats(dfw, trend_points=TREND_POINTS)

    hosts = [
        {
            "mac": h["mac"],
            "tx_pps_trend": h["tx_pps_trend"],
            "rx_pps_trend": h["rx_pps_trend"],
            "tx_kbps_trend": h["tx_kbps_trend"],
            "rx_kbps_trend": h["rx_kbps_trend"],
        }
        for h in hosts
    ]

    last_decisions = []
    try:
        with open(DECISION_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    last_decisions.append(json.loads(line))
        last_decisions = last_decisions[-last_k_decisions:]
    except FileNotFoundError:
        last_decisions = []

    scene = {
        "ts": now_iso(),
        "window_minutes": WINDOW_MINUTES,
        "trend_points": TREND_POINTS,
        "window_end_time": str(t_end),
        "counts": {
            "unique_host_macs": int(len(hosts)),
            "raw_rows_in_window": int(len(df)),
        },
        "host_metadata": host_meta_obj,
        "host_stats": hosts,
        "last_decisions": last_decisions,
    }
    prompt = f"""
You are an SDN network anomaly detection function. You need to decide on the below task.

Task:
Select host MAC addresses that show DDoS-like behavior.

DDoS-like indicators:
- very high tx_pps_trend or rx_pps_trend
- sudden spike in tx_pps_trend or rx_pps_trend
- sustained high packet rate across multiple trend points
- high PPS with relatively low or moderate kbps
- clear deviation from most other hosts in the same window

Do NOT require both tx and rx to be abnormal.
A host may be suspicious from either tx-side or rx-side behavior alone.

If no host shows DDoS-like behavior, choose do_nothing.

Return ONLY valid JSON.

Output Schema:
{{
"decision": "ip_shuffle | do_nothing",
"macs_to_shuffle": ["MAC_ADDRESS"],
"confidence": {CONFIDENCE_MIN},
"observation": [
{{"mac":"MAC_ADDRESS","reason":"short_reason"}}
]
}}

Rules:
- Do NOT explain anything.
- Do NOT repeat the input.
- Only return JSON.
- JSON must start with '{{' and end with '}}'.

You have to observe the host stats and output the finding. You must follow the Rules and must respond in json file.
host_stats:
{json.dumps(hosts)}

Return JSON.
""".strip()

    append_jsonl_record(
        SCENE_LOG,
        {"ts": now_iso(), "model": model_name, "scene": scene, "prompt": prompt},
    )

    return scene, prompt


def build_link_scene_and_prompt(
    model_name="gpt-oss:120b-cloud", last_k_decisions=RECENT_DECISION_LIMIT
):
    df = pd.read_csv(LINK_CSV)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])

    if df.empty:
        return None, None

    t_end = df["timestamp"].max()
    t_min = t_end - pd.Timedelta(minutes=WINDOW_MINUTES)
    dfw = df[df["timestamp"] >= t_min].copy()

    if dfw.empty:
        return None, None

    links = build_link_stats(dfw, trend_points=TREND_POINTS)

    links = [
        {
            "link_id": l["link_id"],
            "rx_pps_trend": l["rx_pps_trend"],
            "tx_pps_trend": l["tx_pps_trend"],
            "rx_kbps_trend": l["rx_kbps_trend"],
            "tx_kbps_trend": l["tx_kbps_trend"],
        }
        for l in links
    ]

    last_decisions = []
    try:
        with open(DECISION_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    last_decisions.append(json.loads(line))
        last_decisions = last_decisions[-last_k_decisions:]
    except FileNotFoundError:
        last_decisions = []

    scene = {
        "ts": now_iso(),
        "window_minutes": WINDOW_MINUTES,
        "trend_points": TREND_POINTS,
        "window_end_time": str(t_end),
        "counts": {
            "unique_links": int(len(links)),
            "raw_rows_in_window": int(len(dfw)),
        },
        "link_stats": links,
        "last_decisions": last_decisions,
    }

    prompt = f"""
You are an SDN network anomaly detection function for LINKS.

Task:
Select link_id values that show abnormal congestion (rising load / spikes).

Indicators of abnormal behavior:
- rx_pps_trend rising / spiking
- tx_pps_trend rising / spiking
- rx_kbps_trend rising / spiking
- tx_kbps_trend rising / spiking

If no link meets these conditions, choose do_nothing.

Return ONLY valid JSON.

Output Schema:
{{
"decision": "reroute | do_nothing",
"links_to_avoid": ["LINK_ID"],
"confidence": {CONFIDENCE_MIN},
"observation": [
{{"link_id":"LINK_ID","reason":"short_reason"}}
]
}}

Rules:
- Do NOT explain anything.
- Do NOT repeat the input.
- Only return JSON.
- JSON must start with '{{' and end with '}}'.

link_stats:
{json.dumps(links)}

Return JSON.
""".strip()

    append_jsonl_record(
        SCENE_LOG,
        {"ts": now_iso(), "model": model_name, "scene": scene, "prompt": prompt},
    )

    return scene, prompt, t_end


def build_final_prompt(scene, history_summary=""):
    prompt = f"""
    You are the final SDN security decision layer.

    You receive telemetry about suspected hosts and suspected links.
    Your task is to decide the final Moving Target Defense action.

    Available decisions:
    - "ip": use IP mutation for host-side flooding
    - "rm": use route mutation for link flooding / link exhaustion
    - "do_nothing": no action

    Definitions:
    - Host flooding means a host shows an abnormal rx_pps packet-rate increase relative to its normal baseline.
    - Use host tx_pps and rx_pps trends to detect host flooding.
    - A sustained rx_pps increase indicates a likely flooding victim host.
    - Ordinary hosts normally operate near {HOST_BENIGN_PPS_MIN:g}-{HOST_BENIGN_PPS_MAX:g} pps.
    - The aggregation host {CENTRAL_HOST_NAME} ({CENTRAL_HOST_MAC}) may normally operate near {CENTRAL_HOST_BASELINE_PPS:g} pps because it communicates with approximately {CENTRAL_HOST_PEER_COUNT} hosts.
    - Evaluate {CENTRAL_HOST_NAME} against its own aggregate baseline, not the ordinary-host baseline.
    - Link flooding means a link is near or above the bandwidth limit.
    - The link bandwidth limit is {LINK_CAPACITY_MBPS:g} Mbps = {LINK_CAPACITY_KBPS:g} kbps.
    - Use link rx_kbps and tx_kbps to detect link congestion.
    - UDP flooding can exhaust links at different packet rates. Assess link flooding using bandwidth relative to capacity and traffic distribution; even large host-rate bursts can reflect link flooding when multiple flows overload a shared link without a distinct victim-host concentration.

    Thresholds:
    - A current burst or sustained rise in a host’s rx_pps beyond its normal {HOST_BENIGN_PPS_MIN:g}–{HOST_BENIGN_PPS_MAX:g} pps range, especially when tx_pps stays much lower, indicates a host flooding victim pattern; low tx_pps alone is not evidence of no attack.
    - Link rx_kbps or tx_kbps near or above {LINK_CAPACITY_KBPS:g} kbps indicates link congestion.

    Decision priority:
    - Evaluate the latest datapoints first; ignore earlier host or link threshold breaches when the corresponding values have returned below the attack condition.
    - A sharp decline in host rx_pps suggests recovery; treat flooding as inactive only when the latest rate returns to that host’s normal range.
    - If any host’s latest rx_pps > {HOST_IP_OVERRIDE_PPS:g}, beyond which packet loss was observed to begin in this testbed, choose "ip", regardless of link congestion, traffic symmetry, or shared-flow loading.
    - Otherwise, choose "ip" when links are below capacity and a host shows an active abnormal rx_pps elevation above its respective baseline, supported by a victim-host pattern.
    - Otherwise, choose "rm" when a link’s latest rx_kbps or tx_kbps >= {LINK_CAPACITY_KBPS:g}.
    - Otherwise, choose "do_nothing".

    IP rule:
    - When final_decision is "ip", include the hosts showing the detected host-flooding pattern in final_macs.
    - Do not include congested links in final_links.
    - Describe the abnormal host packet-rate pattern in observation.
    - Host flooding signature is too high rx_pps and low tx_pps in syn and udp flooding, and high rx_pps and tx_pps in tcp flooding choose "ip".

    RM rule:
    - When final_decision is "rm", include the congested link IDs in final_links.
    - Include related host MACs in final_macs only when clearly available.
    - Use RM when a link remains at capacity and the host-rate increases are moderate or shared across hosts, without a distinct active victim-host pattern.
    - When hosts tx_kbps or rx_kbps approximately contribute towards congesting a link, use RM.

    Do-not-overreact rule:
    - Do not choose "ip" only because a host is listed as suspected.
    - Do not choose "rm" only because a link is listed as suspected.
    - Choose an action only when telemetry supports it.
    - If links are below capacity and host pps is not abnormal, choose "do_nothing".
    - Treat a burst present in the latest samples or a sustained elevation as active; disregard earlier spikes that have subsided.
    - When host packet-rate increases accompany link congestion without a distinct victim-host concentration, choose "rm".


    Return strict JSON only.
    No markdown.
    No extra text.
    No comments.
    No trailing commas.

    Output schema:
    {{
    "final_decision": "do_nothing | rm | ip",
    "final_macs": ["MAC_ADDRESS"],
    "final_links": ["LINK_ID"],
    "confidence": {CONFIDENCE_MIN},
    "severity": "low | medium | high | critical",
    "observation": [
        {{
        "type": "host",
        "id": "MAC_ADDRESS",
        "reason": "attack_type=host_flooding | link_flooding | no_attack; short_reason"
        }},
        {{
        "type": "link",
        "id": "LINK_ID",
        "reason": "attack_type=host_flooding | link_flooding | no_attack; short_reason"
        }}
    ]
    }}

    Field rules:

    - final_decision must be exactly one of: "ip", "rm", "do_nothing".
    - final_macs must contain only MACs that should be acted on.
    - final_links must contain only congested links that should be avoided or rerouted.
    - If final_decision is "do_nothing", return empty lists for final_macs and final_links.
    - If final_decision is "ip", include hosts matching the detected host-flooding pattern in final_macs and return final_links as an empty list.
    - If final_decision is "rm", include congested link IDs in final_links.
    - confidence must be between {CONFIDENCE_MIN} and {CONFIDENCE_MAX}.
    - severity must be exactly "low", "medium", "high", or "critical".
    - observation must summarize the detected host and link conditions.
    - Each observation reason must mention exactly one of:
    - attack_type=host_flooding
    - attack_type=link_flooding
    - attack_type=no_attack

    Input:
    {json.dumps(scene, ensure_ascii=False)}

    Return JSON only.
    """
    return prompt
