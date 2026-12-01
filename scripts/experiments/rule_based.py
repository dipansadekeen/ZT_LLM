"""Run the notebook's deterministic rule-based ablation."""

import argparse
import ast
import json
from pathlib import Path
import re

import numpy as np

if __package__:
    from .parameters import prompt_parameters as parameters
else:
    from parameters import prompt_parameters as parameters

METRICS = ("rx_pps_trend", "tx_pps_trend", "rx_kbps_trend", "tx_kbps_trend")
RX_TX_FACTOR = 2.0
NAMES = ["do_nothing", "ip", "rm"]


def parse_scene(text):
    data = None
    if isinstance(text, dict):
        data = text
    else:
        for loader in (json.loads, ast.literal_eval):
            try:
                candidate = loader(str(text))
                if isinstance(candidate, dict):
                    data = candidate
                    break
            except (ValueError, SyntaxError, TypeError):
                pass
    result = {"host": [], "link": []}
    for domain, key in [("host", "host_stats"), ("link", "link_stats")]:
        if data is not None:
            records = data.get(key, []) or []
        else:
            match = re.search(r"[\"\x27]?" + key + r"[\"\x27]?\s*:\s*\[", str(text))
            records = []
            if match:
                start = match.end()
                depth = 1
                end = start
                while end < len(text) and depth:
                    depth += (text[end] == "[") - (text[end] == "]")
                    end += 1
                if depth:
                    raise ValueError("Unbalanced telemetry list")
                for obj in re.findall(r"\{[^{}]*\}", text[start : end - 1]):
                    item = {}
                    for metric in METRICS:
                        m = re.search(
                            r"[\"\x27]?" + metric + r"[\"\x27]?\s*:\s*\[([^\]]*)\]", obj
                        )
                        item[metric] = (
                            [float(v) for v in m[1].split(",") if v.strip()]
                            if m
                            else []
                        )
                    id_key = "mac" if domain == "host" else "link_id"
                    m = re.search(
                        r"[\"\x27]?" + id_key + r"[\"\x27]?\s*:\s*([^,}]+)", obj
                    )
                    if m:
                        item[id_key] = m[1].strip().strip('"\x27')
                    records.append(item)
        for j, record in enumerate(records):
            id_key = "mac" if domain == "host" else "link_id"
            entity = {"id": str(record.get(id_key, f"{domain}_{j}")).strip().lower()}
            for metric in METRICS:
                values = np.asarray(record.get(metric, []) or [], dtype=float)
                if values.ndim != 1 or not np.isfinite(values).all():
                    raise ValueError(
                        "Telemetry must contain finite one-dimensional numeric lists"
                    )
                entity[metric] = values.tolist()
            result[domain].append(entity)
        result[domain].sort(key=lambda e: e["id"])
    if not any(result.values()):
        if data is not None:
            explicit_empty = all(
                data.get(k) == [] for k in ("host_stats", "link_stats")
            )
        else:
            explicit_empty = all(
                re.search(r"[\"\x27]?" + k + r"[\"\x27]?\s*:\s*\[\s*\]", str(text))
                for k in ("host_stats", "link_stats")
            )
        if not explicit_empty:
            raise ValueError("Scene contains no parsed host/link telemetry")
    return result


def latest(entity, metric):
    values = np.asarray(entity.get(metric, []), dtype=float)
    if values.ndim != 1 or not np.isfinite(values).all():
        raise ValueError("Invalid telemetry")
    return float(values[-1]) if len(values) else 0.0


def rule_decision(scene):
    hosts = [
        (e["id"].lower(), latest(e, "rx_pps_trend"), latest(e, "tx_pps_trend"))
        for e in scene["host"]
    ]

    if any(rx > parameters.HOST_IP_OVERRIDE_PPS for mac, rx, tx in hosts):
        return 1, "severe_host_rx"

    for mac, rx, tx in hosts:
        baseline = (
            parameters.CENTRAL_HOST_BASELINE_PPS
            if mac == parameters.CENTRAL_HOST_MAC.lower()
            else parameters.HOST_BENIGN_PPS_MAX
        )
        if rx > baseline and rx >= RX_TX_FACTOR * max(tx, 1.0):
            return 1, "elevated_asymmetric_host_rx"

    link_load = max(
        [
            max(latest(e, "rx_kbps_trend"), latest(e, "tx_kbps_trend"))
            for e in scene["link"]
        ],
        default=0.0,
    )

    if link_load > parameters.LINK_CAPACITY_KBPS:
        return 2, "link_congestion"

    return 0, "no_rule_triggered"


def encode_label(value):
    s = str(value).strip().lower()
    return NAMES.index(s) if s in NAMES else int(float(s))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "rule_based",
    )
    args = parser.parse_args(argv)
    import pandas as pd
    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

    args.output_dir.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(args.data)
    print("Reading:", args.data)
    if not {"scene", "label"}.issubset(df.columns):
        raise ValueError("CSV must contain scene and label columns.")
    if df.empty:
        raise ValueError("Dataset contains no cases.")

    y = np.array([encode_label(v) for v in df["label"]])
    if not np.isin(y, [0, 1, 2]).all():
        raise ValueError("Labels must be 0, 1, or 2.")
    decisions = [rule_decision(parse_scene(s)) for s in df["scene"]]
    pred = np.array([p for p, reason in decisions])

    results = pd.DataFrame(
        {
            "row_id": np.arange(len(df)),
            "true_label": y,
            "pred_label": pred,
            "decision": [NAMES[p] for p in pred],
            "rule": [reason for p, reason in decisions],
        }
    )
    results.to_csv(args.output_dir / "predictions.csv", index=False)

    report = classification_report(
        y, pred, labels=[0, 1, 2], target_names=NAMES, output_dict=True, zero_division=0
    )
    pd.DataFrame(report).T.to_csv(
        args.output_dir / "classification_report.csv", index_label="class"
    )
    cm = pd.DataFrame(
        confusion_matrix(y, pred, labels=[0, 1, 2]), index=NAMES, columns=NAMES
    )
    cm.to_csv(args.output_dir / "confusion_matrix.csv", index_label="actual")

    print(f"Samples: {len(df)} | Accuracy: {accuracy_score(y, pred):.4f}\n")
    print(
        classification_report(
            y, pred, labels=[0, 1, 2], target_names=NAMES, digits=4, zero_division=0
        )
    )
    print("Confusion matrix — actual rows, predicted columns:\n", cm)
    print("\nTriggered rules:\n", results["rule"].value_counts())


if __name__ == "__main__":
    main()
