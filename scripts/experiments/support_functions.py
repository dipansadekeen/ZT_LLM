"""Shared dataset loading, model requests, metrics, and experiment runners.

Stored actions map to experiment names: ip = HM (host mutation),
rm = RM (route mutation), and do_nothing = no_action.
"""

import argparse
from collections import Counter
import csv
from datetime import datetime
import json
import os
from pathlib import Path
import re
import time

DECISION_TO_LABEL = {"do_nothing": 0, "ip": 1, "rm": 2}
LABEL_TO_DECISION = {value: key for key, value in DECISION_TO_LABEL.items()}
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def call_cloud_llm(prompt, model_name):
    if model_name.startswith("gemini"):
        return call_gemini(prompt, model_name)
    key = os.environ.get("OLLAMA_API_KEY", "").strip()
    if not key:
        raise RuntimeError("Set OLLAMA_API_KEY before running Ollama experiments.")
    import requests

    payload = {
        "model": model_name,
        "messages": [
            {"role": "system", "content": "Return ONLY valid JSON. No text."},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "options": {"temperature": 0, "top_p": 0.9},
    }
    start = time.perf_counter()
    response = requests.post(
        os.environ.get("OLLAMA_CLOUD_URL", "https://ollama.com/api/chat"),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json=payload,
        timeout=300,
    )
    response.raise_for_status()
    output = response.json().get("message", {}).get("content", "").strip()
    return output, time.perf_counter() - start


def call_gemini(prompt, model_name):
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise RuntimeError("Set GEMINI_API_KEY before running Gemini experiments.")
    import requests

    start = time.perf_counter()
    response = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
        headers={"x-goog-api-key": key},
        json={
            "systemInstruction": {
                "parts": [{"text": "Return ONLY valid JSON. No text."}]
            },
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0, "topP": 0.9},
        },
        timeout=300,
    )
    response.raise_for_status()
    parts = response.json()["candidates"][0]["content"]["parts"]
    output = "".join(
        part.get("text", "") for part in parts if not part.get("thought", False)
    )
    return output.strip(), time.perf_counter() - start


def get_decision_label(prompt, model_name, max_retries=3, client=None):
    client = client or call_cloud_llm
    last_out, last_latency = "", 0.0
    for attempt in range(1, max_retries + 1):
        try:
            output, latency = client(prompt, model_name)
            last_out, last_latency = output, latency
            parsed = json.loads(output)
            decision = str(parsed.get("final_decision", "")).strip().lower()
            if decision in DECISION_TO_LABEL:
                return DECISION_TO_LABEL[decision], decision, parsed, output, latency
            print(f"[RETRY {attempt}/{max_retries}] Invalid final_decision.")
        except (ValueError, TypeError, AttributeError):
            print(f"[RETRY {attempt}/{max_retries}] Invalid response JSON.")
        except Exception as exc:
            print(
                f"[RETRY {attempt}/{max_retries}] Request failed: {type(exc).__name__}."
            )
    return -1, "invalid", {}, last_out, last_latency


def safe_max(values):
    return max(values) if values else 0.0


def build_scene_from_stats(host_stats, link_stats):
    return {"host_stats": host_stats, "link_stats": link_stats}


def quote_unquoted_keys(text):
    return re.sub(r"(^|[{,]\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:)", r'\1"\2"\3', text)


def quote_mac_values(text):
    return re.sub(
        r'("mac"\s*:\s*)([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})', r'\1"\2"', text
    )


def quote_link_id_values(text):
    return re.sub(r'("link_id"\s*:\s*)(of:[^,\]}]+)', r'\1"\2"', text)


def parse_scene_text(scene_text):
    fixed = str(scene_text).strip().replace("`", "")
    if not fixed.startswith("{"):
        fixed = "{" + fixed
    if not fixed.endswith("}"):
        fixed += "}"
    return json.loads(
        quote_link_id_values(quote_mac_values(quote_unquoted_keys(fixed)))
    )


def load_test_cases(csv_path, max_samples=None):
    cases = []
    with open(csv_path, newline="", encoding="utf-8-sig") as stream:
        reader = csv.reader(stream)
        header = next(reader, None)
        if header is None or [value.strip().lower() for value in header[:2]] != [
            "scene",
            "label",
        ]:
            raise ValueError(
                "CSV must start with scene and label columns; victims is optional."
            )
        for index, row in enumerate(reader, 1):
            if len(row) < 2 or row[1].strip() not in {"0", "1", "2"}:
                print(f"[SKIP] Row {index}: missing or invalid label.")
                continue
            raw_scene = parse_scene_text(row[0])
            label = int(row[1].strip())
            cases.append(
                {
                    "scene_id": index,
                    "ground_truth": label,
                    "ground_truth_decision": LABEL_TO_DECISION[label],
                    "victims": row[2].strip() if len(row) > 2 else "",
                    "scene": build_scene_from_stats(
                        raw_scene.get("host_stats", []), raw_scene.get("link_stats", [])
                    ),
                }
            )
            if max_samples is not None and len(cases) >= max_samples:
                break
    distribution = Counter(case["ground_truth"] for case in cases)
    print(f"Loaded {len(cases)} valid cases from {csv_path}: {dict(distribution)}")
    return cases


def compute_metrics(y_true, y_pred):
    try:
        from sklearn.metrics import accuracy_score, confusion_matrix
        from sklearn.metrics import precision_recall_fscore_support
    except ImportError:
        return {
            "accuracy": (
                round(sum(a == b for a, b in zip(y_true, y_pred)) / len(y_true), 4)
                if y_true
                else 0.0
            ),
            "precision_macro": None,
            "recall_macro": None,
            "f1_macro": None,
            "precision_weighted": None,
            "recall_weighted": None,
            "f1_weighted": None,
            "confusion_matrix": None,
        }
    if not y_true:
        return {}
    metrics = {"accuracy": round(float(accuracy_score(y_true, y_pred)), 4)}
    for average in ("macro", "weighted"):
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, y_pred, labels=[0, 1, 2], average=average, zero_division=0
        )
        metrics.update(
            {
                f"precision_{average}": round(float(precision), 4),
                f"recall_{average}": round(float(recall), 4),
                f"f1_{average}": round(float(f1), 4),
            }
        )
    metrics["confusion_matrix"] = confusion_matrix(
        y_true, y_pred, labels=[0, 1, 2]
    ).tolist()
    return metrics


def run_model(model_name, test_cases, prompt_builder, client=None, max_retries=3):
    rows, y_true, y_pred = [], [], []
    print(
        f"Model: {model_name} | Start: {datetime.now().isoformat(timespec='seconds')} | Cases: {len(test_cases)}"
    )
    for index, case in enumerate(test_cases, 1):
        scene = case["scene"]
        predicted, decision, parsed, raw, latency = get_decision_label(
            prompt_builder(scene), model_name, max_retries=max_retries, client=client
        )
        ground_truth = case["ground_truth"]
        macs = parsed.get("final_macs", [])
        links = parsed.get("final_links", [])
        victims = macs if decision == "ip" else links if decision == "rm" else []
        rows.append(
            {
                "scene": json.dumps(scene, ensure_ascii=False),
                "label": ground_truth,
                "victim": case.get("victims", ""),
                "predicted": predicted,
                "predicted_victim": json.dumps(victims, ensure_ascii=False),
                "predicted_decision": decision,
                "correct": int(predicted == ground_truth) if predicted != -1 else "N/A",
                "latency_s": round(latency, 3),
                "final_macs": json.dumps(macs, ensure_ascii=False),
                "final_links": json.dumps(links, ensure_ascii=False),
                "raw_response": raw,
                "error": "No valid decision after retries" if predicted == -1 else "",
            }
        )
        if predicted != -1:
            y_true.append(ground_truth)
            y_pred.append(predicted)
        print(
            f"[{index}/{len(test_cases)}] True={ground_truth} Predicted={predicted} Latency={latency:.2f}s"
        )
    metrics = compute_metrics(y_true, y_pred) if y_true else {}
    metrics.update(
        total_cases=len(test_cases),
        valid_cases=len(y_true),
        invalid_cases=len(test_cases) - len(y_true),
    )
    return rows, metrics


def save_results(rows, metrics, output_name, output_dir=RESULTS_DIR):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", output_name)
    result_csv = output_dir / f"results_{safe_name}.csv"
    metric_json = output_dir / f"metrics_{safe_name}.json"
    if rows:
        with result_csv.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    metric_json.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Saved results: {result_csv}\nSaved metrics: {metric_json}")
    return result_csv, metric_json


def print_prediction_count_table(metrics):
    matrix = metrics.get("confusion_matrix")
    if matrix is None:
        print("No confusion matrix available.")
        return
    print("Rows = true label; columns = predicted label [do_nothing, ip, rm]")
    for label, row in enumerate(matrix):
        print(f"{LABEL_TO_DECISION[label]:<14} {row} total={sum(row)}")
    print(
        f"Accuracy={metrics.get('accuracy')} Macro-F1={metrics.get('f1_macro')} Valid={metrics.get('valid_cases')}/{metrics.get('total_cases')}"
    )


def add_dataset_arguments(parser, output_dir):
    parser.add_argument("--data", type=Path, required=True, help="Input CSV dataset.")
    parser.add_argument("--output-dir", type=Path, default=output_dir)
    parser.add_argument("--max-samples", type=int, default=None)
    parser.add_argument("--max-retries", type=int, default=3)


def validate_dataset_arguments(parser, args):
    if args.max_samples is not None and args.max_samples < 1:
        parser.error("--max-samples must be positive.")
    if args.max_retries < 1:
        parser.error("--max-retries must be positive.")
    if not args.data.is_file():
        parser.error(f"Dataset does not exist: {args.data}")


def require_api_key(model_names):
    for model_name in model_names:
        variable = (
            "GEMINI_API_KEY" if model_name.startswith("gemini") else "OLLAMA_API_KEY"
        )
        if not os.environ.get(variable, "").strip():
            raise RuntimeError(f"Set {variable} before running {model_name}.")


def run_experiment_cli(
    prompt_builder, experiment_name, argv=None, scene_transform=None
):
    parser = argparse.ArgumentParser(
        description=f"Run the {experiment_name} experiment."
    )
    add_dataset_arguments(parser, RESULTS_DIR / experiment_name)
    parser.add_argument("--model", default="gpt-oss:120b-cloud")
    parser.add_argument("--output-name", default=None)
    args = parser.parse_args(argv)
    validate_dataset_arguments(parser, args)
    require_api_key([args.model])
    cases = load_test_cases(args.data, args.max_samples)
    if not cases:
        parser.error("Dataset contains no valid cases.")
    if scene_transform is not None:
        cases = [{**case, "scene": scene_transform(case["scene"])} for case in cases]
    rows, metrics = run_model(
        args.model, cases, prompt_builder, max_retries=args.max_retries
    )
    save_results(
        rows,
        metrics,
        args.output_name or f"{experiment_name}-{args.model}",
        args.output_dir,
    )
    print_prediction_count_table(metrics)
