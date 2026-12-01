"""Run the notebook's full-prompt LLM evaluation with one or more models."""

import argparse
import json
from zipfile import ZipFile

if __package__:
    from .parameters import prompt_parameters as parameters
    from .support_functions import (
        RESULTS_DIR,
        add_dataset_arguments,
        load_test_cases,
        print_prediction_count_table,
        require_api_key,
        run_model,
        save_results,
        validate_dataset_arguments,
    )
else:
    from parameters import prompt_parameters as parameters
    from support_functions import (
        RESULTS_DIR,
        add_dataset_arguments,
        load_test_cases,
        print_prediction_count_table,
        require_api_key,
        run_model,
        save_results,
        validate_dataset_arguments,
    )

MODEL_OUTPUT_NAMES = {
    "gemma4:31b-cloud": "gemma4_31b-results",
    "gpt-oss:120b-cloud": "full_output-gptoss120b_cloud",
    "gpt-oss:20b-cloud": "full_output--oss20b_cloud",
    "nemotron-3-super:cloud": "nemotron-3-super-results",
    "gemini-3.5-flash-lite": "full_output--gemini-3.5-flash-lite",
}


def build_final_decision_prompt(scene: dict) -> str:
    return f"""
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
- Ordinary hosts normally operate near {parameters.HOST_BENIGN_PPS_MIN:g}-{parameters.HOST_BENIGN_PPS_MAX:g} pps.
- The aggregation host {parameters.CENTRAL_HOST_NAME} ({parameters.CENTRAL_HOST_MAC}) may normally operate near {parameters.CENTRAL_HOST_BASELINE_PPS:g} pps because it communicates with approximately {parameters.CENTRAL_HOST_PEER_COUNT} hosts.
- Evaluate {parameters.CENTRAL_HOST_NAME} against its own aggregate baseline, not the ordinary-host baseline.
- Link flooding means a link is near or above the bandwidth limit.
- The link capacity is {parameters.CAPACITY_MBPS:g} Mbps = {parameters.CAPACITY_MBPS * parameters.KBPS_PER_MBPS:g} kbps.
- The link congestion threshold is {parameters.LINK_CAPACITY_FACTOR:.0%} utilization = {parameters.LINK_CAPACITY_MBPS:g} Mbps = {parameters.LINK_CAPACITY_KBPS:g} kbps.
- Use link rx_kbps and tx_kbps to detect link congestion.
- UDP flooding can exhaust links at different packet rates. Assess link flooding using bandwidth relative to capacity and traffic distribution; even large host-rate bursts can reflect link flooding when multiple flows overload a shared link without a distinct victim-host concentration.

Thresholds:
- A current burst or sustained rise in a host’s rx_pps beyond its normal {parameters.HOST_BENIGN_PPS_MIN:g}–{parameters.HOST_BENIGN_PPS_MAX:g} pps range, especially when tx_pps stays much lower, indicates a host flooding victim pattern; low tx_pps alone is not evidence of no attack.
- Link rx_kbps or tx_kbps near or above {parameters.LINK_CAPACITY_KBPS:g} kbps indicates link congestion.

Decision priority:
- Evaluate the latest datapoints first; ignore earlier host or link threshold breaches when the corresponding values have returned below the attack condition.
- A sharp decline in host rx_pps suggests recovery; treat flooding as inactive only when the latest rate returns to that host’s normal range.
- If any host’s latest rx_pps > {parameters.HOST_IP_OVERRIDE_PPS:g}, beyond which packet loss was observed to begin in this testbed, choose "ip", regardless of link congestion, traffic symmetry, or shared-flow loading.
- Otherwise, choose "ip" when links are below capacity and a host shows an active abnormal rx_pps elevation above its respective baseline, supported by a victim-host pattern.
- Otherwise, choose "rm" when a link’s latest rx_kbps or tx_kbps near or above {parameters.LINK_CAPACITY_KBPS:g}.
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
  "confidence": {parameters.CONFIDENCE_MIN},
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
- confidence must be between {parameters.CONFIDENCE_MIN} and {parameters.CONFIDENCE_MAX}.
- severity must be exactly "low", "medium", "high", or "critical".
- observation must summarize the detected host and link conditions.
- Each observation reason must mention exactly one of:
  - attack_type=host_flooding
  - attack_type=link_flooding
  - attack_type=no_attack

Input:
{json.dumps(scene, ensure_ascii=False)}

Return JSON only.
""".strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_dataset_arguments(parser, RESULTS_DIR / "llm_runs")
    parser.add_argument("--models", nargs="+", default=list(MODEL_OUTPUT_NAMES))
    args = parser.parse_args(argv)
    validate_dataset_arguments(parser, args)
    require_api_key(args.models)
    cases = load_test_cases(args.data, args.max_samples)
    if not cases:
        parser.error("Dataset contains no valid cases.")
    outputs = []
    for model_name in args.models:
        rows, metrics = run_model(
            model_name, cases, build_final_decision_prompt, max_retries=args.max_retries
        )
        output_name = MODEL_OUTPUT_NAMES.get(model_name, model_name)
        outputs.extend(save_results(rows, metrics, output_name, args.output_dir))
        print_prediction_count_table(metrics)
    archive_path = args.output_dir / "all_model_results.zip"
    with ZipFile(archive_path, "w") as archive:
        for path in dict.fromkeys(outputs):
            archive.write(path, arcname=path.name)
    print(f"Saved result archive: {archive_path}")


if __name__ == "__main__":
    main()
