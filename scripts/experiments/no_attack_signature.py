"""Run the no_attack_signature ablation extracted from workbook.ipynb."""

import json

if __package__:
    from .parameters import prompt_parameters as parameters
    from .support_functions import run_experiment_cli
else:
    from parameters import prompt_parameters as parameters
    from support_functions import run_experiment_cli


def build_final_decision_prompt(scene: dict) -> str:
    return f"""
You are the final SDN security decision layer.

You receive telemetry about suspected hosts and suspected links.
Your task is to decide the final Moving Target Defense action.

Available decisions:
- "ip": use IP mutation for host-side flooding
- "rm": use route mutation for link flooding / link exhaustion
- "do_nothing": no action

Thresholds:
- Ordinary hosts normally operate near {parameters.HOST_BENIGN_PPS_MIN:g}-{parameters.HOST_BENIGN_PPS_MAX:g} pps.
- The aggregation host {parameters.CENTRAL_HOST_NAME} normally operates near {parameters.CENTRAL_HOST_BASELINE_PPS:g} pps because it communicates with approximately {parameters.CENTRAL_HOST_PEER_COUNT} hosts.
- The link capacity is {parameters.CAPACITY_MBPS:g} Mbps = {parameters.CAPACITY_MBPS * parameters.KBPS_PER_MBPS:g} kbps.
- The link congestion threshold is {parameters.LINK_CAPACITY_FACTOR:.0%} utilization = {parameters.LINK_CAPACITY_MBPS:g} Mbps = {parameters.LINK_CAPACITY_KBPS:g} kbps.

Analyze the provided host and link telemetry using these thresholds.
Select the appropriate final decision.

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
- final_links must contain only links that should be avoided or rerouted.
- If final_decision is "do_nothing", return empty lists for final_macs and final_links.
- If final_decision is "ip", include the selected host MACs in final_macs and return final_links as an empty list.
- If final_decision is "rm", include the selected link IDs in final_links.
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
    return run_experiment_cli(
        build_final_decision_prompt,
        "no_attack_signature",
        argv=argv,
    )


if __name__ == "__main__":
    main()
