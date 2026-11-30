"""Run the reactive defense loop using telemetry filters and model decisions."""

import json
import time

import module_paths as paths
from module_llm_helper import (
    dispatch_mitigation,
    get_flagged_entities_with_trends,
    json_check,
    make_example,
    save_example,
    validate_effect,
)
from module_llm_prompts import (
    build_final_prompt,
    build_host_scene_and_prompt,
    build_link_scene_and_prompt,
)
from module_path_selector import path_selector
from module_static_function import code_filter_hosts, code_filter_links
from mtd_utils import HostIPQueueManager, RouteHistoryManager, all_hosts


def main():
    # Restore persisted histories before starting the defense loop.
    ip_manager = HostIPQueueManager()

    route_manager = RouteHistoryManager(all_hosts, queue_size=10)
    route_manager.load_from_csv()

    for i in range(1, 41):
        ip_manager.set_host_ips(f"h{i}", [i])

    ip_manager.load_from_csv()

    while True:

        # Filter host and link trends before requesting the final model decision.
        scene, prompt = build_host_scene_and_prompt()
        out, flagged_macs = code_filter_hosts(scene["host_stats"])

        print("\nFlagged Hosts:", flagged_macs)

        scene2, prompt2, decision_ts = build_link_scene_and_prompt()
        out2, flagged_links = code_filter_links(scene2["link_stats"])

        print("\nFlagged Links:", flagged_links)

        (
            host_report,
            link_report,
            flagged_macs,
            flagged_links,
            flagged_host_stats,
            flagged_link_stats,
        ) = get_flagged_entities_with_trends(out, out2)

        fusion_scene = {
            "flagged_host_stats": flagged_host_stats,
            "flagged_link_stats": flagged_link_stats,
            "policy_order": ["do_nothing", "rm", "ip"],
        }

        history_summary = ""

        # Fuse flagged entities into a single mitigation decision.
        final_prompt = build_final_prompt(fusion_scene, history_summary)

        final_out, final_latency = json_check(final_prompt)
        final_obj = json.loads(final_out)

        print("\nLLM Response:", json.dumps(final_obj, indent=2))
        print("Latency:", final_latency)

        # Select and apply mitigation using the current route database.
        candidates = (
            path_selector(final_obj, paths.HOP_LIST_CSV)
            if final_obj.get("final_decision") == "rm"
            else []
        )

        for c in candidates:
            print(c)

        ip_result, route_result = dispatch_mitigation(
            final_obj, paths.HOP_LIST_CSV, ip_manager, route_manager
        )

        # Optional validation and example logging.
        # validation_out = validate_effect(fusion_scene, final_obj, decision_ts)
        # example = make_example(
        #     fusion_scene,
        #     final_obj,
        #     validation_out,
        #     ip_result,
        #     route_result,
        # )
        # save_example(example)
        #
        # outcome = example.get("outcome", {})
        # act = example.get("mtd_action", {})
        # print(
        #     f"[RESULT] {outcome.get('label')} | "
        #     f"score={outcome.get('score'):.3f} | "
        #     f"sel={outcome.get('selected_score'):.3f} | "
        #     f"other={outcome.get('other_candidate_score'):.3f} | "
        #     f"ip={act.get('ip_changes')} | "
        #     f"route={act.get('route_changes')}"
        # )

        time.sleep(10)


if __name__ == "__main__":
    main()
