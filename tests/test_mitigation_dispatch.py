"""Verify exclusive mitigation actions and harmless handling of invalid decisions."""

import unittest
from unittest.mock import Mock, patch

import module_llm_helper as helper


class MitigationDispatchTests(unittest.TestCase):
    def test_supported_decisions_apply_only_the_selected_action(self):
        ip_manager = Mock()
        route_manager = Mock()
        candidates = [{"host1": "h1", "host2": "h2", "option_number": 1}]
        for decision in ["ip", "rm", "do_nothing"]:
            with self.subTest(decision=decision):
                with (
                    patch.object(
                        helper, "path_selector", return_value=candidates
                    ) as select,
                    patch.object(
                        helper, "do_ip_shuffle", return_value="ip-result"
                    ) as mutate_ip,
                    patch.object(
                        helper, "do_rm", return_value="route-result"
                    ) as mutate_route,
                ):
                    response = {
                        "final_decision": decision,
                        "final_macs": ["host-mac"],
                        "final_links": ["link-id"],
                    }
                    result = helper.dispatch_mitigation(
                        response, "custom-routes.csv", ip_manager, route_manager
                    )
                    if decision == "ip":
                        self.assertEqual(result, ("ip-result", None))
                        mutate_ip.assert_called_once_with(["host-mac"], ip_manager)
                        select.assert_not_called()
                        mutate_route.assert_not_called()
                    elif decision == "rm":
                        self.assertEqual(result, (None, "route-result"))
                        select.assert_called_once_with(
                            response, "custom-routes.csv", max_blocked_use=0
                        )
                        mutate_route.assert_called_once_with(
                            ["link-id"], candidates, route_manager
                        )
                        mutate_ip.assert_not_called()
                    else:
                        self.assertEqual(result, (None, None))
                        select.assert_not_called()
                        mutate_ip.assert_not_called()
                        mutate_route.assert_not_called()

    def test_removed_combined_action_and_invalid_decisions_do_not_mutate(self):
        for decision in ["both", "invalid"]:
            with self.subTest(decision=decision):
                with (
                    patch.object(helper, "path_selector") as select,
                    patch.object(helper, "do_ip_shuffle") as mutate_ip,
                    patch.object(helper, "do_rm") as mutate_route,
                ):
                    result = helper.dispatch_mitigation(
                        {
                            "final_decision": decision,
                            "final_macs": ["host-mac"],
                            "final_links": ["link-id"],
                        },
                        "unused-routes.csv",
                        Mock(),
                        Mock(),
                    )
                    self.assertEqual(result, (None, None))
                    select.assert_not_called()
                    mutate_ip.assert_not_called()
                    mutate_route.assert_not_called()


if __name__ == "__main__":
    unittest.main()
