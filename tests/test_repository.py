"""Offline checks for moved files, published artifacts, and bounded retention."""

from collections import Counter, deque
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import module_paths as paths
from module_io import append_jsonl_record, trim_timestamp_sets
from scripts.check_artifacts import verify_artifacts


class ArtifactTests(unittest.TestCase):
    def test_published_files_match_manifest(self):
        self.assertEqual(verify_artifacts(), 10)

    def test_paths_and_imports_are_independent_of_working_directory(self):
        code = """
import module_main, merge_link_host, module_llm_helper, module_llm_prompts
import module_paths as paths
from pathlib import Path
assert Path(paths.TOPOLOGY_FILE).is_file()
assert Path(paths.HOP_LIST_CSV).is_file()
assert Path(paths.REFERENCE_EXAMPLES_JSONL).is_file()
assert Path(paths.HOST_CSV).parent.name == 'onos_stats'
assert Path(paths.IP_HISTORY_FILE).parent.name == 'histories'
assert not Path(paths.OUTPUT_DIR).exists()
"""
        with tempfile.TemporaryDirectory() as directory:
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(paths.PROJECT_ROOT)
            environment["REACTIVE_DEFENSE_OUTPUT_DIR"] = str(Path(directory) / "run")
            subprocess.run(
                [sys.executable, "-c", code],
                cwd=directory,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    def test_reference_run_cannot_be_selected_as_writable_output(self):
        environment = os.environ.copy()
        environment["REACTIVE_DEFENSE_OUTPUT_DIR"] = str(paths.ARTIFACT_DIR)
        result = subprocess.run(
            [sys.executable, "-c", "import module_paths"],
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("published reference artifacts", result.stderr)


class RetentionTests(unittest.TestCase):
    def test_complete_timestamp_sets_are_retained(self):
        records = deque((sample, host) for sample in range(25) for host in range(3))
        trim_timestamp_sets(records, lambda row: row[0])
        self.assertEqual(
            Counter(row[0] for row in records), {n: 3 for n in range(5, 25)}
        )

    def test_jsonl_retains_latest_hundred_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "scenes.jsonl"
            for number in range(105):
                append_jsonl_record(path, {"sample": number})
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([row["sample"] for row in rows], list(range(5, 105)))
            before = path.read_bytes()
            with self.assertRaises(TypeError):
                append_jsonl_record(path, {"invalid": object()})
            self.assertEqual(path.read_bytes(), before)

    def test_collector_keeps_all_hosts_in_latest_twenty_sets(self):
        import merge_link_host as collector

        hosts = {
            ("device", index): {"ip": f"10.0.0.{index}", "mac": f"host-{index}"}
            for index in [1, 2]
        }
        counters = {
            key: {"rx_pkts": 100, "tx_pkts": 100, "rx_bytes": 1000, "tx_bytes": 1000}
            for key in hosts
        }
        with tempfile.TemporaryDirectory() as directory:
            target = str(Path(directory) / "onos_stats" / "hosts.csv")
            with (
                patch.object(collector, "HOST_CSV", target),
                patch.object(collector, "host_buffer", deque()),
                patch.object(collector, "prev_stats", {}),
                patch.object(collector, "prev_t", None),
                patch.object(collector, "fetch_hosts", return_value=hosts),
                patch.object(collector, "fetch_port_counters", return_value=counters),
                patch.object(collector, "now_iso") as clock,
            ):
                for sample in range(26):
                    clock.return_value = f"2026-01-01T00:00:{sample:02d}"
                    collector.update_host_stats(float(sample))
                with open(target, newline="") as stream:
                    rows = list(csv.DictReader(stream))
            counts = Counter(row["timestamp"] for row in rows)
            self.assertEqual(len(counts), 20)
            self.assertEqual(set(counts.values()), {2})

    def test_scene_builders_read_published_stats_and_write_to_run_directory(self):
        import module_llm_prompts as prompts

        stats = paths.ARTIFACT_DIR / "onos_stats"
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "scenes" / "scene.jsonl"
            with (
                patch.object(prompts, "HOST_CSV", str(stats / "host_stats_onos.csv")),
                patch.object(prompts, "LINK_CSV", str(stats / "link_stats_onos.csv")),
                patch.object(prompts, "SCENE_LOG", str(log)),
            ):
                host_scene, _ = prompts.build_host_scene_and_prompt()
                link_scene, _, _ = prompts.build_link_scene_and_prompt()
            self.assertTrue(host_scene["host_stats"])
            self.assertTrue(link_scene["link_stats"])
            self.assertEqual(len(log.read_text().splitlines()), 2)

    def test_link_collector_retains_twenty_complete_sets(self):
        import merge_link_host as collector

        ports = {"statistics": [{"device": "device", "ports": [{"port": 1}]}]}
        links = [
            {"link_id": name, "a": ("device", 1), "b": ("device", 2)}
            for name in ["link-a", "link-b"]
        ]
        with tempfile.TemporaryDirectory() as directory:
            target = str(Path(directory) / "onos_stats" / "links.csv")
            with (
                patch.object(collector, "LINK_CSV", target),
                patch.object(collector, "edge_buffer", deque()),
                patch.object(collector, "prev_link_stats", {}),
                patch.object(collector, "prev_link_t", None),
                patch.object(collector, "fetch_links", return_value=[]),
                patch.object(collector, "build_unique_links", return_value=links),
                patch.object(collector, "fetch_port_stats_raw", return_value=ports),
                patch.object(collector, "now_iso") as clock,
            ):
                for sample in range(25):
                    clock.return_value = f"2026-01-01T00:00:{sample:02d}"
                    collector.update_edge_stats(float(sample))
                with open(target, newline="") as stream:
                    rows = list(csv.DictReader(stream))
            counts = Counter(row["timestamp"] for row in rows)
            self.assertEqual(len(counts), 20)
            self.assertEqual(set(counts.values()), {2})

    def test_history_writers_create_directories_and_round_trip(self):
        from mtd_utils import HostIPQueueManager, RouteHistoryManager

        with tempfile.TemporaryDirectory() as directory:
            host_file = Path(directory) / "histories" / "ip.csv"
            route_file = Path(directory) / "histories" / "route.csv"
            hosts = HostIPQueueManager(host_count=2)
            hosts.set_host_ips("h1", [1, 21])
            hosts.save_to_csv(host_file)
            restored = HostIPQueueManager(host_count=2)
            restored.load_from_csv(host_file)
            self.assertEqual(restored.get_host_ips("h1"), ["1", "21"])
            routes = RouteHistoryManager(["h1", "h2"])
            routes.update_pair("h1", "h2", 3)
            routes.save_to_csv(route_file)
            restored_routes = RouteHistoryManager(["h1", "h2"])
            restored_routes.load_from_csv(route_file)
            self.assertEqual(restored_routes.get_pair_history("h1", "h2"), [3])


class MainLoopTests(unittest.TestCase):
    def test_one_cycle_dispatches_without_enabling_example_logging(self):
        import module_main as main

        with (
            patch.object(main, "HostIPQueueManager"),
            patch.object(main, "RouteHistoryManager"),
            patch.object(
                main,
                "build_host_scene_and_prompt",
                return_value=({"host_stats": []}, ""),
            ),
            patch.object(
                main,
                "build_link_scene_and_prompt",
                return_value=({"link_stats": []}, "", "timestamp"),
            ),
            patch.object(main, "code_filter_hosts", return_value=("{}", [])),
            patch.object(main, "code_filter_links", return_value=("{}", [])),
            patch.object(
                main,
                "get_flagged_entities_with_trends",
                return_value=({}, {}, [], [], [], []),
            ),
            patch.object(main, "build_final_prompt", return_value="test prompt"),
            patch.object(
                main,
                "json_check",
                return_value=('{"final_decision":"do_nothing"}', 0.0),
            ),
            patch.object(main, "path_selector", return_value=[]),
            patch.object(
                main, "dispatch_mitigation", return_value=(None, None)
            ) as dispatch,
            patch.object(main, "save_example") as save,
            patch.object(main.time, "sleep", side_effect=KeyboardInterrupt),
        ):
            with self.assertRaises(KeyboardInterrupt):
                main.main()
            self.assertEqual(dispatch.call_args.args[1], paths.HOP_LIST_CSV)
            save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
