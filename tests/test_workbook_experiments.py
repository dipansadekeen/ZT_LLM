"""Offline checks for the standalone workbook experiments."""

import contextlib
import ast
import copy
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from config.internal import prompt_parameters as parameters
from scripts.experiments import last_data_only, llm_runs, no_attack_signature
from scripts.experiments import rule_based, support_functions as support

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS_DIR = ROOT / "scripts" / "experiments"


class WorkbookExperimentTests(unittest.TestCase):
    def setUp(self):
        temporary_root = ROOT / "logs" / "runs" / "evaluation-tests"
        temporary_root.mkdir(parents=True, exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=temporary_root)
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)

    def write_dataset(self, scenes, labels):
        dataset = self.path / "dataset.csv"
        with dataset.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["scene", "label", "victims"])
            writer.writerows(
                [json.dumps(scene), label, ""] for scene, label in zip(scenes, labels)
            )
        return dataset

    def test_last_point_ablation_preserves_input_and_entity_fields(self):
        scene = {
            "host_stats": [{"mac": "h1", "rx_pps_trend": [1, 2, 3], "other": "value"}],
            "link_stats": [{"link_id": "l1", "rx_kbps_trend": []}],
        }
        original = copy.deepcopy(scene)
        transformed = last_data_only.last_point_only(scene)
        self.assertEqual(scene, original)
        self.assertEqual(transformed["host_stats"][0]["rx_pps_trend"], [3])
        self.assertEqual(transformed["host_stats"][0]["other"], "value")
        self.assertEqual(transformed["link_stats"][0]["rx_kbps_trend"], [])

    def test_prompt_variants_are_independent(self):
        scene = {"host_stats": [], "link_stats": []}
        full = llm_runs.build_final_decision_prompt(scene)
        ablated = no_attack_signature.build_final_decision_prompt(scene)
        self.assertIn("Host flooding signature", full)
        self.assertNotIn("Host flooding signature", ablated)
        self.assertIn(json.dumps(scene), full)
        self.assertIn(json.dumps(scene), ablated)
        self.assertEqual(full, llm_runs.build_final_decision_prompt(scene))

    def test_scene_parser_accepts_notebook_style_unquoted_values(self):
        text = "host_stats: [{mac: 00:00:00:00:00:01}], link_stats: [{link_id: of:0000000000000001:1 -> of:0000000000000002:2}]"
        scene = support.parse_scene_text(text)
        self.assertEqual(scene["host_stats"][0]["mac"], "00:00:00:00:00:01")
        self.assertIn("->", scene["link_stats"][0]["link_id"])

    def test_csv_loading_and_sample_limit(self):
        dataset = self.path / "dataset.csv"
        scene = {"host_stats": [], "link_stats": []}
        with dataset.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["scene", "label", "victims"])
            writer.writerows([[json.dumps(scene), label, ""] for label in [0, 1, 2]])
        with contextlib.redirect_stdout(io.StringIO()):
            cases = support.load_test_cases(dataset, max_samples=2)
        self.assertEqual([case["ground_truth"] for case in cases], [0, 1])
        self.assertEqual(cases[1]["ground_truth_decision"], "ip")

    def test_retry_accepts_only_valid_decision(self):
        responses = iter(
            [
                ("not JSON", 0.1),
                ('{"final_decision":"unknown"}', 0.2),
                ('{"final_decision":"rm"}', 0.3),
            ]
        )
        with contextlib.redirect_stdout(io.StringIO()):
            result = support.get_decision_label(
                "prompt", "model", client=lambda *_: next(responses)
            )
        self.assertEqual(result[:2], (2, "rm"))
        self.assertEqual(result[-1], 0.3)

    def test_run_model_records_invalid_cases_and_saves_outputs(self):
        cases = [
            {"ground_truth": label, "scene": {"host_stats": [], "link_stats": []}}
            for label in [1, 2]
        ]
        responses = iter(
            [
                (json.dumps({"final_decision": "ip", "final_macs": ["h1"]}), 0.1),
                ("invalid", 0.2),
            ]
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rows, metrics = support.run_model(
                "model",
                cases,
                lambda scene: "prompt",
                client=lambda *_: next(responses),
                max_retries=1,
            )
            csv_path, json_path = support.save_results(
                rows, metrics, "test:model", self.path
            )
        self.assertEqual(metrics["total_cases"], 2)
        self.assertEqual(metrics["valid_cases"], 1)
        self.assertEqual(metrics["invalid_cases"], 1)
        self.assertEqual(metrics["accuracy"], 1.0)
        self.assertEqual(json.loads(rows[0]["predicted_victim"]), ["h1"])
        self.assertEqual(rows[1]["predicted"], -1)
        self.assertTrue(rows[1]["error"])
        self.assertTrue(csv_path.is_file())
        self.assertEqual(json.loads(json_path.read_text())["invalid_cases"], 1)

    def test_api_key_is_required_before_network_request(self):
        with patch.dict("os.environ", {"OLLAMA_API_KEY": "", "GEMINI_API_KEY": ""}):
            with self.assertRaisesRegex(RuntimeError, "OLLAMA_API_KEY"):
                support.call_cloud_llm("prompt", "gpt-oss:120b-cloud")
            with self.assertRaisesRegex(RuntimeError, "GEMINI_API_KEY"):
                support.call_cloud_llm("prompt", "gemini-test")

    def test_rule_priority_and_link_threshold(self):
        severe = {
            "host": [{"id": "h2", "rx_pps_trend": [1001], "tx_pps_trend": [1001]}],
            "link": [],
        }
        self.assertEqual(rule_based.rule_decision(severe)[0], 1)
        links = {"host": [], "link": [{"rx_kbps_trend": [7000], "tx_kbps_trend": [0]}]}
        self.assertEqual(rule_based.rule_decision(links)[0], 0)
        links["link"][0]["rx_kbps_trend"] = [7001]
        self.assertEqual(rule_based.rule_decision(links)[0], 2)
        self.assertEqual(rule_based.rule_decision({"host": [], "link": []})[0], 0)

    def test_rule_parser_runs_without_ml_cell_state(self):
        scene = rule_based.parse_scene(
            {"host_stats": [{"mac": "h2", "rx_pps_trend": [400]}], "link_stats": []}
        )
        self.assertEqual(rule_based.rule_decision(scene)[0], 1)

    def test_experiment_prompts_use_shared_baseline_settings(self):
        scene = {"host_stats": [], "link_stats": []}
        for module in [llm_runs, last_data_only, no_attack_signature]:
            with self.subTest(module=module.__name__):
                prompt = module.build_final_decision_prompt(scene)
                self.assertIn("10 Mbps = 10000 kbps", prompt)
                self.assertIn("70% utilization = 7 Mbps = 7000 kbps", prompt)
                self.assertNotIn("9000", prompt)

    def test_shared_settings_propagate_to_each_prompt_variant(self):
        with patch.multiple(
            parameters,
            CAPACITY_MBPS=20,
            LINK_CAPACITY_FACTOR=0.6,
            LINK_CAPACITY_MBPS=12,
            LINK_CAPACITY_KBPS=12000,
            HOST_BENIGN_PPS_MIN=11,
            HOST_BENIGN_PPS_MAX=222,
            CENTRAL_HOST_NAME="collector",
            CENTRAL_HOST_MAC="00:00:00:00:00:aa",
            CENTRAL_HOST_BASELINE_PPS=850,
            CENTRAL_HOST_PEER_COUNT=42,
            HOST_IP_OVERRIDE_PPS=1350,
            CONFIDENCE_MIN=0.2,
            CONFIDENCE_MAX=0.9,
        ):
            for module in [llm_runs, last_data_only, no_attack_signature]:
                with self.subTest(module=module.__name__):
                    prompt = module.build_final_decision_prompt(
                        {"host_stats": [], "link_stats": []}
                    )
                    self.assertIn("20 Mbps = 20000 kbps", prompt)
                    self.assertIn("60% utilization = 12 Mbps = 12000 kbps", prompt)
                    self.assertIn("11-222 pps", prompt)
                    self.assertIn("collector", prompt)
                    self.assertIn("850 pps", prompt)
                    self.assertIn("42 hosts", prompt)
                    self.assertIn('"confidence": 0.2', prompt)
                    self.assertIn("between 0.2 and 0.9", prompt)
                    if module is not no_attack_signature:
                        self.assertIn("00:00:00:00:00:aa", prompt)
                        self.assertIn("rx_pps > 1350", prompt)

    def test_rule_baseline_uses_shared_settings_and_central_host_identity(self):
        with patch.multiple(
            parameters,
            HOST_BENIGN_PPS_MAX=450,
            CENTRAL_HOST_BASELINE_PPS=900,
            CENTRAL_HOST_MAC="00:00:00:00:00:aa",
            HOST_IP_OVERRIDE_PPS=2000,
            LINK_CAPACITY_KBPS=12000,
        ):
            central = {
                "host": [
                    {
                        "id": "00:00:00:00:00:aa",
                        "rx_pps_trend": [800],
                        "tx_pps_trend": [0],
                    }
                ],
                "link": [],
            }
            self.assertEqual(rule_based.rule_decision(central)[0], 0)
            central["host"][0]["id"] = "ordinary"
            self.assertEqual(rule_based.rule_decision(central)[0], 1)
            central["host"][0].update(rx_pps_trend=[2001], tx_pps_trend=[2001])
            self.assertEqual(rule_based.rule_decision(central)[1], "severe_host_rx")
            links = {
                "host": [],
                "link": [{"rx_kbps_trend": [12000], "tx_kbps_trend": [0]}],
            }
            self.assertEqual(rule_based.rule_decision(links)[0], 0)
            links["link"][0]["rx_kbps_trend"] = [12001]
            self.assertEqual(rule_based.rule_decision(links)[0], 2)

    def test_notebook_loads_shared_configuration_and_parameterizes_prompts(self):
        notebook = json.loads(
            (EXPERIMENTS_DIR / "workbook.ipynb").read_text(encoding="utf-8")
        )
        setup = None
        prompt_functions = []
        for cell in notebook["cells"]:
            if cell.get("cell_type") != "code":
                continue
            source = "".join(cell["source"])
            tree = ast.parse(source)
            if any(
                isinstance(node, ast.ImportFrom) and node.module == "config.internal"
                for node in tree.body
            ):
                setup = source
            prompt_functions.extend(
                node
                for node in tree.body
                if isinstance(node, ast.FunctionDef)
                and node.name == "build_final_decision_prompt"
            )
        self.assertIsNotNone(setup)
        namespace = {"json": json}
        with contextlib.redirect_stdout(io.StringIO()):
            exec(compile(setup, "notebook_setup", "exec"), namespace)
        self.assertIs(namespace["parameters"], parameters)
        self.assertGreaterEqual(len(prompt_functions), 3)
        with patch.multiple(
            parameters,
            LINK_CAPACITY_FACTOR=0.8,
            LINK_CAPACITY_MBPS=8,
            LINK_CAPACITY_KBPS=8000,
        ):
            for function in prompt_functions:
                exec(
                    compile(
                        ast.Module(body=[function], type_ignores=[]),
                        "notebook_prompt",
                        "exec",
                    ),
                    namespace,
                )
                prompt = namespace["build_final_decision_prompt"](
                    {"host_stats": [], "link_stats": []}
                )
                self.assertIn("80% utilization = 8 Mbps = 8000 kbps", prompt)
                self.assertNotIn("9000", prompt)

    def test_llm_cli_exports_each_model_and_archive(self):
        dataset = self.write_dataset([{"host_stats": [], "link_stats": []}], [0])
        output_dir = self.path / "llm"
        models = ["gpt-oss:120b-cloud", "gpt-oss:20b-cloud"]
        with (
            patch.object(llm_runs, "require_api_key") as require_key,
            patch.object(
                support,
                "call_cloud_llm",
                return_value=('{"final_decision":"do_nothing"}', 0.1),
            ) as client,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            llm_runs.main(
                [
                    "--data",
                    str(dataset),
                    "--output-dir",
                    str(output_dir),
                    "--models",
                    *models,
                ]
            )
        require_key.assert_called_once_with(models)
        self.assertEqual(client.call_count, 2)
        with ZipFile(output_dir / "all_model_results.zip") as archive:
            expected = {
                f"{prefix}_{llm_runs.MODEL_OUTPUT_NAMES[model]}.{extension}"
                for model in models
                for prefix, extension in [("results", "csv"), ("metrics", "json")]
            }
            self.assertEqual(set(archive.namelist()), expected)
            for model in models:
                name = llm_runs.MODEL_OUTPUT_NAMES[model]
                metrics = json.loads(archive.read(f"metrics_{name}.json"))
                self.assertEqual(metrics["valid_cases"], 1)
                self.assertEqual(metrics["invalid_cases"], 0)
                rows = list(
                    csv.DictReader(
                        io.StringIO(archive.read(f"results_{name}.csv").decode("utf-8"))
                    )
                )
                self.assertEqual(rows[0]["predicted_decision"], "do_nothing")

    def test_ablation_clis_apply_their_own_scene_transform(self):
        scene = {
            "host_stats": [{"mac": "h2", "rx_pps_trend": [10, 20, 30]}],
            "link_stats": [],
        }
        dataset = self.write_dataset([scene, scene], [0, 0])
        for module, expected_scene in [
            (last_data_only, last_data_only.last_point_only(scene)),
            (no_attack_signature, scene),
        ]:
            with self.subTest(module=module.__name__):
                output_dir = self.path / module.__name__.rsplit(".", 1)[-1]
                with (
                    patch.object(support, "require_api_key"),
                    patch.object(
                        support,
                        "call_cloud_llm",
                        return_value=('{"final_decision":"do_nothing"}', 0.1),
                    ) as client,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    module.main(
                        [
                            "--data",
                            str(dataset),
                            "--output-dir",
                            str(output_dir),
                            "--output-name",
                            "ablation",
                            "--max-samples",
                            "1",
                        ]
                    )
                client.assert_called_once()
                self.assertIn(
                    json.dumps(expected_scene, ensure_ascii=False),
                    client.call_args.args[0],
                )
                with (output_dir / "results_ablation.csv").open(
                    encoding="utf-8", newline=""
                ) as stream:
                    rows = list(csv.DictReader(stream))
                self.assertEqual(len(rows), 1)
                self.assertEqual(json.loads(rows[0]["scene"]), expected_scene)

    def test_invalid_cli_limits_fail_before_api_key_or_network_access(self):
        dataset = self.write_dataset([{"host_stats": [], "link_stats": []}], [0])
        for flag in ["--max-samples", "--max-retries"]:
            with (
                self.subTest(flag=flag),
                patch.object(support, "require_api_key") as require_key,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as error:
                    last_data_only.main(["--data", str(dataset), flag, "0"])
                self.assertEqual(error.exception.code, 2)
                require_key.assert_not_called()

    def test_each_script_has_direct_and_package_help(self):
        for name in [
            "llm_runs",
            "last_data_only",
            "no_attack_signature",
            "rule_based",
            "ml_baselines",
            "compare_results",
        ]:
            for entry, working_directory in [
                ([str(EXPERIMENTS_DIR / f"{name}.py")], self.path),
                (["-m", f"scripts.experiments.{name}"], ROOT),
            ]:
                with self.subTest(name=name, entry=entry):
                    result = subprocess.run(
                        [sys.executable, *entry, "--help"],
                        cwd=working_directory,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--output-dir", result.stdout)


if __name__ == "__main__":
    unittest.main()
