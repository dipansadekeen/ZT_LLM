"""Check observation logger commands and host/link statistics paths without a GUI."""

import importlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import module_paths as paths


class ObservationLoggerTests(unittest.TestCase):
    def test_direct_commands_resolve_selected_run_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            environment = os.environ.copy()
            environment.pop("PYTHONPATH", None)
            environment["REACTIVE_DEFENSE_OUTPUT_DIR"] = str(Path(directory) / "run")
            environment["MPLBACKEND"] = "Agg"
            environment["MPLCONFIGDIR"] = str(Path(directory) / "matplotlib")
            for kind in ["host", "link"]:
                with self.subTest(kind=kind):
                    result = subprocess.run(
                        [
                            sys.executable,
                            str(
                                paths.PROJECT_ROOT / "observation_logger" / f"viz_{kind}.py"
                            ),
                            "--help",
                        ],
                        cwd=directory,
                        env=environment,
                        check=True,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    expected = (
                        Path(directory)
                        / "run"
                        / "onos_stats"
                        / f"{kind}_stats_onos.csv"
                    )
                    # Argparse can wrap the displayed default across lines.
                    self.assertIn(str(expected), "".join(result.stdout.split()))

    def test_package_plotters_load_matching_published_statistics(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(
                os.environ, {"MPLBACKEND": "Agg", "MPLCONFIGDIR": directory}
            ):
                for kind in ["host", "link"]:
                    with self.subTest(kind=kind):
                        plotter = importlib.import_module(f"observation_logger.viz_{kind}")
                        filename = (
                            paths.ARTIFACT_DIR / "onos_stats" / f"{kind}_stats_onos.csv"
                        )
                        frame = plotter.load_csv(str(filename))
                        self.assertFalse(frame.empty)
                        self.assertIn(
                            "host_mac" if kind == "host" else "link_id", frame.columns
                        )
                        self.assertEqual(
                            getattr(plotter.paths, f"{kind.upper()}_CSV"),
                            str(
                                paths.OUTPUT_DIR
                                / "onos_stats"
                                / f"{kind}_stats_onos.csv"
                            ),
                        )


if __name__ == "__main__":
    unittest.main()
