#!/usr/bin/env python3

import contextlib
import dataclasses
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "matrix10_eval.py"
SPEC = importlib.util.spec_from_file_location("matrix10_eval", SCRIPT)
assert SPEC and SPEC.loader
RUNNER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = RUNNER
SPEC.loader.exec_module(RUNNER)


def make_elf(directory: Path, name: str) -> Path:
    path = directory / name
    path.write_bytes(b"\x7fELFfixture")
    path.chmod(0o700)
    return path


class DiscoveryTests(unittest.TestCase):
    def test_discovers_only_executable_elf_files(self):
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            first = make_elf(directory, "b")
            second = make_elf(directory, "a")
            (directory / "not-elf").write_text("text", encoding="utf-8")
            non_executable = directory / "elf-data"
            non_executable.write_bytes(b"\x7fELFdata")
            non_executable.chmod(0o600)

            self.assertEqual(
                RUNNER.discover_executables(directory),
                [second, first],
            )

    def test_selects_requested_names_in_request_order(self):
        available = [Path("/input/a"), Path("/input/b")]
        self.assertEqual(
            RUNNER.select_executables(available, ["b", "a"]),
            [Path("/input/b"), Path("/input/a")],
        )
        with self.assertRaisesRegex(RUNNER.Matrix10EvalError, "unknown executable"):
            RUNNER.select_executables(available, ["missing"])

    def test_maps_stripped_executable_to_debug_ground_truth(self):
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            debug = make_elf(directory, "sample_dbg")
            stripped = make_elf(directory, "sample_stripped")
            self.assertEqual(
                RUNNER.ground_truth_for(stripped, directory),
                debug,
            )
            self.assertEqual(RUNNER.ground_truth_for(debug, directory), debug)


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.input_dir = Path("/fixtures")
        self.output_dir = Path("/artifacts")
        self.config = RUNNER.RunConfig(
            input_dir=self.input_dir,
            output_dir=self.output_dir,
            image=RUNNER.DEFAULT_IMAGE,
            base_address=0x400000,
            namespace="matrix10",
            docker="docker",
            dry_run=False,
            eval_only=False,
            fail_fast=False,
        )

    def test_builds_complete_docker_command(self):
        command = RUNNER.build_analysis_command(
            self.config,
            self.input_dir / "sample_dbg",
        )
        self.assertEqual(command[:3], ["docker", "run", "--rm"])
        self.assertIn(RUNNER.DEFAULT_IMAGE, command)
        self.assertIn("ooanalyzer", command)
        self.assertIn("--allow-64bit", command)
        self.assertIn("--base-address=0x400000", command)
        self.assertIn("--prolog-loglevel=5", command)
        self.assertIn(
            "--prolog-facts=/output/sample_dbg/facts.pl",
            command,
        )
        self.assertIn(
            "--prolog-results=/output/sample_dbg/results.pl",
            command,
        )
        self.assertIn("--json=/output/sample_dbg/ooanalyzer.json", command)
        self.assertEqual(command[-1], "/input/sample_dbg")

    def test_builds_local_ooanalyzer_command_with_host_paths(self):
        config = RUNNER.RunConfig(
            input_dir=self.input_dir,
            output_dir=self.output_dir,
            image=RUNNER.DEFAULT_IMAGE,
            base_address=0x400000,
            namespace="matrix10",
            docker="docker",
            dry_run=False,
            eval_only=False,
            fail_fast=False,
            ooanalyzer=Path("/opt/pharos/bin/ooanalyzer"),
        )
        command = RUNNER.build_analysis_command(
            config,
            self.input_dir / "sample_dbg",
        )
        self.assertEqual(command[0], "/opt/pharos/bin/ooanalyzer")
        self.assertNotIn("docker", command)
        self.assertIn(
            "--prolog-facts=/artifacts/sample_dbg/facts.pl",
            command,
        )
        self.assertIn(
            "--prolog-results=/artifacts/sample_dbg/results.pl",
            command,
        )
        self.assertIn("--json=/artifacts/sample_dbg/ooanalyzer.json", command)
        self.assertEqual(command[-1], "/fixtures/sample_dbg")

    def test_passes_additional_args_to_ooanalyzer(self):
        config = dataclasses.replace(
            self.config,
            ooanalyzer_args=("--no-guessing", "--threads=1"),
        )
        command = RUNNER.build_analysis_command(
            config,
            self.input_dir / "sample_dbg",
        )
        self.assertEqual(
            command[-3:],
            ["--no-guessing", "--threads=1", "/input/sample_dbg"],
        )

    def test_builds_evaluation_command_with_same_base(self):
        binary = self.input_dir / "sample_stripped"
        ground_truth = self.input_dir / "sample_dbg"
        command = RUNNER.build_evaluation_command(
            self.config,
            binary,
            ground_truth,
        )
        self.assertEqual(command[:3], [sys.executable, "-m", "eval_ooanalyzer"])
        self.assertIn(str(ground_truth), command)
        self.assertIn("0x400000", command)
        self.assertEqual(command[-2:], ["--namespace", "matrix10"])

    def test_dry_run_prints_analysis_and_evaluation(self):
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            make_elf(directory, "sample_dbg")
            output = io.StringIO()
            errors = io.StringIO()
            with (
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(errors),
            ):
                result = RUNNER.main(
                    [
                        "--input-dir",
                        str(directory),
                        "--output-dir",
                        str(directory / "output"),
                        "--dry-run",
                    ]
                )
            self.assertEqual(result, 0)
            self.assertIn("docker run", output.getvalue())
            self.assertIn("-m eval_ooanalyzer", output.getvalue())
            self.assertFalse((directory / "output").exists())


class ParsingTests(unittest.TestCase):
    def test_parses_prefixed_and_unprefixed_hex(self):
        self.assertEqual(RUNNER.parse_base_address("400000"), 0x400000)
        self.assertEqual(RUNNER.parse_base_address("0x400000"), 0x400000)

    def test_defaults_prolog_loglevel_to_five(self):
        args = RUNNER.build_parser().parse_args([])
        self.assertEqual(args.prolog_loglevel, 5)

    def test_collects_remaining_ooanalyzer_args(self):
        args = RUNNER.build_parser().parse_args(
            ["--args", "--no-guessing", "--threads=1"]
        )
        self.assertEqual(
            args.ooanalyzer_args,
            ["--no-guessing", "--threads=1"],
        )


class SummaryTests(unittest.TestCase):
    def test_writes_output_root_summary_with_metrics_and_failures(self):
        with tempfile.TemporaryDirectory() as raw_directory:
            output_dir = Path(raw_directory)
            successful_run = output_dir / "successful fixture"
            successful_run.mkdir()
            (successful_run / RUNNER.EVALUATION_NAME).write_text(
                "# successful fixture\n\n"
                "Ground truth: ELF; Pharos structures: 10 (0 with vftables); "
                "method detection recall 8/10 (0.80)\n\n"
                "Micro-averaged over 2 classes: precision 0.75, recall 0.60.\n",
                encoding="utf-8",
            )
            results = [
                RUNNER.RunResult("successful fixture", "ok", str(successful_run)),
                RUNNER.RunResult("failed-fixture", "failed", "bad | output"),
            ]

            summary_path = RUNNER._write_output_summary(output_dir, results)

            self.assertEqual(summary_path, output_dir / RUNNER.SUMMARY_NAME)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn(
                "[successful fixture](successful%20fixture/evaluation.md)", summary
            )
            self.assertIn(
                "| ok | 10 | 0 | 8/10 (0.80) | 0.75 | 0.60 |", summary
            )
            self.assertIn(
                "| failed-fixture | failed |  |  |  |  |  | bad \\| output |",
                summary,
            )


if __name__ == "__main__":
    unittest.main()
