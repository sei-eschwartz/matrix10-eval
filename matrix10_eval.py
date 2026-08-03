#!/usr/bin/env python3
"""Run Pharos OOAnalyzer and ooanalyzer-eval across the Matrix10 ELF corpus."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Sequence
from urllib.parse import quote


DEFAULT_IMAGE = "ghcr.io/cmu-sei/pharos:latest"
DEFAULT_BASE_ADDRESS = 0x400000
DEFAULT_NAMESPACE = "matrix10"
DEFAULT_PROLOG_LOGLEVEL = 5
PROJECT_ROOT = Path(__file__).resolve().parent

FACTS_NAME = "facts.pl"
RESULTS_NAME = "results.pl"
JSON_NAME = "ooanalyzer.json"
OOANALYZER_LOG_NAME = "ooanalyzer.log"
EVALUATION_NAME = "evaluation.md"
EVALUATION_LOG_NAME = "evaluation.log"
SUMMARY_NAME = "summary.md"


class Matrix10EvalError(RuntimeError):
    """A user-actionable runner error."""


@dataclass(frozen=True)
class RunConfig:
    input_dir: Path
    output_dir: Path
    image: str
    base_address: int
    namespace: str | None
    docker: str
    dry_run: bool
    eval_only: bool
    fail_fast: bool
    prolog_loglevel: int = DEFAULT_PROLOG_LOGLEVEL
    ooanalyzer: Path | None = None
    ooanalyzer_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunResult:
    executable: str
    status: str
    detail: str


def parse_base_address(value: str) -> int:
    try:
        base = int(value, 16)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a hexadecimal address"
        ) from exc
    if base <= 0:
        raise argparse.ArgumentTypeError("base address must be greater than zero")
    return base


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return stream.read(4) == b"\x7fELF"
    except OSError:
        return False


def discover_executables(input_dir: Path) -> list[Path]:
    if not input_dir.is_dir():
        raise Matrix10EvalError(f"input directory does not exist: {input_dir}")
    executables = sorted(
        path
        for path in input_dir.iterdir()
        if path.is_file() and os.access(path, os.X_OK) and is_elf(path)
    )
    if not executables:
        raise Matrix10EvalError(f"no executable ELF files found in {input_dir}")
    return executables


def select_executables(
    available: Sequence[Path],
    requested_names: Sequence[str],
) -> list[Path]:
    if not requested_names:
        return list(available)
    by_name = {path.name: path for path in available}
    missing = [name for name in requested_names if name not in by_name]
    if missing:
        raise Matrix10EvalError(
            "unknown executable(s): "
            + ", ".join(missing)
            + "; available: "
            + ", ".join(sorted(by_name))
        )
    return [by_name[name] for name in requested_names]


def ground_truth_for(binary: Path, input_dir: Path) -> Path:
    if binary.name.endswith("_stripped"):
        debug_name = binary.name[: -len("_stripped")] + "_dbg"
        debug_binary = input_dir / debug_name
        if not debug_binary.is_file() or not is_elf(debug_binary):
            raise Matrix10EvalError(
                f"matching debug ELF for {binary.name} is missing: {debug_binary}"
            )
        return debug_binary
    return binary


def _container_artifact_dir(binary: Path) -> PurePosixPath:
    return PurePosixPath("/output") / binary.name


def build_analysis_command(config: RunConfig, binary: Path) -> list[str]:
    if config.ooanalyzer is not None:
        output = config.output_dir / binary.name
        return [
            str(config.ooanalyzer),
            "--allow-64bit",
            f"--base-address={hex(config.base_address)}",
            f"--prolog-loglevel={config.prolog_loglevel}",
            f"--prolog-facts={output / FACTS_NAME}",
            f"--prolog-results={output / RESULTS_NAME}",
            f"--json={output / JSON_NAME}",
            *config.ooanalyzer_args,
            str(binary),
        ]

    container_output = _container_artifact_dir(binary)
    command = [
        config.docker,
        "run",
        "--rm",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--env",
        "HOME=/tmp",
        "--volume",
        f"{config.input_dir}:/input:ro",
        "--volume",
        f"{config.output_dir}:/output",
        config.image,
        "ooanalyzer",
        "--allow-64bit",
        f"--base-address={hex(config.base_address)}",
        f"--prolog-loglevel={config.prolog_loglevel}",
        f"--prolog-facts={container_output / FACTS_NAME}",
        f"--prolog-results={container_output / RESULTS_NAME}",
        f"--json={container_output / JSON_NAME}",
        *config.ooanalyzer_args,
        f"/input/{binary.name}",
    ]
    return command


def build_evaluation_command(
    config: RunConfig,
    binary: Path,
    ground_truth: Path,
) -> list[str]:
    json_path = config.output_dir / binary.name / JSON_NAME
    command = [
        sys.executable,
        "-m",
        "eval_ooanalyzer",
        str(json_path),
        str(ground_truth),
        "--base-address",
        hex(config.base_address),
    ]
    if config.namespace:
        command.extend(["--namespace", config.namespace])
    return command


def _command_text(command: Sequence[str]) -> str:
    return "$ " + shlex.join(command)


def _run_analysis(
    config: RunConfig,
    binary: Path,
    run_dir: Path,
) -> None:
    command = build_analysis_command(config, binary)
    log_path = run_dir / OOANALYZER_LOG_NAME
    with log_path.open("w", encoding="utf-8") as log:
        log.write(_command_text(command) + "\n\n")
        log.flush()
        result = subprocess.run(
            command,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
    if result.returncode:
        raise Matrix10EvalError(
            f"OOAnalyzer exited with status {result.returncode}; see {log_path}"
        )

    missing = [
        run_dir / filename
        for filename in (FACTS_NAME, RESULTS_NAME, JSON_NAME)
        if not (run_dir / filename).is_file()
    ]
    if missing:
        raise Matrix10EvalError(
            "OOAnalyzer completed without required artifact(s): "
            + ", ".join(str(path) for path in missing)
        )


def _run_evaluation(
    config: RunConfig,
    binary: Path,
    ground_truth: Path,
    run_dir: Path,
) -> None:
    json_path = run_dir / JSON_NAME
    if not json_path.is_file():
        raise Matrix10EvalError(f"OOAnalyzer JSON does not exist: {json_path}")

    command = build_evaluation_command(config, binary, ground_truth)
    report_path = run_dir / EVALUATION_NAME
    log_path = run_dir / EVALUATION_LOG_NAME
    with (
        report_path.open("w", encoding="utf-8") as report,
        log_path.open("w", encoding="utf-8") as log,
    ):
        log.write(_command_text(command) + "\n\n")
        log.flush()
        result = subprocess.run(
            command,
            stdout=report,
            stderr=log,
            text=True,
        )
    if result.returncode:
        raise Matrix10EvalError(
            f"evaluation exited with status {result.returncode}; see {log_path}"
        )


def run_one(config: RunConfig, binary: Path) -> RunResult:
    ground_truth = ground_truth_for(binary, config.input_dir)
    run_dir = config.output_dir / binary.name
    analysis_command = build_analysis_command(config, binary)
    evaluation_command = build_evaluation_command(config, binary, ground_truth)

    if config.dry_run:
        if not config.eval_only:
            print(_command_text(analysis_command))
        print(
            _command_text(evaluation_command)
            + f" > {shlex.quote(str(run_dir / EVALUATION_NAME))}"
            + f" 2> {shlex.quote(str(run_dir / EVALUATION_LOG_NAME))}"
        )
        return RunResult(binary.name, "dry-run", f"ground truth: {ground_truth.name}")

    run_dir.mkdir(parents=True, exist_ok=True)
    try:
        if not config.eval_only:
            _run_analysis(config, binary, run_dir)
        _run_evaluation(config, binary, ground_truth, run_dir)
    except Matrix10EvalError as exc:
        return RunResult(binary.name, "failed", str(exc))
    return RunResult(binary.name, "ok", str(run_dir))


def _print_summary(results: Sequence[RunResult]) -> None:
    print("\nSummary")
    print("-------")
    for result in results:
        print(f"{result.status:7} {result.executable}: {result.detail}")


def _evaluation_metrics(report_path: Path) -> dict[str, str]:
    """Extract comparison metrics from an evaluation Markdown report."""
    try:
        report = report_path.read_text(encoding="utf-8")
    except OSError:
        return {}

    overview = re.search(
        r"Pharos structures: (?P<structures>\d+) "
        r"\((?P<vftables>\d+) with vftables\); "
        r"method detection recall (?P<found>\d+)/(?P<total>\d+) "
        r"\((?P<detection>[0-9.]+)\)",
        report,
    )
    attribution = re.search(
        r"Micro-averaged over \d+ classes: precision "
        r"(?P<precision>[0-9.]+|n/a), recall (?P<recall>[0-9.]+|n/a)\.",
        report,
    )
    if overview is None or attribution is None:
        return {}
    return {
        "structures": overview["structures"],
        "vftables": overview["vftables"],
        "detection": (
            f"{overview['found']}/{overview['total']} ({overview['detection']})"
        ),
        "precision": attribution["precision"],
        "recall": attribution["recall"],
    }


def _markdown_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", "<br>")
        .replace("\n", "<br>")
        .replace("\r", "<br>")
    )


def _write_output_summary(output_dir: Path, results: Sequence[RunResult]) -> Path:
    summary_path = output_dir / SUMMARY_NAME
    lines = [
        "# Matrix10 evaluation summary",
        "",
        "| Executable | Status | Structures | Vftables | Detection recall | "
        "Attribution precision | Attribution recall | Notes |",
        "|:-----------|:-------|-----------:|---------:|:-----------------|"
        "----------------------:|-------------------:|:------|",
    ]
    for result in results:
        executable = (
            _markdown_cell(result.executable).replace("[", "\\[").replace("]", "\\]")
        )
        status = _markdown_cell(result.status)
        if result.status == "ok":
            report_path = output_dir / result.executable / EVALUATION_NAME
            link = f"[{executable}]({quote(result.executable)}/{EVALUATION_NAME})"
            metrics = _evaluation_metrics(report_path)
            values = [
                metrics.get("structures", ""),
                metrics.get("vftables", ""),
                metrics.get("detection", ""),
                metrics.get("precision", ""),
                metrics.get("recall", ""),
            ]
            note = ""
            if not metrics:
                note = (
                    "[Detailed evaluation report]"
                    f"({quote(result.executable)}/{EVALUATION_NAME})"
                )
        else:
            link = executable
            values = ["", "", "", "", ""]
            note = _markdown_cell(result.detail)
        lines.append(f"| {link} | {status} | {' | '.join(values)} | {note} |")

    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run Dockerized Pharos OOAnalyzer over the Matrix10 ELF corpus, "
            "then evaluate every JSON result."
        )
    )
    parser.add_argument(
        "executables",
        nargs="*",
        metavar="EXECUTABLE",
        help="specific executable filename(s); default: run every ELF in the input directory",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        default=PROJECT_ROOT / "executables",
        help="ELF fixture directory (default: %(default)s)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "output",
        help="artifact root directory (default: %(default)s)",
    )
    parser.add_argument(
        "--image",
        default=os.environ.get("PHAROS_IMAGE", DEFAULT_IMAGE),
        help="Pharos Docker image (default: %(default)s; or PHAROS_IMAGE)",
    )
    parser.add_argument(
        "--base-address",
        type=parse_base_address,
        default=DEFAULT_BASE_ADDRESS,
        help="PIE analysis base in hexadecimal (default: 0x400000)",
    )
    parser.add_argument(
        "--namespace",
        default=DEFAULT_NAMESPACE,
        help="C++ namespace passed to ooanalyzer-eval (default: %(default)s)",
    )
    parser.add_argument(
        "--prolog-loglevel",
        type=int,
        choices=range(1, 8),
        default=DEFAULT_PROLOG_LOGLEVEL,
        help="OOAnalyzer Prolog log level, from 1 to 7 (default: %(default)s)",
    )
    parser.add_argument(
        "--docker",
        default="docker",
        help="Docker-compatible CLI executable (default: %(default)s)",
    )
    parser.add_argument(
        "--ooanalyzer",
        type=Path,
        help="path to a local OOAnalyzer executable; bypasses Docker",
    )
    parser.add_argument(
        "--args",
        dest="ooanalyzer_args",
        nargs=argparse.REMAINDER,
        default=(),
        metavar="ARG",
        help="additional OOAnalyzer arguments; must be the final runner option",
    )
    parser.add_argument(
        "--eval-only",
        action="store_true",
        help="reuse existing JSON files and only rerun evaluation",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="stop after the first failed executable",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print commands without creating directories or running tools",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        input_dir = args.input_dir.expanduser().resolve()
        output_dir = args.output_dir.expanduser().resolve()
        ooanalyzer = (
            args.ooanalyzer.expanduser().resolve() if args.ooanalyzer else None
        )
        available = discover_executables(input_dir)
        executables = select_executables(available, args.executables)
        if not args.eval_only and not args.dry_run:
            if ooanalyzer is not None:
                if not ooanalyzer.is_file() or not os.access(ooanalyzer, os.X_OK):
                    raise Matrix10EvalError(
                        f"local OOAnalyzer is not an executable file: {ooanalyzer}"
                    )
            elif shutil.which(args.docker) is None:
                raise Matrix10EvalError(
                    f"Docker-compatible CLI not found in PATH: {args.docker}"
                )
        config = RunConfig(
            input_dir=input_dir,
            output_dir=output_dir,
            image=args.image,
            base_address=args.base_address,
            namespace=args.namespace or None,
            docker=args.docker,
            dry_run=args.dry_run,
            eval_only=args.eval_only,
            fail_fast=args.fail_fast,
            prolog_loglevel=args.prolog_loglevel,
            ooanalyzer=ooanalyzer,
            ooanalyzer_args=tuple(args.ooanalyzer_args),
        )
    except Matrix10EvalError as exc:
        parser.error(str(exc))

    results: list[RunResult] = []
    for binary in executables:
        print(f"==> {binary.name}", file=sys.stderr)
        result = run_one(config, binary)
        results.append(result)
        if result.status == "failed":
            print(f"error: {result.detail}", file=sys.stderr)
            if config.fail_fast:
                break

    _print_summary(results)
    if not config.dry_run:
        _write_output_summary(config.output_dir, results)
    return 1 if any(result.status == "failed" for result in results) else 0


if __name__ == "__main__":
    sys.exit(main())
