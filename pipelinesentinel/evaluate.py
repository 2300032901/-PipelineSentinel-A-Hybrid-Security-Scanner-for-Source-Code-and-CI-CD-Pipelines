import argparse
import json
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any

from .scanning import scan_project


FindingKey = tuple[str, str, int]
SCANNERS = ("secrets", "github-actions", "python-ast", "semgrep", "pip-audit")
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules"}


def calculate_metrics(
    expected: set[FindingKey], actual: set[FindingKey]
) -> dict[str, int | float]:
    true_positives = len(expected & actual)
    false_positives = len(actual - expected)
    false_negatives = len(expected - actual)
    precision = (
        true_positives / (true_positives + false_positives)
        if true_positives + false_positives
        else 0.0
    )
    recall = (
        true_positives / (true_positives + false_negatives)
        if true_positives + false_negatives
        else 0.0
    )
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def _scanner_for_rule(rule_id: str) -> str:
    if rule_id.startswith("PS-SECRET-"):
        return "secrets"
    if rule_id.startswith("PS-WORKFLOW-"):
        return "github-actions"
    return "semgrep"


def _read_ground_truth(
    ground_truth_path: Path, dataset_path: Path
) -> tuple[set[FindingKey], dict[str, set[FindingKey]]]:
    try:
        payload: Any = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not read ground truth {ground_truth_path}: {error}") from error
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError("Ground truth must be a JSON object with version: 1.")
    labels = payload.get("findings")
    if not isinstance(labels, list):
        raise ValueError("Ground truth 'findings' must be a list.")

    expected: set[FindingKey] = set()
    expected_by_scanner = {scanner: set() for scanner in SCANNERS}
    for index, label in enumerate(labels, start=1):
        if (
            not isinstance(label, dict)
            or set(label) - {"rule_id", "file", "line", "engine"}
            or not {"rule_id", "file", "line"}.issubset(label)
        ):
            raise ValueError(
                f"Ground-truth finding #{index} must contain rule_id, file, line, "
                "and optionally engine."
            )
        rule_id, relative_path, line = (
            label["rule_id"],
            label["file"],
            label["line"],
        )
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"Ground-truth finding #{index} has an invalid rule_id.")
        if not isinstance(relative_path, str) or not relative_path.strip():
            raise ValueError(f"Ground-truth finding #{index} has an invalid file path.")
        path = PurePosixPath(relative_path.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts:
            raise ValueError(f"Ground-truth finding #{index} has an unsafe file path.")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise ValueError(f"Ground-truth finding #{index} has an invalid line.")
        engine = label.get("engine", _scanner_for_rule(rule_id.strip()))
        if not isinstance(engine, str) or engine not in SCANNERS:
            raise ValueError(
                f"Ground-truth finding #{index} has an invalid engine; "
                f"expected one of {', '.join(SCANNERS)}."
            )
        file_path = dataset_path.joinpath(*path.parts)
        if not file_path.is_file():
            raise ValueError(
                f"Ground-truth finding #{index} points to a missing file: {relative_path}"
            )
        key = (rule_id.strip(), path.as_posix(), line)
        if key in expected:
            raise ValueError(f"Duplicate ground-truth finding: {key}")
        expected.add(key)
        expected_by_scanner[engine].add(key)
    return expected, expected_by_scanner


def _dataset_file_count(dataset_path: Path) -> int:
    return sum(
        1
        for path in dataset_path.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and not any(part in _IGNORED_DIRS for part in path.relative_to(dataset_path).parts)
    )


def _display_path(path: Path) -> str:
    try:
        return path.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def evaluate_dataset(
    dataset_path: Path,
    ground_truth_path: Path,
    *,
    semgrep: bool = False,
) -> dict[str, Any]:
    dataset_path = dataset_path.expanduser().resolve()
    ground_truth_path = ground_truth_path.expanduser().resolve()
    if not dataset_path.is_dir():
        raise ValueError(f"Dataset directory does not exist: {dataset_path}")

    expected, expected_by_scanner = _read_ground_truth(
        ground_truth_path, dataset_path
    )
    started_at = time.perf_counter()
    findings = scan_project(dataset_path, semgrep=semgrep, include_demo_data=True)
    duration = time.perf_counter() - started_at
    actual = {(item.rule_id, item.file, item.line) for item in findings}
    actual_by_scanner = {
        scanner: {
            (item.rule_id, item.file, item.line)
            for item in findings
            if item.engine == scanner
        }
        for scanner in SCANNERS
    }
    metrics = calculate_metrics(expected, actual)
    metrics_by_scanner = {
        scanner: calculate_metrics(
            expected_by_scanner[scanner], actual_by_scanner[scanner]
        )
        for scanner in SCANNERS
        if expected_by_scanner[scanner] or actual_by_scanner[scanner]
    }
    false_positives = sorted(actual - expected)
    false_negatives = sorted(expected - actual)
    return {
        "tool": {"name": "PipelineSentinel", "version": "0.1.0"},
        "dataset": _display_path(dataset_path),
        "ground_truth": _display_path(ground_truth_path),
        "scanners": (
            ["secrets", "github-actions"]
            + (["semgrep"] if semgrep else ["python-ast"])
        ),
        "dataset_files": _dataset_file_count(dataset_path),
        "expected_findings": len(expected),
        "actual_findings": len(actual),
        "scan_seconds": round(duration, 6),
        "metrics": metrics,
        "metrics_by_scanner": metrics_by_scanner,
        "false_positives": [
            {"rule_id": rule_id, "file": file_path, "line": line}
            for rule_id, file_path, line in false_positives
        ],
        "false_negatives": [
            {"rule_id": rule_id, "file": file_path, "line": line}
            for rule_id, file_path, line in false_negatives
        ],
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m pipelinesentinel.evaluate",
        description="Measure scanner precision, recall, and F1 on a labeled dataset.",
    )
    parser.add_argument("dataset", type=Path, help="Directory containing labeled scan fixtures.")
    parser.add_argument(
        "--ground-truth",
        type=Path,
        help="Ground-truth JSON (default: DATASET_PARENT/ground_truth.json).",
    )
    parser.add_argument(
        "--semgrep",
        action="store_true",
        help="Include Semgrep and its bundled local rules in the evaluation.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write evaluation JSON to this path (default: print to stdout).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    ground_truth_path = args.ground_truth or args.dataset.parent / "ground_truth.json"
    try:
        report = evaluate_dataset(args.dataset, ground_truth_path, semgrep=args.semgrep)
        serialized = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")
            print(f"Evaluation report: {args.output}")
        else:
            print(serialized, end="")
    except (OSError, RuntimeError, ValueError) as error:
        print(f"PipelineSentinel evaluation error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
