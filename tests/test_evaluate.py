from pathlib import Path

from pipelinesentinel.evaluate import (
    _read_ground_truth,
    calculate_metrics,
    evaluate_dataset,
)


def test_metrics_handle_true_false_positive_and_false_negative_counts():
    metrics = calculate_metrics(
        {("A", "safe.py", 1), ("B", "unsafe.py", 2)},
        {("A", "safe.py", 1), ("C", "unsafe.py", 3)},
    )

    assert metrics == {
        "true_positives": 1,
        "false_positives": 1,
        "false_negatives": 1,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }


def test_metrics_define_empty_denominators_as_zero():
    assert calculate_metrics(set(), set())["f1"] == 0.0
    assert calculate_metrics({("A", "a.py", 1)}, set())["recall"] == 0.0


def test_legacy_ground_truth_infers_scanner_from_rule_prefix():
    project_root = Path(__file__).resolve().parents[1]
    expected, expected_by_scanner = _read_ground_truth(
        project_root / "evaluation" / "ground_truth.json",
        project_root / "evaluation" / "dataset",
    )

    assert len(expected) == 5
    assert {
        scanner: len(findings) for scanner, findings in expected_by_scanner.items()
    } == {
        "secrets": 1,
        "github-actions": 3,
        "python-ast": 0,
        "semgrep": 1,
        "pip-audit": 0,
    }


def test_expanded_benchmark_scores_and_scanner_breakdown():
    project_root = Path(__file__).resolve().parents[1]
    report = evaluate_dataset(
        project_root / "evaluation" / "benchmark_dataset",
        project_root / "evaluation" / "benchmark_ground_truth.json",
    )

    assert report["dataset_files"] >= 19
    assert report["expected_findings"] == 15
    assert report["actual_findings"] == 15
    assert report["metrics"] == {
        "true_positives": 15,
        "false_positives": 0,
        "false_negatives": 0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }
    assert set(report["metrics_by_scanner"]) == {
        "secrets",
        "github-actions",
        "python-ast",
    }
    assert all(
        metrics["precision"] == metrics["recall"] == metrics["f1"] == 1.0
        for metrics in report["metrics_by_scanner"].values()
    )
