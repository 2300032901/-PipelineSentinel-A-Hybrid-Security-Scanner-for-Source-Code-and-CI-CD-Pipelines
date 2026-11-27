import json

from pipelinesentinel.cli import main


def test_cli_writes_both_reports_and_obeys_quality_gate(tmp_path):
    source = tmp_path / "app.py"
    key = "pass" + "word"
    source.write_text(f'{key} = "letmein"\n', encoding="utf-8")

    exit_code = main([str(tmp_path)])

    assert exit_code == 0
    assert json.loads(
        (tmp_path / "reports" / "pipelinesentinel.json").read_text(encoding="utf-8")
    )["findings"][0]["engine"] == "secrets"
    assert (tmp_path / "reports" / "pipelinesentinel.sarif").is_file()
    report = json.loads(
        (tmp_path / "reports" / "pipelinesentinel.json").read_text(encoding="utf-8")
    )
    assert report["scan_profile"] == "project"
    assert report["excluded_paths"] == ["samples/", "evaluation/"]


def test_cli_excludes_demo_directories_by_default_and_can_include_them(tmp_path):
    samples = tmp_path / "samples"
    evaluation = tmp_path / "evaluation"
    samples.mkdir()
    evaluation.mkdir()
    key = "pass" + "word"
    value = "let" + "mein"
    assignment = f'{key} = "{value}"\n'
    (samples / "demo.py").write_text(assignment, encoding="utf-8")
    (evaluation / "fixture.py").write_text(assignment, encoding="utf-8")

    assert main([str(tmp_path)]) == 0
    report_path = tmp_path / "reports" / "pipelinesentinel.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["findings"] == []

    assert main([str(tmp_path), "--include-demo-data"]) == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert {finding["file"] for finding in report["findings"]} == {
        "samples/demo.py",
        "evaluation/fixture.py",
    }
    assert report["scan_profile"] == "full-workspace"
    assert report["excluded_paths"] == []


def test_cli_returns_failure_for_high_findings(tmp_path):
    source = tmp_path / "app.py"
    key = "api_" + "token"
    source.write_text(
        f'{key} = "A8f2K9mQ4xP7vR3zT6wB1nY5"\n', encoding="utf-8"
    )

    assert main([str(tmp_path)]) == 1


def test_cli_rejects_missing_directory(tmp_path):
    assert main([str(tmp_path / "missing")]) == 2


def test_cli_suppression_removes_finding_from_quality_gate_and_records_it(tmp_path):
    source = tmp_path / "app.py"
    token_name = "api_" + "token"
    source.write_text(
        f'{token_name} = "A8f2K9mQ4xP7vR3zT6wB1nY5"\n', encoding="utf-8"
    )
    (tmp_path / ".pipelinesentinel-ignore.yml").write_text(
        """
suppressions:
  - rule_id: PS-SECRET-001
    file: app.py
    line: 1
    reason: Known synthetic fixture used by this test.
""",
        encoding="utf-8",
    )

    assert main([str(tmp_path)]) == 0
    report = json.loads(
        (tmp_path / "reports" / "pipelinesentinel.json").read_text(encoding="utf-8")
    )
    assert report["findings"] == []
    assert report["suppressed_count"] == 1
    assert report["suppressed"][0]["reason"] == "Known synthetic fixture used by this test."
