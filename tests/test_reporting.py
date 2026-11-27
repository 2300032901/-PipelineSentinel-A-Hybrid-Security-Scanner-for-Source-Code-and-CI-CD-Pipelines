import json
from typing import Any

from pipelinesentinel.models import Finding
from pipelinesentinel.reporting import (
    build_sarif_report,
    write_json_report,
    write_sarif_report,
)


def test_json_report_contains_findings_and_severity_counts(tmp_path):
    findings = [
        Finding("PS-001", "high", "Hardcoded credential", "app.py", 4),
        Finding("PS-002", "medium", "Workflow permission", "ci.yml", 2),
    ]
    output = tmp_path / "reports" / "report.json"

    write_json_report(findings, output)
    report: Any = json.loads(output.read_text(encoding="utf-8"))

    assert report["summary"]["high"] == 1
    assert report["summary"]["medium"] == 1
    assert report["findings"][0]["file"] == "app.py"


def test_json_report_records_scan_profile_and_exclusions(tmp_path):
    output = tmp_path / "report.json"
    write_json_report(
        [],
        output,
        scan_profile="project",
        excluded_paths=("samples/", "evaluation/"),
    )

    report: Any = json.loads(output.read_text(encoding="utf-8"))

    assert report["scan_profile"] == "project"
    assert report["excluded_paths"] == ["samples/", "evaluation/"]


def test_sarif_report_has_standard_version_and_locations(tmp_path):
    finding = Finding("PS-SECRET-002", "critical", "Private key found", "keys.py", 8)
    output = tmp_path / "report.sarif"

    write_sarif_report([finding], output)
    report: Any = json.loads(output.read_text(encoding="utf-8"))
    result = report["runs"][0]["results"][0]

    assert report["version"] == "2.1.0"
    assert result["ruleId"] == "PS-SECRET-002"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 8


def test_sarif_empty_report_is_valid():
    report: Any = build_sarif_report([])
    assert report["version"] == "2.1.0"
    assert report["runs"][0]["results"] == []
