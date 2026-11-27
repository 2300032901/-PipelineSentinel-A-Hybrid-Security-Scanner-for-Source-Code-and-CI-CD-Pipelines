import json

import pytest

from pipelinesentinel.models import Finding
from pipelinesentinel.reporting import write_json_report, write_sarif_report
from pipelinesentinel.suppressions import filter_findings, load_suppressions


def test_suppression_matches_exact_rule_path_glob_and_optional_line(tmp_path):
    ignore_file = tmp_path / ".pipelinesentinel-ignore.yml"
    ignore_file.write_text(
        """
suppressions:
  - rule_id: PS-SECRET-001
    file: "src/*.py"
    line: 12
    reason: Test fixture is a documented fake credential.
""",
        encoding="utf-8",
    )
    findings = [
        Finding("PS-SECRET-001", "medium", "Known fixture", "src/demo.py", 12, "secrets"),
        Finding("PS-SECRET-001", "medium", "Other line", "src/demo.py", 13, "secrets"),
        Finding("PS-SECRET-001", "medium", "Other folder", "tests/demo.py", 12, "secrets"),
    ]

    active, suppressed = filter_findings(findings, load_suppressions(ignore_file))

    assert [finding.line for finding in active] == [13, 12]
    assert len(suppressed) == 1
    assert suppressed[0].reason == "Test fixture is a documented fake credential."


def test_invalid_suppression_fails_clearly(tmp_path):
    ignore_file = tmp_path / "ignore.yml"
    ignore_file.write_text(
        "suppressions:\n  - rule_id: RULE\n    file: app.py\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="missing a required field"):
        load_suppressions(ignore_file)


def test_reports_retain_suppressed_findings_and_reason(tmp_path):
    suppressed = Finding(
        "PS-001", "high", "Expected finding", "app.py", 2, "semgrep"
    )
    active, filtered = filter_findings(
        [suppressed],
        load_suppressions_from_text(
            tmp_path,
            "suppressions:\n  - rule_id: PS-001\n    file: app.py\n    reason: Accepted test fixture.\n",
        ),
    )
    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"

    write_json_report(active, json_path, filtered)
    write_sarif_report(active, sarif_path, filtered)

    report = json.loads(json_path.read_text(encoding="utf-8"))
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert report["findings"] == []
    assert report["suppressed_count"] == 1
    assert report["suppressed"][0]["reason"] == "Accepted test fixture."
    assert sarif["runs"][0]["results"][0]["suppressions"][0]["status"] == "accepted"
    assert sarif["runs"][0]["results"][0]["properties"]["engine"] == "semgrep"


def load_suppressions_from_text(tmp_path, contents):
    ignore_file = tmp_path / "ignore.yml"
    ignore_file.write_text(contents, encoding="utf-8")
    return load_suppressions(ignore_file)
