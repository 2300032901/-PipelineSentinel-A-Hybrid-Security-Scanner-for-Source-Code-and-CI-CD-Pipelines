from pipelinesentinel.workflows import scan_workflow_file


def test_workflow_scanner_flags_permissions_untrusted_input_and_pr_target(tmp_path):
    workflow_root = tmp_path / ".github" / "workflows"
    workflow_root.mkdir(parents=True)
    workflow = workflow_root / "unsafe.yml"
    workflow.write_text(
        """
name: Unsafe example
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  build:
    steps:
      - run: echo "${{ github.event.issue.title }}"
""",
        encoding="utf-8",
    )

    findings = scan_workflow_file(workflow, tmp_path)
    rule_ids = {finding.rule_id for finding in findings}

    assert "PS-WORKFLOW-001" in rule_ids
    assert "PS-WORKFLOW-002" in rule_ids
    assert "PS-WORKFLOW-003" in rule_ids
    assert next(item for item in findings if item.rule_id == "PS-WORKFLOW-002").line == 10
    assert next(item for item in findings if item.rule_id == "PS-WORKFLOW-003").line == 4


def test_read_only_permissions_are_not_flagged(tmp_path):
    workflow_root = tmp_path / ".github" / "workflows"
    workflow_root.mkdir(parents=True)
    workflow = workflow_root / "safe.yaml"
    workflow.write_text(
        "name: Safe\non: push\npermissions:\n  contents: read\n",
        encoding="utf-8",
    )

    assert scan_workflow_file(workflow, tmp_path) == []
