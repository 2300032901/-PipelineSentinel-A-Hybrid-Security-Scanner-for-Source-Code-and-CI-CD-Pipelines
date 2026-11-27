import json

import pytest

from pipelinesentinel.dependencies import scan_dependencies
from pipelinesentinel.models import Finding
from pipelinesentinel.scanning import scan_project


def test_dependency_scanner_converts_pip_audit_vulnerabilities(
    tmp_path, monkeypatch
):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("# app dependencies\nurllib3==1.26.5\n", encoding="utf-8")
    monkeypatch.setattr("pipelinesentinel.dependencies.shutil.which", lambda _: "/usr/bin/pip-audit")
    monkeypatch.setattr(
        "pipelinesentinel.dependencies._run_pip_audit",
        lambda _: {
            "dependencies": [
                {
                    "name": "urllib3",
                    "version": "1.26.5",
                    "vulns": [
                        {
                            "id": "PYSEC-2021-108",
                            "fix_versions": ["1.26.6"],
                        }
                    ],
                }
            ]
        },
    )

    findings = scan_dependencies(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "PS-DEPENDENCY-PYSEC-2021-108"
    assert findings[0].file == "requirements.txt"
    assert findings[0].line == 2
    assert findings[0].engine == "pip-audit"
    assert "Upgrade to 1.26.6" in findings[0].message


def test_dependency_scanner_reports_missing_tool(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    monkeypatch.setattr("pipelinesentinel.dependencies.shutil.which", lambda _: None)
    monkeypatch.setattr(
        "pipelinesentinel.dependencies.importlib.util.find_spec", lambda _: None
    )

    with pytest.raises(RuntimeError, match="pip-audit is unavailable"):
        scan_dependencies(tmp_path)


def test_pip_audit_accepts_vulnerability_exit_code_and_parses_json(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    manifest = tmp_path / "requirements.txt"
    manifest.write_text("demo-package==1.0\n", encoding="utf-8")
    monkeypatch.setattr("pipelinesentinel.dependencies.shutil.which", lambda _: "/usr/bin/pip-audit")
    def fake_run(command, **options):
        assert command[0] == "/usr/bin/pip-audit"
        assert options["timeout"] == 180
        return SimpleNamespace(
            returncode=1,
            stdout=json.dumps({"dependencies": []}),
            stderr="",
        )

    monkeypatch.setattr("pipelinesentinel.dependencies.subprocess.run", fake_run)

    assert scan_dependencies(tmp_path) == []


def test_dependency_engine_is_opt_in_and_added_when_requested(tmp_path, monkeypatch):
    observed = []

    def fake_dependencies(project_path, *, excluded_dirs):
        observed.append((project_path, excluded_dirs))
        return [Finding("PS-DEPENDENCY-X", "medium", "Advisory", "requirements.txt", 1, "pip-audit")]

    monkeypatch.setattr("pipelinesentinel.scanning.scan_dependencies", fake_dependencies)

    assert not any(item.engine == "pip-audit" for item in scan_project(tmp_path))
    findings = scan_project(tmp_path, pip_audit=True)

    assert [item.engine for item in findings] == ["pip-audit"]
    assert observed == [(tmp_path, ("samples", "evaluation"))]
