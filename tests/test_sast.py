import json
import subprocess
from types import SimpleNamespace

import pytest

from pipelinesentinel.sast import scan_with_semgrep


def test_semgrep_results_are_converted_to_findings(tmp_path, monkeypatch):
    monkeypatch.setattr("pipelinesentinel.sast.shutil.which", lambda _: "/usr/bin/semgrep")
    payload = {
        "results": [
            {
                "check_id": "custom.python.eval",
                "path": "app.py",
                "start": {"line": 7},
                "extra": {"severity": "ERROR", "message": "Avoid eval."},
            }
        ]
    }

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        assert command[0] == "/usr/bin/semgrep"
        assert kwargs["timeout"] == 180
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("pipelinesentinel.sast.subprocess.run", fake_run)

    findings = scan_with_semgrep(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "custom.python.eval"
    assert findings[0].severity == "high"
    assert findings[0].line == 7


def test_semgrep_receives_project_profile_exclusions(tmp_path, monkeypatch):
    monkeypatch.setattr("pipelinesentinel.sast.shutil.which", lambda _: "/usr/bin/semgrep")

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        assert "--exclude" in command
        assert "samples/**" in command
        assert "evaluation/**" in command
        assert kwargs["timeout"] == 180
        return SimpleNamespace(returncode=0, stdout='{"results": []}', stderr="")

    monkeypatch.setattr("pipelinesentinel.sast.subprocess.run", fake_run)

    assert scan_with_semgrep(
        tmp_path, excluded_dirs=("samples", "evaluation")
    ) == []


def test_semgrep_failure_reports_stderr(tmp_path, monkeypatch):
    monkeypatch.setattr("pipelinesentinel.sast.shutil.which", lambda _: "/usr/bin/semgrep")

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        assert command[0] == "/usr/bin/semgrep"
        assert kwargs["timeout"] == 180
        return SimpleNamespace(returncode=2, stdout="", stderr="invalid local rule")

    monkeypatch.setattr("pipelinesentinel.sast.subprocess.run", fake_run)

    with pytest.raises(RuntimeError, match="invalid local rule"):
        scan_with_semgrep(tmp_path)


def test_semgrep_timeout_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("pipelinesentinel.sast.shutil.which", lambda _: "/usr/bin/semgrep")

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr("pipelinesentinel.sast.subprocess.run", timeout)

    with pytest.raises(RuntimeError, match="180-second time limit"):
        scan_with_semgrep(tmp_path)


def test_semgrep_missing_binary_has_actionable_error(tmp_path, monkeypatch):
    monkeypatch.setattr("pipelinesentinel.sast.shutil.which", lambda _: None)
    monkeypatch.setattr(
        "pipelinesentinel.sast.sys.executable", str(tmp_path / "python")
    )

    with pytest.raises(RuntimeError, match="pip install semgrep"):
        scan_with_semgrep(tmp_path)
