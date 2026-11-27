from pipelinesentinel.python_ast import scan_python_ast
from pipelinesentinel.scanning import scan_project


def test_ast_scanner_detects_builtin_calls_and_subprocess_aliases(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "from subprocess import run as launch\n"
        "value = eval(user_input)\n"
        "exec(value)\n"
        "launch(command, shell=True)\n",
        encoding="utf-8",
    )

    findings = scan_python_ast(tmp_path)

    assert {
        (finding.rule_id, finding.line, finding.engine) for finding in findings
    } == {
        ("pipelinesentinel.python.eval", 2, "python-ast"),
        ("pipelinesentinel.python.exec", 3, "python-ast"),
        ("pipelinesentinel.python.subprocess-shell", 4, "python-ast"),
    }


def test_ast_scanner_respects_excluded_directories_and_reports_syntax_errors(tmp_path):
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / "unsafe.py").write_text("eval(input())", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")

    findings = scan_python_ast(tmp_path, excluded_dirs=("samples",))

    assert len(findings) == 1
    assert findings[0].rule_id == "PS-PYTHON-000"
    assert findings[0].severity == "info"


def test_ast_scanner_does_not_treat_unrelated_run_method_as_subprocess(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("runner.run(command, shell=True)\n", encoding="utf-8")

    assert scan_python_ast(tmp_path) == []


def test_project_scan_uses_ast_by_default_and_semgrep_instead_when_requested(
    tmp_path, monkeypatch
):
    source = tmp_path / "app.py"
    source.write_text("eval(user_input)\n", encoding="utf-8")

    default_findings = scan_project(tmp_path)
    assert any(item.engine == "python-ast" for item in default_findings)

    def fake_semgrep(project_path, **options):
        assert project_path == tmp_path
        assert options["excluded_dirs"] == ("samples", "evaluation")
        return []

    monkeypatch.setattr("pipelinesentinel.scanning.scan_with_semgrep", fake_semgrep)
    semgrep_findings = scan_project(tmp_path, semgrep=True)
    assert not any(item.engine == "python-ast" for item in semgrep_findings)
