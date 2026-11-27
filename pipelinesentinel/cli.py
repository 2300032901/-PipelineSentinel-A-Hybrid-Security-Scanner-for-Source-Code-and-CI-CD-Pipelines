import argparse
import sys
from pathlib import Path

from .models import SEVERITIES, Finding
from .reporting import write_json_report, write_sarif_report
from .scanning import scan_project
from .suppressions import filter_findings, load_suppressions


def _severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="pipelinesentinel",
        description="Scan Python source and GitHub Actions workflows for common security risks.",
    )
    parser.add_argument(
        "project",
        nargs="?",
        type=Path,
        default=Path("."),
        help="Project directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--semgrep",
        action="store_true",
        help="Use Semgrep instead of built-in AST checks for Python code analysis.",
    )
    parser.add_argument(
        "--pip-audit",
        action="store_true",
        help="Audit requirements*.txt manifests with pip-audit (requires network access).",
    )
    parser.add_argument(
        "--include-demo-data",
        action="store_true",
        help="Also scan the bundled samples/ and evaluation/ directories.",
    )
    parser.add_argument(
        "--ignore-file",
        type=Path,
        help="False-positive suppression YAML (default: PROJECT/.pipelinesentinel-ignore.yml).",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        help="JSON report path (default: PROJECT/reports/pipelinesentinel.json).",
    )
    parser.add_argument(
        "--sarif-output",
        type=Path,
        help="SARIF report path (default: PROJECT/reports/pipelinesentinel.sarif).",
    )
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="high",
        help="Return exit code 1 if any finding at this severity or higher exists (default: high).",
    )
    return parser.parse_args(argv)


def _display_findings(findings: list[Finding]) -> None:
    if not findings:
        print("No findings.")
        return
    for finding in sorted(findings, key=lambda item: (item.file, item.line, item.rule_id)):
        print(
            f"{finding.severity.upper():8} {finding.file}:{finding.line} "
            f"[{finding.engine}:{finding.rule_id}] {finding.message}"
        )
    print(f"\n{len(findings)} finding(s).")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    project_path = args.project.expanduser().resolve()
    if not project_path.is_dir():
        print(f"Project directory does not exist: {project_path}", file=sys.stderr)
        return 2

    try:
        findings = scan_project(
            project_path,
            semgrep=args.semgrep,
            pip_audit=args.pip_audit,
            include_demo_data=args.include_demo_data,
        )
        ignore_file = args.ignore_file or project_path / ".pipelinesentinel-ignore.yml"
        if args.ignore_file is not None and not ignore_file.is_file():
            raise ValueError(f"Suppression file does not exist: {ignore_file}")
        active_findings, suppressed = filter_findings(
            findings, load_suppressions(ignore_file)
        )

        json_path = args.json_output or project_path / "reports" / "pipelinesentinel.json"
        sarif_path = args.sarif_output or project_path / "reports" / "pipelinesentinel.sarif"
        excluded_paths = () if args.include_demo_data else ("samples/", "evaluation/")
        write_json_report(
            active_findings,
            json_path,
            suppressed,
            scan_profile="full-workspace" if args.include_demo_data else "project",
            excluded_paths=excluded_paths,
        )
        write_sarif_report(active_findings, sarif_path, suppressed)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"PipelineSentinel error: {error}", file=sys.stderr)
        return 2

    _display_findings(active_findings)
    if suppressed:
        print(f"{len(suppressed)} finding(s) suppressed by {ignore_file}.")
    print(f"JSON report: {json_path}")
    print(f"SARIF report: {sarif_path}")
    if args.fail_on == "none":
        return 0
    threshold = _severity_rank(args.fail_on)
    return int(
        any(_severity_rank(item.severity) <= threshold for item in active_findings)
    )
