import re
from pathlib import Path
from typing import Any
from collections.abc import Iterable
from threading import Lock

import yaml

from .models import Finding


_UNTRUSTED_EXPRESSION = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review)\."
    r"[A-Za-z0-9_.]+|head_ref)\s*\}\}",
    re.IGNORECASE,
)
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules"}


def _find_line(lines: list[str], pattern: re.Pattern[str]) -> int:
    return next(
        (line_number for line_number, line in enumerate(lines, start=1) if pattern.search(line)),
        1,
    )


def _iter_steps(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "run" and isinstance(child, str):
                yield child
            else:
                yield from _iter_steps(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_steps(child)


def _permission_findings(
    permissions: Any, file_path: str, line: int, scope: str
) -> list[Finding]:
    if isinstance(permissions, str):
        if permissions.lower() == "write-all":
            return [
                Finding(
                    "PS-WORKFLOW-001",
                    "high",
                    f"{scope} grants write-all permissions; grant only required scopes.",
                    file_path,
                    line,
                    "github-actions",
                )
            ]
        return []
    if not isinstance(permissions, dict):
        return []

    write_scopes = [
        str(scope_name)
        for scope_name, access in permissions.items()
        if str(access).lower() == "write"
    ]
    if not write_scopes:
        return []
    severity = "high" if "*" in permissions else "medium"
    return [
        Finding(
            "PS-WORKFLOW-001",
            severity,
            f"{scope} grants write access to {', '.join(sorted(write_scopes))}; "
            "reduce permissions to the minimum required.",
            file_path,
            line,
            "github-actions",
        )
    ]


def scan_workflow_file(workflow_path: Path, project_path: Path) -> list[Finding]:
    relative_path = workflow_path.relative_to(project_path).as_posix()
    try:
        source_lines = workflow_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        return [
            Finding(
                "PS-WORKFLOW-000",
                "medium",
                f"Could not safely parse workflow file: {error}",
                relative_path,
                1,
                "github-actions",
            )
        ]
    return scan_workflow_text("\n".join(source_lines), workflow_path, project_path)


def scan_workflow_text(
    source: str, workflow_path: Path, project_path: Path
) -> list[Finding]:
    relative_path = workflow_path.relative_to(project_path).as_posix()
    source_lines = source.splitlines()
    try:
        workflow = yaml.load("\n".join(source_lines), Loader=yaml.BaseLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        return [
            Finding(
                "PS-WORKFLOW-000",
                "medium",
                f"Could not safely parse workflow file: {error}",
                relative_path,
                1,
                "github-actions",
            )
        ]
    if not isinstance(workflow, dict):
        return []

    findings: list[Finding] = []
    triggers = workflow.get("on", workflow.get(True, {}))
    if isinstance(triggers, str):
        trigger_names = {triggers}
    elif isinstance(triggers, list):
        trigger_names = {str(trigger) for trigger in triggers}
    elif isinstance(triggers, dict):
        trigger_names = {str(trigger) for trigger in triggers}
    else:
        trigger_names = set()

    if "pull_request_target" in trigger_names:
        findings.append(
            Finding(
                "PS-WORKFLOW-003",
                "high",
                "pull_request_target runs with base-repository privileges; avoid checking out "
                "or executing untrusted pull-request code.",
                relative_path,
                _find_line(source_lines, re.compile(r"\bpull_request_target\b", re.IGNORECASE)),
                "github-actions",
            )
        )

    top_permissions_line = _find_line(
        source_lines, re.compile(r"^\s*permissions\s*:", re.IGNORECASE)
    )
    findings.extend(
        _permission_findings(
            workflow.get("permissions"), relative_path, top_permissions_line, "Workflow"
        )
    )
    jobs = workflow.get("jobs", {})
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            if isinstance(job, dict):
                findings.extend(
                    _permission_findings(
                        job.get("permissions"),
                        relative_path,
                        _find_line(
                            source_lines,
                            re.compile(r"^\s{4,}permissions\s*:", re.IGNORECASE),
                        ),
                        f"Job '{job_name}'",
                    )
                )

    for run_script in _iter_steps(jobs):
        if _UNTRUSTED_EXPRESSION.search(run_script):
            expression_line = _find_line(source_lines, _UNTRUSTED_EXPRESSION)
            findings.append(
                Finding(
                    "PS-WORKFLOW-002",
                    "high",
                    "Untrusted GitHub event data is interpolated directly into a run command; "
                    "pass it through an environment variable and validate it.",
                    relative_path,
                    expression_line,
                    "github-actions",
                )
            )
    return findings


def scan_workflows(
    project_path: Path,
    *,
    source_files: Iterable[Path] | None = None,
    text_cache: dict[Path, str] | None = None,
    text_cache_lock: Lock | None = None,
) -> list[Finding]:
    if source_files is None:
        workflow_root = project_path / ".github" / "workflows"
        if not workflow_root.is_dir():
            return []
        source_files = sorted(
            path
            for path in workflow_root.rglob("*")
            if path.is_file()
            and not path.is_symlink()
            and path.suffix.lower() in {".yml", ".yaml"}
            and not any(part in _IGNORED_DIRS for part in path.parts)
        )
    findings: list[Finding] = []
    for workflow_path in source_files:
        if text_cache is not None:
            if text_cache_lock is not None:
                with text_cache_lock:
                    text = text_cache.get(workflow_path)
                    if text is None:
                        try:
                            text = workflow_path.read_text(encoding="utf-8")
                        except (OSError, UnicodeError) as error:
                            relative_path = workflow_path.relative_to(project_path).as_posix()
                            findings.append(
                                Finding(
                                    "PS-WORKFLOW-000",
                                    "medium",
                                    f"Could not safely parse workflow file: {error}",
                                    relative_path,
                                    1,
                                    "github-actions",
                                )
                            )
                            continue
                        text_cache[workflow_path] = text
            else:
                text = text_cache.get(workflow_path)
                if text is None:
                    text = workflow_path.read_text(encoding="utf-8")
                    text_cache[workflow_path] = text
            findings.extend(
                scan_workflow_text(text, workflow_path, project_path)
            )
        else:
            findings.extend(scan_workflow_file(workflow_path, project_path))
    return findings
