import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .models import Finding


_SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
}


def scan_with_semgrep(
    project_path: Path, *, excluded_dirs: tuple[str, ...] = ()
) -> list[Finding]:
    executable = shutil.which("semgrep")
    if executable is None:
        local_executable = Path(sys.executable).with_name("semgrep")
        if local_executable.is_file():
            executable = str(local_executable)
    if executable is None:
        raise RuntimeError(
            "Semgrep was requested but its executable was not found on PATH or "
            "beside the active Python interpreter. Install it with "
            "'python -m pip install semgrep' and try again."
        )

    config_path = Path(__file__).with_name("rules.yml")
    command = [
        executable,
        "scan",
        "--json",
        "--metrics=off",
        "--config",
        str(config_path),
        "--exclude",
        ".git",
        "--exclude",
        ".venv",
        "--exclude",
        "venv",
        "--exclude",
        "reports",
    ]
    for directory in excluded_dirs:
        command.extend(("--exclude", f"{directory}/**"))
    command.append(str(project_path))
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Semgrep scan exceeded the 180-second time limit.") from error
    except OSError as error:
        raise RuntimeError(f"Could not start Semgrep: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Semgrep failed with exit code {result.returncode}: {detail}")

    try:
        payload: dict[str, Any] = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"Semgrep returned invalid JSON: {error}") from error

    findings: list[Finding] = []
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        severity = _SEVERITY_MAP.get(str(extra.get("severity", "WARNING")).upper(), "medium")
        path = Path(item.get("path", "unknown"))
        try:
            display_path = path.resolve().relative_to(project_path.resolve()).as_posix()
        except ValueError:
            display_path = path.as_posix()
        findings.append(
            Finding(
                rule_id=str(item.get("check_id", "SEMGREP")),
                severity=severity,
                message=str(extra.get("message", "Semgrep reported a finding.")),
                file=display_path,
                line=max(1, int(item.get("start", {}).get("line", 1))),
                engine="semgrep",
            )
        )
    return findings
