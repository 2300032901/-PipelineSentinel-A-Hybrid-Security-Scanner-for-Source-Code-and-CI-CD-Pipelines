import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .models import Finding


_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "reports",
}


def _requirement_files(
    project_path: Path, excluded_dirs: tuple[str, ...]
) -> list[Path]:
    return sorted(
        path
        for path in project_path.rglob("requirements*.txt")
        if path.is_file()
        and not path.is_symlink()
        and not any(part in _IGNORED_DIRS for part in path.relative_to(project_path).parts)
        and (
            not path.relative_to(project_path).parts
            or path.relative_to(project_path).parts[0] not in excluded_dirs
        )
    )


def _package_line(manifest: Path, package_name: str) -> tuple[int, bool]:
    normalized_name = re.sub(r"[-_.]+", "-", package_name).lower()
    try:
        lines = manifest.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise OSError(f"Could not read dependency manifest {manifest}: {error}") from error
    for line_number, line in enumerate(lines, start=1):
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9_.-]*)", line)
        if match and re.sub(r"[-_.]+", "-", match.group(1)).lower() == normalized_name:
            return line_number, True
    return 1, False


def _run_pip_audit(manifest: Path) -> dict[str, Any]:
    executable = shutil.which("pip-audit")
    command = (
        [
            executable,
            "--requirement",
            str(manifest),
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
        if executable
        else [
            sys.executable,
            "-m",
            "pip_audit",
            "--requirement",
            str(manifest),
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
    )
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            f"pip-audit exceeded the 180-second time limit for {manifest}."
        ) from error
    except OSError as error:
        raise RuntimeError(f"Could not start pip-audit: {error}") from error
    try:
        payload: Any = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(
            f"pip-audit failed for {manifest} with exit code {result.returncode}: "
            f"{detail or error}"
        ) from error
    if result.returncode not in {0, 1} or not isinstance(payload, dict):
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(
            f"pip-audit failed for {manifest} with exit code {result.returncode}: {detail}"
        )
    if not isinstance(payload.get("dependencies"), list):
        raise RuntimeError(f"pip-audit returned an invalid report for {manifest}.")
    return payload


def scan_dependencies(
    project_path: Path, *, excluded_dirs: tuple[str, ...] = ()
) -> list[Finding]:
    manifests = _requirement_files(project_path, excluded_dirs)
    if not manifests:
        return []
    executable = shutil.which("pip-audit")
    module_available = importlib.util.find_spec("pip_audit")
    if executable is None and module_available is None:
        raise RuntimeError(
            "Dependency scanning was requested but pip-audit is unavailable. "
            "Install project dependencies with 'python -m pip install -r requirements.txt'."
        )

    findings: list[Finding] = []
    for manifest in manifests:
        payload = _run_pip_audit(manifest)
        for dependency in payload.get("dependencies", []):
            if not isinstance(dependency, dict):
                raise RuntimeError(f"pip-audit returned an invalid dependency entry for {manifest}.")
            name = dependency.get("name")
            version = dependency.get("version")
            vulnerabilities = dependency.get("vulns", [])
            if not isinstance(name, str) or not isinstance(version, str):
                raise RuntimeError(f"pip-audit returned an invalid dependency for {manifest}.")
            if not isinstance(vulnerabilities, list):
                raise RuntimeError(f"pip-audit returned invalid vulnerabilities for {manifest}.")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict) or not isinstance(
                    vulnerability.get("id"), str
                ):
                    raise RuntimeError(f"pip-audit returned an invalid advisory for {manifest}.")
                advisory = vulnerability["id"]
                fixes = vulnerability.get("fix_versions", [])
                fix_text = (
                    f" Upgrade to {', '.join(map(str, fixes))}."
                    if isinstance(fixes, list) and fixes
                    else " Upgrade to a vendor-confirmed fixed release."
                )
                line, direct_requirement = _package_line(manifest, name)
                location_note = (
                    ""
                    if direct_requirement
                    else " This is a resolved transitive dependency; the manifest line is approximate."
                )
                findings.append(
                    Finding(
                        f"PS-DEPENDENCY-{advisory}",
                        "medium",
                        f"{name}=={version} has known vulnerability {advisory}."
                        f"{fix_text} pip-audit did not provide severity metadata."
                        f"{location_note}",
                        manifest.relative_to(project_path).as_posix(),
                        line,
                        "pip-audit",
                        100,
                    )
                )
    return findings
