from pathlib import Path
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
import os

from .dependencies import scan_dependencies
from .models import Finding
from .python_ast import scan_python_ast
from .sast import scan_with_semgrep
from .secrets import scan_secrets
from .workflows import scan_workflows


DEMO_DATA_DIRS = ("samples", "evaluation")
IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "reports"}


def _build_project_index(
    project_path: Path, excluded_dirs: tuple[str, ...]
) -> tuple[list[Path], list[Path], list[Path]]:
    secret_files: list[Path] = []
    python_files: list[Path] = []
    workflow_files: list[Path] = []

    secret_extensions = {
        ".bash", ".cfg", ".conf", ".env", ".go", ".ini", ".java", ".js",
        ".json", ".key", ".pem", ".php", ".properties", ".py", ".pyi",
        ".rb", ".rs", ".sh", ".tf", ".toml", ".ts", ".tsx", ".xml",
        ".yaml", ".yml",
    }

    for directory, subdirectories, filenames in os.walk(project_path):
        current_directory = Path(directory)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in IGNORED_DIRS
            and not (
                current_directory == project_path and name in excluded_dirs
            )
            and not (current_directory / name).is_symlink()
        )
        for filename in sorted(filenames):
            source_file = current_directory / filename
            if source_file.is_symlink():
                continue
            suffix = source_file.suffix.lower()
            if (
                suffix in secret_extensions
                or filename == ".env"
                or filename.startswith(".env.")
            ):
                secret_files.append(source_file)
            if suffix in {".py", ".pyi"}:
                python_files.append(source_file)
            try:
                relative_parts = source_file.relative_to(project_path).parts
            except ValueError:
                continue
            if (
                len(relative_parts) >= 3
                and relative_parts[:2] == (".github", "workflows")
                and suffix in {".yml", ".yaml"}
            ):
                workflow_files.append(source_file)

    return secret_files, python_files, workflow_files


def scan_project(
    project_path: Path,
    *,
    semgrep: bool = False,
    pip_audit: bool = False,
    include_demo_data: bool = False,
    on_engine: Callable[[str], None] | None = None,
) -> list[Finding]:
    """Run enabled scanners and return their findings in the shared model."""
    excluded_dirs = () if include_demo_data else DEMO_DATA_DIRS
    secret_files, python_files, workflow_files = _build_project_index(
        project_path, excluded_dirs
    )
    text_cache: dict[Path, str] = {}
    text_cache_lock = Lock()
    tasks: list[tuple[str, Callable[[], list[Finding]]]] = [
        (
            "secrets",
            lambda: scan_secrets(
                project_path,
                excluded_dirs=excluded_dirs,
                source_files=secret_files,
                text_cache=text_cache,
                text_cache_lock=text_cache_lock,
            ),
        )
    ]
    if not semgrep:
        tasks.append(
            (
                "python-ast",
                lambda: scan_python_ast(
                    project_path,
                    excluded_dirs=excluded_dirs,
                    source_files=python_files,
                    text_cache=text_cache,
                    text_cache_lock=text_cache_lock,
                ),
            )
        )
    tasks.append(
        (
            "github-actions",
            lambda: scan_workflows(
                project_path,
                source_files=workflow_files,
                text_cache=text_cache,
                text_cache_lock=text_cache_lock,
            ),
        )
    )
    if semgrep:
        tasks.append(
            (
                "semgrep",
                lambda: scan_with_semgrep(
                    project_path, excluded_dirs=excluded_dirs
                ),
            )
        )
    if pip_audit:
        tasks.append(
            (
                "pip-audit",
                lambda: scan_dependencies(
                    project_path, excluded_dirs=excluded_dirs
                ),
            )
        )

    findings: list[Finding] = []
    indexed_file_count = len(secret_files) + len(python_files) + len(workflow_files)
    if indexed_file_count < 50:
        for engine, task in tasks:
            if on_engine:
                on_engine(engine)
            findings.extend(task())
        return findings

    with ThreadPoolExecutor(
        max_workers=max(1, len(tasks)), thread_name_prefix="scanner"
    ) as pool:
        futures = []
        for engine, task in tasks:
            if on_engine:
                on_engine(engine)
            futures.append((engine, pool.submit(task)))
        results: dict[str, list[Finding]] = {}
        for engine, future in futures:
            results[engine] = future.result()
    for engine, _ in tasks:
        findings.extend(results[engine])
    return findings
