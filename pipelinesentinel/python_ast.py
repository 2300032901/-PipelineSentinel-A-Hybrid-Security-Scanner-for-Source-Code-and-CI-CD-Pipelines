import ast
import os
from pathlib import Path
from collections.abc import Iterable
from threading import Lock

from .models import Finding


_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "reports",
}
_SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}


def _subprocess_targets(tree: ast.Module) -> tuple[set[str], set[str]]:
    module_aliases: set[str] = set()
    function_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            module_aliases.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "subprocess"
            )
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            function_aliases.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name in _SUBPROCESS_CALLS
            )
    return module_aliases, function_aliases


def _call_is_subprocess(
    function: ast.expr, module_aliases: set[str], function_aliases: set[str]
) -> bool:
    if isinstance(function, ast.Name):
        return function.id in function_aliases
    return (
        isinstance(function, ast.Attribute)
        and function.attr in _SUBPROCESS_CALLS
        and isinstance(function.value, ast.Name)
        and function.value.id in module_aliases
    )


def scan_python_file(source_file: Path, project_path: Path) -> list[Finding]:
    relative_path = source_file.relative_to(project_path).as_posix()
    try:
        source = source_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise OSError(f"Could not read Python source {source_file}: {error}") from error
    return scan_python_file_text(source, source_file, project_path)


def scan_python_file_text(
    source: str, source_file: Path, project_path: Path
) -> list[Finding]:
    relative_path = source_file.relative_to(project_path).as_posix()
    try:
        tree = ast.parse(source, filename=relative_path)
    except SyntaxError as error:
        return [
            Finding(
                "PS-PYTHON-000",
                "info",
                f"Python AST checks skipped because the file has a syntax error: {error.msg}",
                relative_path,
                max(1, error.lineno or 1),
                "python-ast",
            )
        ]

    module_aliases, function_aliases = _subprocess_targets(tree)
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            rule_id = f"pipelinesentinel.python.{node.func.id}"
            if (rule_id, node.lineno) not in seen:
                findings.append(
                    Finding(
                        rule_id,
                        "high",
                        f"Avoid {node.func.id}() on data that could be influenced by a user.",
                        relative_path,
                        node.lineno,
                        "python-ast",
                    )
                )
                seen.add((rule_id, node.lineno))
        if _call_is_subprocess(node.func, module_aliases, function_aliases) and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            rule_id = "pipelinesentinel.python.subprocess-shell"
            if (rule_id, node.lineno) not in seen:
                findings.append(
                    Finding(
                        rule_id,
                        "medium",
                        "Review shell=True; prefer argument lists with shell=False.",
                        relative_path,
                        node.lineno,
                        "python-ast",
                    )
                )
                seen.add((rule_id, node.lineno))
    return findings


def scan_python_ast(
    project_path: Path,
    *,
    excluded_dirs: tuple[str, ...] = (),
    source_files: Iterable[Path] | None = None,
    text_cache: dict[Path, str] | None = None,
    text_cache_lock: Lock | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    if source_files is None:
        discovered: list[Path] = []
        for directory, subdirectories, filenames in os.walk(project_path):
            current_directory = Path(directory)
            subdirectories[:] = sorted(
                name
                for name in subdirectories
                if name not in _IGNORED_DIRS
                and not (current_directory == project_path and name in excluded_dirs)
                and not (current_directory / name).is_symlink()
            )
            for filename in sorted(filenames):
                source_file = current_directory / filename
                if (
                    source_file.suffix in {".py", ".pyi"}
                    and not source_file.is_symlink()
                ):
                    discovered.append(source_file)
        source_files = discovered

    for source_file in source_files:
        if text_cache is not None:
            if text_cache_lock is not None:
                with text_cache_lock:
                    text = text_cache.get(source_file)
                    if text is None:
                        try:
                            text = source_file.read_text(encoding="utf-8")
                        except (OSError, UnicodeError) as error:
                            raise OSError(
                                f"Could not read Python source {source_file}: {error}"
                            ) from error
                        text_cache[source_file] = text
            else:
                text = text_cache.get(source_file)
                if text is None:
                    text = source_file.read_text(encoding="utf-8")
                    text_cache[source_file] = text
            findings.extend(
                scan_python_file_text(text, source_file, project_path)
            )
        else:
            findings.extend(scan_python_file(source_file, project_path))
    return findings
