import math
import os
import re
from collections import Counter
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from threading import Lock

from .models import Finding


_SECRET_ASSIGNMENT = re.compile(
    r"\b(?P<name>(?:[A-Za-z0-9]+[_-])*"
    r"(?:password|passwd|pwd|secret|api[_-]?(?:key|token)|access[_-]?key|"
    r"auth[_-]?token|access[_-]?token|client[_-]?secret|token))\b"
    r"\s*[\"']?\s*[:=]\s*(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s,#;]+)",
    re.IGNORECASE,
)
_KEY_HEADER = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)
_KNOWN_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|"
    r"sk_live_[0-9a-zA-Z]{16,})\b"
)
_PLACEHOLDERS = {
    "abc",
    "changeme",
    "change-me",
    "dummy",
    "example",
    "fake",
    "not-a-secret",
    "password",
    "placeholder",
    "sample",
    "secret",
    "test",
    "token",
    "123",
    "false",
    "none",
    "null",
    "true",
}
_SCANNABLE_EXTENSIONS = {
    ".bash",
    ".cfg",
    ".conf",
    ".env",
    ".go",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".key",
    ".pem",
    ".php",
    ".properties",
    ".py",
    ".pyi",
    ".rb",
    ".rs",
    ".sh",
    ".tf",
    ".toml",
    ".ts",
    ".tsx",
    ".xml",
    ".yaml",
    ".yml",
}
_IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "reports",
}


@lru_cache(maxsize=8192)
def calculate_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


@lru_cache(maxsize=4096)
def _is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("\"'").rstrip("}]").lower()
    if not normalized or normalized in _PLACEHOLDERS:
        return True
    if normalized.endswith("("):
        return True
    if re.match(r"^(?:[a-z_]\w*\.)*[a-z_]\w*\s*\(", normalized):
        return True
    return normalized.startswith(
        ("your_", "your-", "<", "${", "{{", "os.getenv", "os.environ", "process.env")
    )


def _test_like_context(file_path: str, name: str, value: str) -> bool:
    path_parts = {part.lower() for part in Path(file_path).parts}
    test_path = (
        "tests" in path_parts
        or "test" in path_parts
        or Path(file_path).name.lower().startswith("test_")
    )
    fixture_markers = ("fake", "fixture", "example", "dummy", "letmein", "not-real")
    fixture_value = any(
        marker in value.lower() or marker in name.lower()
        for marker in fixture_markers
    )
    explicit_fixture_value = any(marker in value.lower() for marker in fixture_markers)
    test_like_value = (
        len(value) < 20 and calculate_entropy(value) < 3.5
    )
    return explicit_fixture_value or (
        test_path and fixture_value and test_like_value
    )


def scan_text(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    def add(finding: Finding) -> None:
        identity = (finding.rule_id, finding.line, finding.message)
        if identity not in seen:
            findings.append(finding)
            seen.add(identity)

    for line_number, line in enumerate(text.splitlines(), start=1):
        if _KEY_HEADER.search(line):
            add(
                Finding(
                    "PS-SECRET-002",
                    "critical",
                    "Private key header found; remove the key and rotate the credential.",
                    file_path,
                    line_number,
                    "secrets",
                )
            )

        for match in _SECRET_ASSIGNMENT.finditer(line):
            value = match.group("value").strip("\"'")
            if _is_placeholder(value):
                continue
            severity = (
                "high"
                if len(value) >= 20 and calculate_entropy(value) >= 3.5
                else "medium"
            )
            test_context = _test_like_context(file_path, match.group("name"), value)
            confidence = 40 if test_context else 75
            if test_context:
                severity = "low"
            add(
                Finding(
                    "PS-SECRET-001",
                    severity,
                    (
                        f"Possible hardcoded {match.group('name')} value; move it to a secret store."
                        + (
                            " Test-like context lowers confidence; verify this is not a real credential."
                            if test_context
                            else ""
                        )
                    ),
                    file_path,
                    line_number,
                    "secrets",
                    confidence,
                )
            )

        known_token = _KNOWN_TOKEN.search(line)
        if known_token:
            test_context = _test_like_context(
                file_path, "recognized_provider_token", known_token.group()
            )
            add(
                Finding(
                    "PS-SECRET-003",
                    "low" if test_context else "high",
                    (
                        "Recognized provider token format found; revoke it if it is real."
                        + (
                            " Test-like context lowers confidence; verify the token is not live."
                            if test_context
                            else ""
                        )
                    ),
                    file_path,
                    line_number,
                    "secrets",
                    40 if test_context else 95,
                )
            )

    return findings


def scan_secrets(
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
            subdirectories[:] = sorted(
                name
                for name in subdirectories
                if name not in _IGNORED_DIRS
                and not (Path(directory) == project_path and name in excluded_dirs)
                and not (Path(directory) / name).is_symlink()
            )
            for filename in sorted(filenames):
                source_file = Path(directory) / filename
                if source_file.is_symlink():
                    continue
                if (
                    source_file.suffix.lower() in _SCANNABLE_EXTENSIONS
                    or source_file.name == ".env"
                    or source_file.name.startswith(".env.")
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
                                f"Could not read source file {source_file}: {error}"
                            ) from error
                        text_cache[source_file] = text
            else:
                text = text_cache.get(source_file)
                if text is None:
                    text = source_file.read_text(encoding="utf-8")
                    text_cache[source_file] = text
        else:
            try:
                text = source_file.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as error:
                raise OSError(
                    f"Could not read source file {source_file}: {error}"
                ) from error
        findings.extend(
            scan_text(text, source_file.relative_to(project_path).as_posix())
        )
    return findings
