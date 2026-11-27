import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import Finding


@dataclass(frozen=True)
class Suppression:
    rule_id: str
    file: str
    reason: str
    line: int | None = None

    def matches(self, finding: Finding) -> bool:
        return (
            self.rule_id == finding.rule_id
            and fnmatch.fnmatchcase(finding.file, self.file)
            and (self.line is None or self.line == finding.line)
        )


@dataclass(frozen=True)
class SuppressedFinding:
    finding: Finding
    reason: str

    def to_dict(self) -> dict[str, str | int]:
        return {**self.finding.to_dict(), "reason": self.reason}


def load_suppressions(ignore_file: Path) -> list[Suppression]:
    if not ignore_file.exists():
        return []
    try:
        data: Any = yaml.safe_load(ignore_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise ValueError(f"Could not read suppression file {ignore_file}: {error}") from error
    return parse_suppressions(data, ignore_file)


def parse_suppressions(data: Any, source: Path) -> list[Suppression]:
    if data is None:
        return []
    if not isinstance(data, dict) or set(data) - {"suppressions"}:
        raise ValueError(
            f"Suppression file {source} must contain only a 'suppressions' list."
        )
    entries = data.get("suppressions", [])
    if not isinstance(entries, list):
        raise ValueError(f"'suppressions' in {source} must be a list.")

    suppressions: list[Suppression] = []
    required_keys = {"rule_id", "file", "reason"}
    allowed_keys = required_keys | {"line"}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or set(entry) - allowed_keys:
            raise ValueError(
                f"Suppression #{index} in {source} must be a mapping with "
                "rule_id, file, reason, and optional line."
            )
        if not required_keys.issubset(entry):
            raise ValueError(
                f"Suppression #{index} in {source} is missing a required field."
            )
        rule_id, file_pattern, reason = (
            entry["rule_id"],
            entry["file"],
            entry["reason"],
        )
        if not all(isinstance(value, str) and value.strip() for value in (rule_id, file_pattern, reason)):
            raise ValueError(
                f"Suppression #{index} in {source} requires non-empty string "
                "rule_id, file, and reason values."
            )
        line = entry.get("line")
        if line is not None and (
            isinstance(line, bool) or not isinstance(line, int) or line < 1
        ):
            raise ValueError(
                f"Suppression #{index} in {source} has an invalid line; "
                "line must be a positive integer."
            )
        suppressions.append(
            Suppression(
                rule_id=rule_id.strip(),
                file=file_pattern.strip().replace("\\", "/"),
                reason=reason.strip(),
                line=line,
            )
        )
    return suppressions


def write_suppressions(ignore_file: Path, data: Any) -> list[Suppression]:
    suppressions = parse_suppressions(data, ignore_file)
    normalized = {
        "suppressions": [
            {
                "rule_id": item.rule_id,
                "file": item.file,
                **({"line": item.line} if item.line is not None else {}),
                "reason": item.reason,
            }
            for item in suppressions
        ]
    }
    ignore_file.parent.mkdir(parents=True, exist_ok=True)
    ignore_file.write_text(yaml.safe_dump(normalized, sort_keys=False), encoding="utf-8")
    return suppressions


def filter_findings(
    findings: list[Finding], suppressions: list[Suppression]
) -> tuple[list[Finding], list[SuppressedFinding]]:
    remaining: list[Finding] = []
    suppressed: list[SuppressedFinding] = []
    for finding in findings:
        matching = next(
            (suppression for suppression in suppressions if suppression.matches(finding)),
            None,
        )
        if matching is None:
            remaining.append(finding)
            continue
        suppressed.append(SuppressedFinding(finding, matching.reason))
    return remaining, suppressed
