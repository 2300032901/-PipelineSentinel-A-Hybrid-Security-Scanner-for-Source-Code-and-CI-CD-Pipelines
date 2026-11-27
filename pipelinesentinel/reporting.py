import json
from collections import Counter
from pathlib import Path
from typing import Iterable

from .models import Finding, SEVERITIES
from .suppressions import SuppressedFinding


def build_json_report(
    findings: Iterable[Finding],
    suppressed: Iterable[SuppressedFinding] = (),
    *,
    scan_profile: str | None = None,
    excluded_paths: Iterable[str] = (),
) -> dict[str, object]:
    ordered = sorted(
        findings,
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.file,
            finding.line,
        ),
    )
    counts = Counter(finding.severity for finding in ordered)
    suppressed_items = list(suppressed)
    report: dict[str, object] = {
        "tool": {"name": "PipelineSentinel", "version": "0.1.0"},
        "summary": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        "findings": [finding.to_dict() for finding in ordered],
        "suppressed_count": len(suppressed_items),
        "suppressed": [item.to_dict() for item in suppressed_items],
    }
    if scan_profile is not None:
        report["scan_profile"] = scan_profile
        report["excluded_paths"] = list(excluded_paths)
    return report


def write_json_report(
    findings: Iterable[Finding],
    output_path: Path,
    suppressed: Iterable[SuppressedFinding] = (),
    *,
    scan_profile: str | None = None,
    excluded_paths: Iterable[str] = (),
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(
            build_json_report(
                findings,
                suppressed,
                scan_profile=scan_profile,
                excluded_paths=excluded_paths,
            ),
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def build_sarif_report(
    findings: Iterable[Finding],
    suppressed: Iterable[SuppressedFinding] = (),
) -> dict[str, object]:
    items = list(findings)
    suppressed_items = list(suppressed)
    rules: dict[str, dict[str, object]] = {}
    results = []
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    for finding in items:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.message},
                "properties": {"engine": finding.engine},
            },
        )
        results.append(_sarif_result(finding, level_map[finding.severity]))
    for item in suppressed_items:
        finding = item.finding
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.message},
                "properties": {"engine": finding.engine},
            },
        )
        result = _sarif_result(finding, level_map[finding.severity])
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": item.reason,
            }
        ]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PipelineSentinel",
                        "version": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _sarif_result(finding: Finding, level: str) -> dict[str, object]:
    return {
        "ruleId": finding.rule_id,
        "level": level,
        "message": {"text": finding.message},
        "properties": {"engine": finding.engine, "severity": finding.severity},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file},
                    "region": {"startLine": finding.line},
                }
            }
        ],
    }


def write_sarif_report(
    findings: Iterable[Finding],
    output_path: Path,
    suppressed: Iterable[SuppressedFinding] = (),
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(build_sarif_report(findings, suppressed), indent=2) + "\n",
        encoding="utf-8",
    )
