"""Versioned JSON reports for deterministic static analysis."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from threatdiff.exceptions import ReportError
from threatdiff.static_analysis import StaticAnalysisResult


def static_analysis_to_dict(result: StaticAnalysisResult) -> dict[str, Any]:
    """Convert a static analysis result into its versioned JSON structure."""
    generated_at = (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    severity_counts = {
        severity: sum(finding.severity == severity for finding in result.findings)
        for severity in ("low", "medium", "high")
    }
    analyzed_files = sum(change.status != "removed" for change in result.changes)
    analyzed_files -= len(result.skipped_files)

    return {
        "tool": "ThreatDiff",
        "static_analysis_schema_version": "1.0",
        "generated_at": generated_at,
        "baseline": {"name": result.baseline_name},
        "candidate": {"name": result.candidate_name},
        "complete": result.complete,
        "threat_assessment": "not_determined",
        "interpretation": {
            "change": "An observed difference between baseline and candidate.",
            "anomaly": "A newly introduced match for a deterministic rule.",
            "threat": "Not determined automatically; requires human investigation.",
        },
        "limits": {
            "max_file_size_bytes": result.max_file_size_bytes,
            "supported_extensions": sorted(
                {
                    extension
                    for extension in (
                        extension
                        for rule in result.rules
                        for extension in rule.extensions
                    )
                }
                | {
                    ".bat", ".cmd", ".c", ".h", ".cpp", ".hpp", ".go",
                    ".java", ".cs", ".yml", ".yaml", ".json", ".toml",
                    ".ini", ".cfg", ".conf", ".txt",
                }
            ),
        },
        "summary": {
            "changed_files": len(result.changes),
            "analyzed_files": analyzed_files,
            "skipped_files": len(result.skipped_files),
            "findings": len(result.findings),
            "findings_by_severity": severity_counts,
        },
        "rules": [
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "severity": rule.severity,
                "description": rule.description,
                "extensions": sorted(rule.extensions),
            }
            for rule in result.rules
        ],
        "changes": [change.to_dict() for change in result.changes],
        "findings": [finding.to_dict() for finding in result.findings],
        "skipped_files": [item.to_dict() for item in result.skipped_files],
    }


def write_static_analysis_report(
    result: StaticAnalysisResult,
    destination: str | Path,
) -> Path:
    """Write a static analysis report atomically and return its destination."""
    output_path = Path(destination).expanduser()
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            static_analysis_to_dict(result),
            ensure_ascii=False,
            indent=2,
        ) + "\n"

        temp_name: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                dir=output_path.parent,
                prefix=f".{output_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as temp_file:
                temp_name = temp_file.name
                temp_file.write(payload)
                temp_file.flush()
                os.fsync(temp_file.fileno())

            os.replace(temp_name, output_path)
            temp_name = None
        finally:
            if temp_name is not None:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

        return output_path.resolve()
    except (OSError, TypeError, ValueError) as exc:
        raise ReportError(
            f"Unable to write static analysis report '{output_path}': {exc}"
        ) from exc
