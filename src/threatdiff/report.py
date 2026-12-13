"""JSON report generation."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from threatdiff.exceptions import ReportError
from threatdiff.models import ComparisonResult


def result_to_dict(result: ComparisonResult) -> dict[str, Any]:
    """Convert a comparison result into the versioned JSON report schema."""
    generated_at = (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )

    return {
        "tool": "ThreatDiff",
        "schema_version": "1.0",
        "generated_at": generated_at,
        "baseline": {"name": result.baseline_name},
        "candidate": {"name": result.candidate_name},
        "complete": result.complete,
        "summary": result.summary.to_dict(),
        "changes": [change.to_dict() for change in result.changes],
    }


def write_json_report(
    result: ComparisonResult,
    destination: str | Path,
) -> Path:
    """Write a JSON report atomically and return its resolved destination."""
    output_path = Path(destination).expanduser()

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            result_to_dict(result),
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
    except (OSError, ValueError) as exc:
        raise ReportError(f"Unable to write report '{output_path}': {exc}") from exc
