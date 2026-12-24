"""Versioned JSON reports for ZIP package inspection."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from threatdiff.exceptions import ReportError
from threatdiff.zip_inventory import PackageInspection


def package_inspection_to_dict(inspection: PackageInspection) -> dict[str, Any]:
    """Convert a package inspection into its documented JSON report structure."""
    generated_at = (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    return {
        "tool": "ThreatDiff",
        "package_report_schema_version": "1.0",
        "generated_at": generated_at,
        "archive": {
            "name": inspection.archive_name,
            "size_bytes": inspection.archive_size_bytes,
        },
        "complete": True,
        "limits": {
            "max_entries": inspection.max_entries,
            "max_uncompressed_size_bytes": inspection.max_uncompressed_size_bytes,
        },
        "summary": {
            "entries": len(inspection.entries),
            "files": inspection.file_count,
            "directories": inspection.directory_count,
            "total_uncompressed_size_bytes": inspection.total_uncompressed_size_bytes,
            "total_compressed_size_bytes": inspection.total_compressed_size_bytes,
        },
        "entries": [
            {
                "path": entry.path,
                "type": entry.kind,
                "size_bytes": entry.size_bytes,
                "compressed_size_bytes": entry.compressed_size_bytes,
                "compression": entry.compression,
                "sha256": entry.sha256,
            }
            for entry in inspection.entries
        ],
    }


def write_package_report(
    inspection: PackageInspection,
    destination: str | Path,
) -> Path:
    """Write a package report atomically and return its resolved destination."""
    output_path = Path(destination).expanduser()
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            package_inspection_to_dict(inspection),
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
        raise ReportError(f"Unable to write package report '{output_path}': {exc}") from exc
