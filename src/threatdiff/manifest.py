"""Baseline manifest creation and serialization."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from threatdiff.exceptions import ManifestError
from threatdiff.inventory import build_inventory
from threatdiff.models import BaselineManifest, BaselineMetadata, FileRecord

MANIFEST_SCHEMA_VERSION = "1.0"
MANIFEST_ALGORITHM = "sha256"


def _metadata_value(label: str, value: str | None) -> str | None:
    """Normalize optional operator-provided metadata."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ManifestError(f"Metadata field '{label}' must be a non-empty string.")
    return value.strip()


def create_manifest(
    directory: str | Path,
    *,
    name: str | None = None,
    version: str | None = None,
    vendor: str | None = None,
    source: str | None = None,
) -> BaselineManifest:
    """Create an in-memory manifest from a complete directory inventory."""
    root = Path(directory).expanduser()
    inventory = build_inventory(root)
    for relative_path in inventory:
        # Keep manifests portable across Windows and POSIX path semantics.
        if "\\" in relative_path or ":" in relative_path:
            raise ManifestError(
                f"File path cannot be represented portably in a manifest: {relative_path!r}"
            )

    metadata = BaselineMetadata(
        name=_metadata_value("name", name),
        version=_metadata_value("version", version),
        vendor=_metadata_value("vendor", vendor),
        source=_metadata_value("source", source),
    )

    return BaselineManifest(
        manifest_schema_version=MANIFEST_SCHEMA_VERSION,
        generated_at=(
            datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        ),
        metadata=metadata,
        algorithm=MANIFEST_ALGORITHM,
        total_files=len(inventory),
        files=tuple(inventory[path] for path in sorted(inventory)),
    )


def manifest_to_dict(manifest: BaselineManifest) -> dict[str, object]:
    """Convert a manifest into the documented JSON structure."""
    return {
        "tool": "ThreatDiff",
        "manifest_schema_version": manifest.manifest_schema_version,
        "generated_at": manifest.generated_at,
        "metadata": {
            "name": manifest.metadata.name,
            "version": manifest.metadata.version,
            "vendor": manifest.metadata.vendor,
            "source": manifest.metadata.source,
        },
        "inventory": {
            "algorithm": manifest.algorithm,
            "total_files": manifest.total_files,
            "files": [
                {
                    "path": record.path,
                    "sha256": record.sha256,
                    "size_bytes": record.size_bytes,
                }
                for record in manifest.files
            ],
        },
    }


def write_manifest(
    manifest: BaselineManifest,
    destination: str | Path,
) -> Path:
    """Write a manifest atomically and return its resolved destination."""
    output_path = Path(destination).expanduser()

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            manifest_to_dict(manifest),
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
        raise ManifestError(f"Unable to write manifest '{output_path}': {exc}") from exc
