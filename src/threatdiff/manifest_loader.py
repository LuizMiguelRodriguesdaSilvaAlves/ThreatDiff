"""Strict loading and validation for baseline manifests."""

import json
import re
import stat
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from threatdiff.exceptions import ManifestError
from threatdiff.manifest import MANIFEST_ALGORITHM, MANIFEST_SCHEMA_VERSION
from threatdiff.models import BaselineManifest, BaselineMetadata, FileRecord

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON object keys instead of silently keeping the last one."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _require_object(value: Any, label: str, expected_keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"'{label}' must be a JSON object.")
    actual_keys = set(value)
    missing = expected_keys - actual_keys
    unexpected = actual_keys - expected_keys
    if missing:
        raise ManifestError(f"'{label}' is missing required fields: {', '.join(sorted(missing))}.")
    if unexpected:
        raise ManifestError(f"'{label}' contains unsupported fields: {', '.join(sorted(unexpected))}.")
    return value


def _validate_timestamp(value: Any) -> str:
    if not isinstance(value, str):
        raise ManifestError("'generated_at' must be an ISO 8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ManifestError("'generated_at' must be a valid ISO 8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ManifestError("'generated_at' must include a UTC timezone.")
    return value


def _validate_metadata(value: Any) -> BaselineMetadata:
    metadata = _require_object(
        value,
        "metadata",
        {"name", "version", "vendor", "source"},
    )
    normalized: dict[str, str | None] = {}
    for field in ("name", "version", "vendor", "source"):
        item = metadata[field]
        if item is not None and (
            not isinstance(item, str) or not item.strip() or item != item.strip()
        ):
            raise ManifestError(
                f"Metadata field '{field}' must be null or a trimmed non-empty string."
            )
        normalized[field] = item

    return BaselineMetadata(**normalized)


def _validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError("Manifest file paths must be non-empty strings.")
    if value.startswith("/") or "\\" in value or "\x00" in value:
        raise ManifestError(f"Unsafe manifest path: {value!r}")
    if ":" in value or _WINDOWS_DRIVE_PATTERN.match(value):
        raise ManifestError(f"Manifest paths must not contain drive or stream syntax: {value!r}")

    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ManifestError(f"Manifest path is not normalized or is unsafe: {value!r}")

    normalized = PurePosixPath(value).as_posix()
    if normalized != value or PurePosixPath(value).is_absolute():
        raise ManifestError(f"Manifest path is not a normalized relative path: {value!r}")
    return value


def _validate_file_record(value: Any) -> FileRecord:
    record = _require_object(
        value,
        "inventory file record",
        {"path", "sha256", "size_bytes"},
    )
    path = _validate_relative_path(record["path"])

    digest = record["sha256"]
    if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
        raise ManifestError(f"File '{path}' has an invalid SHA-256 digest.")

    size = record["size_bytes"]
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ManifestError(f"File '{path}' has an invalid size_bytes value.")

    return FileRecord(path=path, sha256=digest, size_bytes=size)


def _validate_payload(payload: Any) -> BaselineManifest:
    root = _require_object(
        payload,
        "manifest",
        {"tool", "manifest_schema_version", "generated_at", "metadata", "inventory"},
    )
    if root["tool"] != "ThreatDiff":
        raise ManifestError("The manifest was not generated for ThreatDiff.")
    if root["manifest_schema_version"] != MANIFEST_SCHEMA_VERSION:
        raise ManifestError(
            "Unsupported manifest schema version: "
            f"{root['manifest_schema_version']!r}."
        )

    generated_at = _validate_timestamp(root["generated_at"])
    metadata = _validate_metadata(root["metadata"])

    inventory = _require_object(
        root["inventory"],
        "inventory",
        {"algorithm", "total_files", "files"},
    )
    if inventory["algorithm"] != MANIFEST_ALGORITHM:
        raise ManifestError(
            f"Unsupported inventory algorithm: {inventory['algorithm']!r}."
        )

    total_files = inventory["total_files"]
    if (
        isinstance(total_files, bool)
        or not isinstance(total_files, int)
        or total_files < 0
    ):
        raise ManifestError("'inventory.total_files' must be a non-negative integer.")

    raw_files = inventory["files"]
    if not isinstance(raw_files, list):
        raise ManifestError("'inventory.files' must be a JSON array.")

    records = tuple(_validate_file_record(item) for item in raw_files)
    paths = [record.path for record in records]
    if len(paths) != len(set(paths)):
        raise ManifestError("Manifest inventory contains duplicate file paths.")
    if paths != sorted(paths):
        raise ManifestError("Manifest file records must be sorted by relative path.")
    if total_files != len(records):
        raise ManifestError(
            "'inventory.total_files' does not match the number of file records."
        )

    return BaselineManifest(
        manifest_schema_version=MANIFEST_SCHEMA_VERSION,
        generated_at=generated_at,
        metadata=metadata,
        algorithm=MANIFEST_ALGORITHM,
        total_files=total_files,
        files=records,
    )


def load_manifest(manifest_path: str | Path) -> BaselineManifest:
    """Load and structurally validate a manifest without trusting its origin."""
    path = Path(manifest_path).expanduser()

    try:
        if path.is_symlink():
            raise ManifestError("Symbolic-link manifest files are not supported.")
        file_stat = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ManifestError("The manifest path must refer to a regular file.")
        content = path.read_text(encoding="utf-8")
    except ManifestError:
        raise
    except (OSError, UnicodeError) as exc:
        raise ManifestError(f"Unable to read manifest '{path}': {exc}") from exc

    try:
        payload = json.loads(content, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ManifestError(f"Manifest is not valid JSON: {exc}") from exc

    return _validate_payload(payload)
