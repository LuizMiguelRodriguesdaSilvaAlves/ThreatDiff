"""Inventory and directory comparison engine."""

from collections.abc import Mapping
from pathlib import Path

from threatdiff.exceptions import ComparisonError
from threatdiff.inventory import build_inventory
from threatdiff.models import ComparisonResult, ComparisonSummary, FileChange, FileRecord


def compare_inventories(
    baseline_inventory: Mapping[str, FileRecord],
    candidate_inventory: Mapping[str, FileRecord],
    *,
    baseline_name: str,
    candidate_name: str,
) -> ComparisonResult:
    """Compare two inventories independently of how either inventory was created."""
    baseline_paths = set(baseline_inventory)
    candidate_paths = set(candidate_inventory)

    changes: list[FileChange] = []
    added = removed = modified = unchanged = 0

    for relative_path in sorted(baseline_paths | candidate_paths):
        baseline_record = baseline_inventory.get(relative_path)
        candidate_record = candidate_inventory.get(relative_path)

        if baseline_record is None and candidate_record is not None:
            added += 1
            changes.append(
                FileChange(
                    path=relative_path,
                    status="added",
                    baseline_sha256=None,
                    candidate_sha256=candidate_record.sha256,
                    baseline_size_bytes=None,
                    candidate_size_bytes=candidate_record.size_bytes,
                )
            )
        elif candidate_record is None and baseline_record is not None:
            removed += 1
            changes.append(
                FileChange(
                    path=relative_path,
                    status="removed",
                    baseline_sha256=baseline_record.sha256,
                    candidate_sha256=None,
                    baseline_size_bytes=baseline_record.size_bytes,
                    candidate_size_bytes=None,
                )
            )
        elif baseline_record is not None and candidate_record is not None:
            if baseline_record.sha256 == candidate_record.sha256:
                if baseline_record.size_bytes != candidate_record.size_bytes:
                    raise ComparisonError(
                        "Baseline and candidate records have the same SHA-256 but "
                        f"different sizes for '{relative_path}'. The baseline metadata "
                        "may be inconsistent."
                    )
                unchanged += 1
            else:
                modified += 1
                changes.append(
                    FileChange(
                        path=relative_path,
                        status="modified",
                        baseline_sha256=baseline_record.sha256,
                        candidate_sha256=candidate_record.sha256,
                        baseline_size_bytes=baseline_record.size_bytes,
                        candidate_size_bytes=candidate_record.size_bytes,
                    )
                )

    return ComparisonResult(
        baseline_name=baseline_name,
        candidate_name=candidate_name,
        summary=ComparisonSummary(
            added=added,
            removed=removed,
            modified=modified,
            unchanged=unchanged,
        ),
        changes=tuple(changes),
    )


def _validate_roots(
    baseline: str | Path,
    candidate: str | Path,
) -> tuple[Path, Path]:
    baseline_path = Path(baseline).expanduser()
    candidate_path = Path(candidate).expanduser()

    if baseline_path.is_symlink() or candidate_path.is_symlink():
        raise ComparisonError("Baseline and candidate roots cannot be symbolic links.")

    try:
        baseline_path = baseline_path.resolve(strict=True)
        candidate_path = candidate_path.resolve(strict=True)
    except OSError as exc:
        raise ComparisonError(f"Unable to resolve comparison directories: {exc}") from exc

    if not baseline_path.is_dir() or not candidate_path.is_dir():
        raise ComparisonError("Baseline and candidate must both be existing directories.")

    if (
        baseline_path == candidate_path
        or baseline_path in candidate_path.parents
        or candidate_path in baseline_path.parents
    ):
        raise ComparisonError(
            "Baseline and candidate directories must not be equal or nested."
        )

    return baseline_path, candidate_path


def compare_directories(
    baseline: str | Path,
    candidate: str | Path,
) -> ComparisonResult:
    """Compare two directory trees using relative paths and SHA-256 hashes.

    Only changed files are included in changes. Unchanged files are
    represented by the summary count to keep reports compact.
    """
    baseline_path, candidate_path = _validate_roots(baseline, candidate)
    baseline_inventory = build_inventory(baseline_path)
    candidate_inventory = build_inventory(candidate_path)

    return compare_inventories(
        baseline_inventory,
        candidate_inventory,
        baseline_name=baseline_path.name,
        candidate_name=candidate_path.name,
    )
