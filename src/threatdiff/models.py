"""Data models used by the ThreatDiff comparison engine."""

from dataclasses import asdict, dataclass
from typing import Literal

ChangeStatus = Literal["added", "removed", "modified"]


@dataclass(frozen=True, slots=True)
class FileRecord:
    """Integrity information for one regular file."""

    path: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class FileChange:
    """A file that differs between the baseline and candidate versions."""

    path: str
    status: ChangeStatus
    baseline_sha256: str | None
    candidate_sha256: str | None
    baseline_size_bytes: int | None
    candidate_size_bytes: int | None

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ComparisonSummary:
    """Counts of files classified during a comparison."""

    added: int
    removed: int
    modified: int
    unchanged: int

    @property
    def total(self) -> int:
        """Return the number of unique relative paths observed."""
        return self.added + self.removed + self.modified + self.unchanged

    def to_dict(self) -> dict[str, int]:
        """Return a JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ComparisonResult:
    """Complete result of comparing two directory trees or inventories."""

    baseline_name: str
    candidate_name: str
    summary: ComparisonSummary
    changes: tuple[FileChange, ...]
    complete: bool = True


@dataclass(frozen=True, slots=True)
class BaselineMetadata:
    """Operator-provided context for a baseline manifest."""

    name: str | None = None
    version: str | None = None
    vendor: str | None = None
    source: str | None = None


@dataclass(frozen=True, slots=True)
class BaselineManifest:
    """Validated, portable snapshot of a baseline file inventory."""

    manifest_schema_version: str
    generated_at: str
    metadata: BaselineMetadata
    algorithm: str
    total_files: int
    files: tuple[FileRecord, ...]
