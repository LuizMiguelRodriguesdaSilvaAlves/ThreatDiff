"""Exceptions raised by ThreatDiff."""


class ThreatDiffError(Exception):
    """Base exception for expected ThreatDiff errors."""


class InventoryError(ThreatDiffError):
    """Raised when a directory inventory cannot be completed safely."""


class HashingError(ThreatDiffError):
    """Raised when a file cannot be hashed consistently."""


class ComparisonError(ThreatDiffError):
    """Raised when a comparison request is invalid."""


class ReportError(ThreatDiffError):
    """Raised when a report cannot be written."""


class ManifestError(ThreatDiffError):
    """Raised when a baseline manifest cannot be created or validated."""


class PackageInspectionError(ThreatDiffError):
    """Raised when a ZIP package cannot be inspected safely."""


class StaticAnalysisError(ThreatDiffError):
    """Raised when a static analysis input cannot be inspected consistently."""
