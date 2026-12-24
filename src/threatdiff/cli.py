"""Command-line interface for ThreatDiff."""

import argparse
import sys
from pathlib import Path
from typing import Sequence

from threatdiff import __version__
from threatdiff.comparator import compare_directories, compare_inventories
from threatdiff.exceptions import (
    ComparisonError,
    PackageInspectionError,
    ThreatDiffError,
)
from threatdiff.inventory import build_inventory
from threatdiff.manifest import create_manifest, write_manifest
from threatdiff.manifest_loader import load_manifest
from threatdiff.models import ComparisonResult
from threatdiff.analysis_report import write_static_analysis_report
from threatdiff.package_report import write_package_report
from threatdiff.report import write_json_report
from threatdiff.static_analysis import (
    DEFAULT_MAX_TEXT_FILE_SIZE,
    StaticAnalysisResult,
    analyze_directory_changes,
)
from threatdiff.zip_inventory import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_UNCOMPRESSED_SIZE,
    PackageInspection,
    inspect_zip_archive,
)


def _non_negative_integer(value: str) -> int:
    """Parse a non-negative integer for package safety limits."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a non-negative integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatdiff",
        description=(
            "Compare software versions, manage SHA-256 baselines, "
            "inspect ZIP packages safely, and analyze changed text files with deterministic rules."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="create or validate a reusable baseline manifest",
    )
    baseline_subparsers = baseline_parser.add_subparsers(
        dest="baseline_command",
        required=True,
    )

    create_parser = baseline_subparsers.add_parser(
        "create",
        help="create a manifest from a directory",
    )
    create_parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="directory containing the baseline version",
    )
    create_parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="destination JSON manifest (must be outside the source directory)",
    )
    create_parser.add_argument("--name", help="operator-provided software or baseline name")
    create_parser.add_argument("--version", help="operator-provided software version")
    create_parser.add_argument("--vendor", help="operator-provided vendor name")
    create_parser.add_argument(
        "--origin",
        help="operator-provided origin or provenance note; not independently verified",
    )

    validate_parser = baseline_subparsers.add_parser(
        "validate",
        help="validate the structure and consistency of a manifest",
    )
    validate_parser.add_argument(
        "--manifest",
        required=True,
        type=Path,
        help="manifest JSON file to validate",
    )

    package_parser = subparsers.add_parser(
        "package",
        help="inspect software packages without extracting or executing their contents",
    )
    package_subparsers = package_parser.add_subparsers(
        dest="package_command",
        required=True,
    )
    inspect_parser = package_subparsers.add_parser(
        "inspect",
        help="inspect a ZIP archive and hash its regular-file entries",
    )
    inspect_parser.add_argument(
        "--archive",
        required=True,
        type=Path,
        help="ZIP archive to inspect (its contents are never extracted)",
    )
    inspect_parser.add_argument(
        "--output",
        type=Path,
        default=Path("threatdiff-package-report.json"),
        help="JSON report destination (default: ./threatdiff-package-report.json)",
    )
    inspect_parser.add_argument(
        "--max-entries",
        type=_non_negative_integer,
        default=DEFAULT_MAX_ENTRIES,
        metavar="COUNT",
        help=f"maximum number of file and directory entries (default: {DEFAULT_MAX_ENTRIES})",
    )
    inspect_parser.add_argument(
        "--max-uncompressed-size",
        type=_non_negative_integer,
        default=DEFAULT_MAX_UNCOMPRESSED_SIZE,
        metavar="BYTES",
        help=(
            "maximum total uncompressed size of regular files in bytes "
            f"(default: {DEFAULT_MAX_UNCOMPRESSED_SIZE})"
        ),
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="apply deterministic static rules to changed text files",
    )
    analyze_parser.add_argument(
        "--baseline",
        required=True,
        type=Path,
        help="directory containing the known baseline version",
    )
    analyze_parser.add_argument(
        "--candidate",
        required=True,
        type=Path,
        help="directory containing the version to inspect",
    )
    analyze_parser.add_argument(
        "--output",
        type=Path,
        default=Path("threatdiff-static-analysis.json"),
        help="JSON report destination (default: ./threatdiff-static-analysis.json)",
    )
    analyze_parser.add_argument(
        "--max-file-size-bytes",
        type=_non_negative_integer,
        default=DEFAULT_MAX_TEXT_FILE_SIZE,
        metavar="BYTES",
        help=f"maximum size of each selected text file (default: {DEFAULT_MAX_TEXT_FILE_SIZE})",
    )

    compare_parser = subparsers.add_parser(
        "compare",
        help="compare a baseline directory or manifest with a candidate directory",
    )
    baseline_group = compare_parser.add_mutually_exclusive_group(required=True)
    baseline_group.add_argument(
        "--baseline",
        type=Path,
        help="directory containing the known baseline version",
    )
    baseline_group.add_argument(
        "--baseline-manifest",
        type=Path,
        help="previously exported baseline manifest",
    )
    compare_parser.add_argument(
        "--candidate",
        required=True,
        type=Path,
        help="directory containing the version to inspect",
    )
    compare_parser.add_argument(
        "--output",
        type=Path,
        default=Path("threatdiff-report.json"),
        help="JSON report destination (default: ./threatdiff-report.json)",
    )
    return parser


def _ensure_output_is_outside_inputs(
    output: Path,
    input_directories: Sequence[Path],
) -> None:
    """Prevent generated JSON files from becoming comparison input."""
    expanded_output = output.expanduser()
    output_resolved = expanded_output.resolve(strict=False)
    output_lexical = expanded_output.absolute()
    for directory in input_directories:
        expanded_source = directory.expanduser()
        source = expanded_source.resolve(strict=True)
        source_lexical = expanded_source.absolute()
        if (
            output_resolved == source
            or source in output_resolved.parents
            or output_lexical == source_lexical
            or source_lexical in output_lexical.parents
        ):
            raise ComparisonError(
                "The output destination must be outside all source directories."
            )


def _ensure_file_is_outside_directory(
    file_path: Path,
    directory: Path,
    *,
    label: str,
) -> Path:
    """Ensure an input manifest is not part of the candidate inventory."""
    expanded_file = file_path.expanduser()
    if expanded_file.is_symlink():
        raise ComparisonError(f"The {label} cannot be a symbolic link.")
    resolved_file = expanded_file.resolve(strict=True)
    resolved_directory = directory.expanduser().resolve(strict=True)
    if resolved_directory in resolved_file.parents or resolved_file == resolved_directory:
        raise ComparisonError(f"The {label} must be outside the candidate directory.")
    return resolved_file


def _ensure_output_does_not_replace_input(output: Path, input_file: Path) -> None:
    output_resolved = output.expanduser().resolve(strict=False)
    input_resolved = input_file.expanduser().resolve(strict=True)
    if output_resolved == input_resolved:
        raise ComparisonError("The report destination must not overwrite the baseline manifest.")


def _print_comparison_summary(result: ComparisonResult, report_path: Path) -> None:
    summary = result.summary
    print("ThreatDiff comparison completed.")
    print(
        "Files: "
        f"{summary.total} total | "
        f"{summary.unchanged} unchanged | "
        f"{summary.added} added | "
        f"{summary.modified} modified | "
        f"{summary.removed} removed"
    )
    print(f"JSON report: {report_path}")
    print("Note: differences are observations, not automatic malware verdicts.")


def _print_package_summary(
    inspection: PackageInspection,
    report_path: Path,
) -> None:
    print("ThreatDiff package inspection completed.")
    print(
        f"Entries: {len(inspection.entries)} total | "
        f"{inspection.file_count} files | "
        f"{inspection.directory_count} directories"
    )
    print(
        "Payload: "
        f"{inspection.total_uncompressed_size_bytes} bytes uncompressed | "
        f"{inspection.total_compressed_size_bytes} bytes compressed"
    )
    print(f"JSON report: {report_path}")
    print("Note: nothing was extracted or executed; archive contents were treated as data.")


def _print_static_analysis_summary(
    result: StaticAnalysisResult,
    report_path: Path,
) -> None:
    analyzed_files = sum(change.status != "removed" for change in result.changes)
    analyzed_files -= len(result.skipped_files)
    severity_counts = {
        severity: sum(finding.severity == severity for finding in result.findings)
        for severity in ("low", "medium", "high")
    }
    print("ThreatDiff static analysis completed.")
    print(
        f"Changed files: {len(result.changes)} | "
        f"Analyzed files: {analyzed_files} | "
        f"Skipped files: {len(result.skipped_files)}"
    )
    print(
        f"Anomalies: {len(result.findings)} | "
        f"High: {severity_counts['high']} | "
        f"Medium: {severity_counts['medium']} | "
        f"Low: {severity_counts['low']}"
    )
    print(f"JSON report: {report_path}")
    print("Threat assessment: not determined; findings require human investigation.")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "baseline" and args.baseline_command == "create":
            _ensure_output_is_outside_inputs(args.output, [args.source])
            manifest = create_manifest(
                args.source,
                name=args.name,
                version=args.version,
                vendor=args.vendor,
                source=args.origin,
            )
            manifest_path = write_manifest(manifest, args.output)
            print("ThreatDiff baseline manifest created.")
            print(f"Files: {manifest.total_files}")
            print(f"Manifest: {manifest_path}")
            print("Note: operator-provided origin metadata is not independently verified.")
            return 0

        if args.command == "baseline" and args.baseline_command == "validate":
            manifest = load_manifest(args.manifest)
            print("ThreatDiff baseline manifest is structurally valid.")
            print(f"Schema: {manifest.manifest_schema_version}")
            print(f"Files: {manifest.total_files}")
            print("Note: structural validation does not authenticate the manifest's origin.")
            return 0

        if args.command == "package" and args.package_command == "inspect":
            archive_path = args.archive.expanduser()
            if archive_path.is_symlink():
                raise PackageInspectionError("ZIP archive roots cannot be symbolic links.")
            if args.output.expanduser().resolve(strict=False) == archive_path.resolve(strict=False):
                raise PackageInspectionError(
                    "The report destination must not overwrite the ZIP archive."
                )

            inspection = inspect_zip_archive(
                archive_path,
                max_entries=args.max_entries,
                max_uncompressed_size=args.max_uncompressed_size,
            )
            report_path = write_package_report(inspection, args.output)
            _print_package_summary(inspection, report_path)
            return 0

        if args.command == "analyze":
            _ensure_output_is_outside_inputs(
                args.output,
                [args.baseline, args.candidate],
            )
            result = analyze_directory_changes(
                args.baseline,
                args.candidate,
                max_file_size_bytes=args.max_file_size_bytes,
            )
            report_path = write_static_analysis_report(result, args.output)
            _print_static_analysis_summary(result, report_path)
            return 0

        if args.command == "compare":
            if args.baseline is not None:
                _ensure_output_is_outside_inputs(
                    args.output,
                    [args.baseline, args.candidate],
                )
                result = compare_directories(args.baseline, args.candidate)
            else:
                manifest_path = _ensure_file_is_outside_directory(
                    args.baseline_manifest,
                    args.candidate,
                    label="baseline manifest",
                )
                _ensure_output_is_outside_inputs(args.output, [args.candidate])
                _ensure_output_does_not_replace_input(args.output, manifest_path)

                manifest = load_manifest(manifest_path)
                candidate_inventory = build_inventory(args.candidate)
                baseline_inventory = {
                    record.path: record for record in manifest.files
                }
                result = compare_inventories(
                    baseline_inventory,
                    candidate_inventory,
                    baseline_name=manifest.metadata.name or manifest_path.stem,
                    candidate_name=args.candidate.expanduser().resolve(strict=True).name,
                )

            report_path = write_json_report(result, args.output)
            _print_comparison_summary(result, report_path)
            return 0

        parser.error("Unsupported command.")
    except ThreatDiffError as exc:
        print(f"ThreatDiff error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ThreatDiff error: {exc}", file=sys.stderr)
        return 2

    return 2
