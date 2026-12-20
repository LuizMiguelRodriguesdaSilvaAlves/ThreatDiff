"""Command-line interface for ThreatDiff."""

import argparse
import sys
from pathlib import Path
from typing import Sequence

from threatdiff import __version__
from threatdiff.comparator import compare_directories
from threatdiff.exceptions import ComparisonError, ThreatDiffError
from threatdiff.report import write_json_report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatdiff",
        description="Compare two software directory versions using SHA-256.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    compare_parser = subparsers.add_parser(
        "compare",
        help="compare a baseline directory with a candidate directory",
    )
    compare_parser.add_argument(
        "--baseline",
        required=True,
        type=Path,
        help="directory containing the known baseline version",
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


def _ensure_report_is_outside_inputs(
    output: Path,
    baseline: Path,
    candidate: Path,
) -> None:
    """Prevent the generated report from becoming input to a later comparison."""
    output_resolved = output.expanduser().resolve(strict=False)
    for source in (
        baseline.expanduser().resolve(strict=True),
        candidate.expanduser().resolve(strict=True),
    ):
        if output_resolved == source or source in output_resolved.parents:
            raise ComparisonError(
                "The report destination must be outside the baseline and candidate directories."
            )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "compare":
            _ensure_report_is_outside_inputs(
                args.output,
                args.baseline,
                args.candidate,
            )
            result = compare_directories(args.baseline, args.candidate)
            report_path = write_json_report(result, args.output)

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
            return 0

        parser.error("Unsupported command.")
    except ThreatDiffError as exc:
        print(f"ThreatDiff error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ThreatDiff error: {exc}", file=sys.stderr)
        return 2

    return 2
