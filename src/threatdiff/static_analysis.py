"""Deterministic static checks for newly introduced text-file indicators."""

import hashlib
import os
import re
import stat
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from threatdiff.comparator import compare_directories
from threatdiff.exceptions import StaticAnalysisError
from threatdiff.models import ComparisonResult

DEFAULT_MAX_TEXT_FILE_SIZE = 1_048_576

SUPPORTED_TEXT_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
        ".ps1", ".sh", ".bash", ".bat", ".cmd",
        ".php", ".rb", ".go", ".java", ".cs", ".c", ".h",
        ".cpp", ".hpp", ".yml", ".yaml", ".json", ".toml",
        ".ini", ".cfg", ".conf", ".txt",
    }
)

Severity = Literal["low", "medium", "high"]


@dataclass(frozen=True, slots=True)
class StaticRule:
    """One deterministic indicator rule."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    pattern: str
    extensions: frozenset[str]


@dataclass(frozen=True, slots=True)
class StaticChange:
    """An observed file change considered by the analysis."""

    path: str
    status: str
    baseline_sha256: str | None
    candidate_sha256: str | None
    classification: Literal["change"] = "change"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class StaticFinding:
    """A rule match newly present in the candidate version."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    path: str
    line_number: int
    evidence: str
    change_status: str
    classification: Literal["anomaly"] = "anomaly"
    threat_assessment: Literal["not_determined"] = "not_determined"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """A changed file intentionally excluded from text analysis."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class StaticAnalysisResult:
    """Complete deterministic analysis result for one directory comparison."""

    baseline_name: str
    candidate_name: str
    comparison: ComparisonResult
    changes: tuple[StaticChange, ...]
    findings: tuple[StaticFinding, ...]
    skipped_files: tuple[SkippedFile, ...]
    max_file_size_bytes: int
    rules: tuple[StaticRule, ...]
    complete: bool = True


DEFAULT_RULES = (
    StaticRule(
        rule_id="TD-EXEC-001",
        title="Execução dinâmica via eval()",
        severity="medium",
        description=(
            "Chamada a eval() encontrada em código alterado. "
            "Verifique a origem e a validação do conteúdo avaliado."
        ),
        pattern=r"\beval\s*\(",
        extensions=frozenset(
            {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb"}
        ),
    ),
    StaticRule(
        rule_id="TD-EXEC-002",
        title="Execução dinâmica via exec() em Python",
        severity="medium",
        description=(
            "Chamada ao builtin exec() encontrada em código Python alterado. "
            "Verifique a origem e a validação do conteúdo executado."
        ),
        pattern=r"\bexec\s*\(",
        extensions=frozenset({".py"}),
    ),
    StaticRule(
        rule_id="TD-SHELL-001",
        title="Subprocesso com shell habilitado",
        severity="medium",
        description=(
            "Uma chamada subprocess utiliza shell=True. Verifique se argumentos "
            "ou dados externos podem influenciar o comando executado."
        ),
        pattern=(
            r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)"
            r"\s*\(.*\bshell\s*=\s*True\b"
        ),
        extensions=frozenset({".py"}),
    ),
    StaticRule(
        rule_id="TD-POWERSHELL-001",
        title="Download remoto combinado com execução PowerShell",
        severity="high",
        description=(
            "A mesma linha combina DownloadString/DownloadFile com "
            "Invoke-Expression/IEX. Investigue a origem e o conteúdo remoto."
        ),
        pattern=(
            r"(?:DownloadString|DownloadFile)[^\r\n]*(?:Invoke-Expression|\bIEX\b)"
            r"|(?:Invoke-Expression|\bIEX\b)[^\r\n]*(?:DownloadString|DownloadFile)"
        ),
        extensions=frozenset({".ps1"}),
    ),
    StaticRule(
        rule_id="TD-SHELL-002",
        title="Download direcionado diretamente a um interpretador de shell",
        severity="high",
        description=(
            "Uma linha direciona a saída de curl/wget para sh/bash. "
            "Verifique a procedência do recurso e a necessidade desse padrão."
        ),
        pattern=r"\b(?:curl|wget)\b[^\r\n]*\|\s*(?:/bin/)?(?:ba)?sh\b",
        extensions=frozenset({".sh", ".bash"}),
    ),
)


def _validate_max_file_size(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("max_file_size_bytes must be a non-negative integer.")


def _file_signature(file_stat: os.stat_result) -> tuple[int, int, int, int]:
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
    )


def _read_selected_text(
    root: Path,
    relative_path: str,
    max_file_size_bytes: int,
    *,
    expected_sha256: str,
    expected_size_bytes: int,
) -> tuple[str | None, str | None]:
    """Read one UTF-8 regular file without following a final-component symlink."""
    pure_path = PurePosixPath(relative_path)
    if pure_path.is_absolute() or any(part in ("", ".", "..") for part in pure_path.parts):
        raise StaticAnalysisError(f"Unsafe relative path during static analysis: {relative_path!r}")

    file_path = root.joinpath(*pure_path.parts)
    try:
        if file_path.is_symlink():
            return None, "symbolic_link"

        initial_stat = file_path.stat(follow_symlinks=False)
        if not stat.S_ISREG(initial_stat.st_mode):
            return None, "not_a_regular_file"
        if initial_stat.st_size != expected_size_bytes:
            raise StaticAnalysisError(
                f"File size changed after comparison: {relative_path}"
            )
        if initial_stat.st_size > max_file_size_bytes:
            return None, "file_too_large"

        resolved = file_path.resolve(strict=True)
        if not resolved.is_relative_to(root):
            return None, "path_outside_root"

        descriptor_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        descriptor_flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(file_path, descriptor_flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened_stat = os.fstat(stream.fileno())
            if _file_signature(opened_stat) != _file_signature(initial_stat):
                raise StaticAnalysisError(
                    f"File changed before static analysis: {relative_path}"
                )
            content = stream.read(max_file_size_bytes + 1)
            final_descriptor_stat = os.fstat(stream.fileno())

        if _file_signature(final_descriptor_stat) != _file_signature(initial_stat):
            raise StaticAnalysisError(
                f"File changed during static analysis: {relative_path}"
            )
        final_path_stat = file_path.stat(follow_symlinks=False)
        if _file_signature(final_path_stat) != _file_signature(initial_stat):
            raise StaticAnalysisError(
                f"File changed during static analysis: {relative_path}"
            )

        if len(content) > max_file_size_bytes:
            return None, "file_too_large"
        if hashlib.sha256(content).hexdigest() != expected_sha256:
            raise StaticAnalysisError(
                f"File content no longer matches its comparison hash: {relative_path}"
            )
        if b"\x00" in content:
            return None, "binary_content"
        try:
            return content.decode("utf-8"), None
        except UnicodeDecodeError:
            return None, "not_utf8_text"
    except StaticAnalysisError:
        raise
    except OSError as exc:
        raise StaticAnalysisError(
            f"Unable to read changed file '{relative_path}': {exc}"
        ) from exc


def _line_signature(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip()).casefold()


def _rule_match(rule: StaticRule, line: str) -> re.Match[str] | None:
    return re.search(rule.pattern, line, flags=re.IGNORECASE)


def _new_findings_for_file(
    *,
    path: str,
    change_status: str,
    baseline_text: str,
    candidate_text: str,
    extension: str,
    rules: tuple[StaticRule, ...],
) -> list[StaticFinding]:
    baseline_counts: Counter[tuple[str, str]] = Counter()

    for line in baseline_text.splitlines():
        for rule in rules:
            if extension not in rule.extensions:
                continue
            if _rule_match(rule, line):
                baseline_counts[(rule.rule_id, _line_signature(line))] += 1

    findings: list[StaticFinding] = []
    for line_number, line in enumerate(candidate_text.splitlines(), start=1):
        for rule in rules:
            if extension not in rule.extensions:
                continue
            match = _rule_match(rule, line)
            if match is None:
                continue

            signature = (rule.rule_id, _line_signature(line))
            if baseline_counts[signature] > 0:
                baseline_counts[signature] -= 1
                continue

            excerpt = line.strip()
            if len(excerpt) > 240:
                excerpt = excerpt[:237] + "..."

            findings.append(
                StaticFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    description=rule.description,
                    path=path,
                    line_number=line_number,
                    evidence=excerpt,
                    change_status=change_status,
                )
            )

    return findings


def analyze_directory_changes(
    baseline: str | Path,
    candidate: str | Path,
    *,
    max_file_size_bytes: int = DEFAULT_MAX_TEXT_FILE_SIZE,
    rules: tuple[StaticRule, ...] = DEFAULT_RULES,
) -> StaticAnalysisResult:
    """Analyze newly added rule matches in changed, supported UTF-8 text files.

    A matching rule creates an anomaly finding, not a threat verdict. Existing
    matches present in the baseline are not reported again unless their count
    increases in the candidate version.
    """
    _validate_max_file_size(max_file_size_bytes)
    if not rules:
        raise ValueError("At least one static analysis rule is required.")

    comparison = compare_directories(baseline, candidate)
    baseline_root = Path(baseline).expanduser().resolve(strict=True)
    candidate_root = Path(candidate).expanduser().resolve(strict=True)

    changes = tuple(
        StaticChange(
            path=change.path,
            status=change.status,
            baseline_sha256=change.baseline_sha256,
            candidate_sha256=change.candidate_sha256,
        )
        for change in comparison.changes
    )
    findings: list[StaticFinding] = []
    skipped: list[SkippedFile] = []

    for change in comparison.changes:
        if change.status == "removed":
            continue

        extension = PurePosixPath(change.path).suffix.casefold()
        if extension not in SUPPORTED_TEXT_EXTENSIONS:
            skipped.append(SkippedFile(change.path, "unsupported_extension"))
            continue

        if change.candidate_sha256 is None or change.candidate_size_bytes is None:
            raise StaticAnalysisError(
                f"Candidate metadata is missing for changed file: {change.path}"
            )
        candidate_text, candidate_reason = _read_selected_text(
            candidate_root,
            change.path,
            max_file_size_bytes,
            expected_sha256=change.candidate_sha256,
            expected_size_bytes=change.candidate_size_bytes,
        )
        if candidate_reason is not None:
            skipped.append(SkippedFile(change.path, candidate_reason))
            continue
        assert candidate_text is not None

        baseline_text = ""
        if change.status == "modified":
            if change.baseline_sha256 is None or change.baseline_size_bytes is None:
                raise StaticAnalysisError(
                    f"Baseline metadata is missing for modified file: {change.path}"
                )
            baseline_text_value, baseline_reason = _read_selected_text(
                baseline_root,
                change.path,
                max_file_size_bytes,
                expected_sha256=change.baseline_sha256,
                expected_size_bytes=change.baseline_size_bytes,
            )
            if baseline_reason is not None:
                skipped.append(
                    SkippedFile(
                        change.path,
                        f"baseline_{baseline_reason}",
                    )
                )
                continue
            assert baseline_text_value is not None
            baseline_text = baseline_text_value

        findings.extend(
            _new_findings_for_file(
                path=change.path,
                change_status=change.status,
                baseline_text=baseline_text,
                candidate_text=candidate_text,
                extension=extension,
                rules=rules,
            )
        )

    return StaticAnalysisResult(
        baseline_name=comparison.baseline_name,
        candidate_name=comparison.candidate_name,
        comparison=comparison,
        changes=changes,
        findings=tuple(
            sorted(
                findings,
                key=lambda finding: (
                    finding.path,
                    finding.line_number,
                    finding.rule_id,
                ),
            )
        ),
        skipped_files=tuple(sorted(skipped, key=lambda item: item.path)),
        max_file_size_bytes=max_file_size_bytes,
        rules=rules,
    )
