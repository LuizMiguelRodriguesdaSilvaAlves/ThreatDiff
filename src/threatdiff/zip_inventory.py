"""Safe, read-only inspection of ZIP package contents."""

import hashlib
import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from threatdiff.exceptions import PackageInspectionError

DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_MAX_UNCOMPRESSED_SIZE = 1_073_741_824
DEFAULT_CHUNK_SIZE = 1024 * 1024

_COMPRESSION_METHODS = {
    zipfile.ZIP_STORED: "stored",
    zipfile.ZIP_DEFLATED: "deflate",
    zipfile.ZIP_BZIP2: "bzip2",
    zipfile.ZIP_LZMA: "lzma",
}
if hasattr(zipfile, "ZIP_ZSTANDARD"):
    _COMPRESSION_METHODS[zipfile.ZIP_ZSTANDARD] = "zstandard"


@dataclass(frozen=True, slots=True)
class PackageEntry:
    """One validated ZIP member; directories have no content hash."""

    path: str
    kind: Literal["file", "directory"]
    size_bytes: int
    compressed_size_bytes: int
    compression: str | None
    sha256: str | None


@dataclass(frozen=True, slots=True)
class PackageInspection:
    """Complete result of inspecting one ZIP archive without extracting it."""

    archive_name: str
    archive_size_bytes: int
    max_entries: int
    max_uncompressed_size_bytes: int
    entries: tuple[PackageEntry, ...]
    total_uncompressed_size_bytes: int
    total_compressed_size_bytes: int

    @property
    def file_count(self) -> int:
        return sum(entry.kind == "file" for entry in self.entries)

    @property
    def directory_count(self) -> int:
        return sum(entry.kind == "directory" for entry in self.entries)


def _validate_limit(value: int, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer.")


def _file_signature(file_stat: os.stat_result) -> tuple[int, int, int, int]:
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
    )


def _validate_member_path(raw_path: str, is_directory: bool) -> str:
    """Return a portable relative path or reject extraction-dangerous names."""
    if not isinstance(raw_path, str) or not raw_path:
        raise PackageInspectionError("ZIP entries must have non-empty paths.")
    if "\x00" in raw_path or "\\" in raw_path:
        raise PackageInspectionError(f"Unsafe ZIP entry path: {raw_path!r}")

    path = raw_path[:-1] if is_directory and raw_path.endswith("/") else raw_path
    if not path or path.startswith("/") or ":" in path:
        raise PackageInspectionError(f"Unsafe ZIP entry path: {raw_path!r}")

    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PackageInspectionError(f"Unsafe ZIP entry path: {raw_path!r}")

    normalized = PurePosixPath(path)
    if normalized.is_absolute() or normalized.as_posix() != path:
        raise PackageInspectionError(f"ZIP entry path is not normalized: {raw_path!r}")
    return path


def _validate_member_layout(
    path: str,
    kind: Literal["file", "directory"],
    known_paths: dict[str, str],
) -> None:
    if path in known_paths:
        raise PackageInspectionError(f"Duplicate ZIP entry path: {path!r}")

    for parent in PurePosixPath(path).parents:
        parent_path = parent.as_posix()
        if parent_path != "." and known_paths.get(parent_path) == "file":
            raise PackageInspectionError(
                f"ZIP file/directory path conflict involving {parent_path!r}."
            )

    if kind == "file":
        prefix = path + "/"
        conflict = next(
            (known for known in known_paths if known.startswith(prefix)),
            None,
        )
        if conflict is not None:
            raise PackageInspectionError(
                f"ZIP file/directory path conflict between {path!r} and {conflict!r}."
            )

    known_paths[path] = kind


def _entry_kind(info: zipfile.ZipInfo) -> Literal["file", "directory"]:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    unix_type = stat.S_IFMT(unix_mode)

    if unix_type == stat.S_IFLNK:
        raise PackageInspectionError(
            f"Symbolic-link entries are not supported: {info.filename!r}"
        )
    if unix_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise PackageInspectionError(
            f"Special filesystem entries are not supported: {info.filename!r}"
        )

    is_directory = info.is_dir() or unix_type == stat.S_IFDIR
    if is_directory and unix_type == stat.S_IFREG:
        raise PackageInspectionError(
            f"Inconsistent ZIP directory metadata: {info.filename!r}"
        )
    if not is_directory and unix_type == stat.S_IFDIR:
        raise PackageInspectionError(
            f"Inconsistent ZIP file metadata: {info.filename!r}"
        )
    return "directory" if is_directory else "file"


def inspect_zip_archive(
    archive_path: str | Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_uncompressed_size: int = DEFAULT_MAX_UNCOMPRESSED_SIZE,
) -> PackageInspection:
    """Inspect and hash regular ZIP members without writing archive contents.

    The entry limit counts files and directory records. The uncompressed-size
    limit covers regular-file payloads. Declared sizes are checked before
    decompression, and actual bytes read are checked again while streaming.
    """
    _validate_limit(max_entries, "max_entries")
    _validate_limit(max_uncompressed_size, "max_uncompressed_size")

    path = Path(archive_path).expanduser()
    try:
        if path.is_symlink():
            raise PackageInspectionError("ZIP archive roots cannot be symbolic links.")

        initial_stat = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(initial_stat.st_mode):
            raise PackageInspectionError(f"ZIP archive is not a regular file: {path}")

        with zipfile.ZipFile(path, mode="r") as archive:
            if archive.fp is None:
                raise PackageInspectionError("ZIP archive file handle is unavailable.")

            opened_stat = os.fstat(archive.fp.fileno())
            if _file_signature(opened_stat) != _file_signature(initial_stat):
                raise PackageInspectionError("ZIP archive changed before inspection began.")

            infos = archive.infolist()
            if len(infos) > max_entries:
                raise PackageInspectionError(
                    f"ZIP entry count ({len(infos)}) exceeds the configured limit "
                    f"({max_entries})."
                )

            known_paths: dict[str, str] = {}
            validated: list[tuple[zipfile.ZipInfo, str, Literal["file", "directory"]]] = []
            declared_uncompressed = 0
            declared_compressed = 0

            for info in infos:
                kind = _entry_kind(info)
                # On Windows, ZipInfo.filename may normalize backslashes to slashes.
                # Validate the original central-directory name before that normalization.
                member_path = _validate_member_path(info.orig_filename, kind == "directory")
                _validate_member_layout(member_path, kind, known_paths)

                if info.flag_bits & (0x1 | 0x40):
                    raise PackageInspectionError(
                        f"Encrypted ZIP entries are not supported: {member_path!r}"
                    )
                if info.file_size < 0 or info.compress_size < 0:
                    raise PackageInspectionError(
                        f"Invalid ZIP size metadata for entry {member_path!r}."
                    )
                if info.compress_type not in _COMPRESSION_METHODS:
                    raise PackageInspectionError(
                        f"Unsupported ZIP compression method {info.compress_type} "
                        f"for entry {member_path!r}."
                    )
                if kind == "directory" and info.file_size != 0:
                    raise PackageInspectionError(
                        f"ZIP directory entry contains data: {member_path!r}"
                    )

                if kind == "file":
                    declared_uncompressed += info.file_size
                    declared_compressed += info.compress_size
                validated.append((info, member_path, kind))

            if declared_uncompressed > max_uncompressed_size:
                raise PackageInspectionError(
                    "Declared uncompressed size exceeds the configured limit "
                    f"({declared_uncompressed} > {max_uncompressed_size} bytes)."
                )

            entries: list[PackageEntry] = []
            actual_uncompressed = 0

            for info, member_path, kind in validated:
                if kind == "directory":
                    entries.append(
                        PackageEntry(
                            path=member_path,
                            kind="directory",
                            size_bytes=0,
                            compressed_size_bytes=0,
                            compression=None,
                            sha256=None,
                        )
                    )
                    continue

                digest = hashlib.sha256()
                actual_entry_size = 0
                try:
                    with archive.open(info, mode="r") as member:
                        while True:
                            remaining_total = max_uncompressed_size - actual_uncompressed
                            remaining_entry = info.file_size - actual_entry_size
                            read_size = min(
                                DEFAULT_CHUNK_SIZE,
                                remaining_total + 1,
                                remaining_entry + 1,
                            )
                            chunk = member.read(read_size)
                            if not chunk:
                                break
                            actual_entry_size += len(chunk)
                            actual_uncompressed += len(chunk)
                            if actual_entry_size > info.file_size:
                                raise PackageInspectionError(
                                    f"ZIP entry exceeded its declared size: {member_path!r}"
                                )
                            if actual_uncompressed > max_uncompressed_size:
                                raise PackageInspectionError(
                                    "Actual uncompressed data exceeds the configured limit "
                                    f"({max_uncompressed_size} bytes)."
                                )
                            digest.update(chunk)
                except PackageInspectionError:
                    raise
                except Exception as exc:
                    raise PackageInspectionError(
                        f"Unable to read ZIP entry {member_path!r}: {exc}"
                    ) from exc

                if actual_entry_size != info.file_size:
                    raise PackageInspectionError(
                        f"ZIP entry size does not match its metadata: {member_path!r}"
                    )

                entries.append(
                    PackageEntry(
                        path=member_path,
                        kind="file",
                        size_bytes=actual_entry_size,
                        compressed_size_bytes=info.compress_size,
                        compression=_COMPRESSION_METHODS[info.compress_type],
                        sha256=digest.hexdigest(),
                    )
                )

            final_open_stat = os.fstat(archive.fp.fileno())
            if _file_signature(final_open_stat) != _file_signature(initial_stat):
                raise PackageInspectionError("ZIP archive changed during inspection.")

        final_path_stat = path.stat(follow_symlinks=False)
        if _file_signature(final_path_stat) != _file_signature(initial_stat):
            raise PackageInspectionError("ZIP archive changed during inspection.")

        return PackageInspection(
            archive_name=path.name,
            archive_size_bytes=initial_stat.st_size,
            max_entries=max_entries,
            max_uncompressed_size_bytes=max_uncompressed_size,
            entries=tuple(sorted(entries, key=lambda entry: entry.path)),
            total_uncompressed_size_bytes=actual_uncompressed,
            total_compressed_size_bytes=declared_compressed,
        )
    except PackageInspectionError:
        raise
    except Exception as exc:
        raise PackageInspectionError(f"Unable to inspect ZIP archive '{path}': {exc}") from exc
