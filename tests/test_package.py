import hashlib
import json
import stat
import struct
import zipfile

import pytest

from threatdiff.exceptions import PackageInspectionError
from threatdiff.package_report import package_inspection_to_dict, write_package_report
from threatdiff.zip_inventory import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_UNCOMPRESSED_SIZE,
    inspect_zip_archive,
)


def _make_archive(path, members=None):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in members or []:
            archive.writestr(name, content)
    return path


def test_inspect_zip_hashes_files_and_lists_directories_without_extracting(tmp_path):
    archive_path = _make_archive(
        tmp_path / "release.zip",
        [
            ("README.txt", b"release notes"),
            ("bin/app.dat", b"binary-content"),
            ("empty/", b""),
        ],
    )

    result = inspect_zip_archive(archive_path)

    assert result.archive_name == "release.zip"
    assert result.file_count == 2
    assert result.directory_count == 1
    assert result.total_uncompressed_size_bytes == len(b"release notes") + len(b"binary-content")
    assert [entry.path for entry in result.entries] == ["README.txt", "bin/app.dat", "empty"]
    app = next(entry for entry in result.entries if entry.path == "bin/app.dat")
    assert app.sha256 == hashlib.sha256(b"binary-content").hexdigest()
    assert app.size_bytes == len(b"binary-content")
    assert app.compression == "deflate"


def test_inspection_does_not_execute_archive_content(tmp_path):
    marker = tmp_path / "executed.txt"
    code = f"from pathlib import Path; Path({str(marker)!r}).write_text('executed')"
    archive_path = _make_archive(tmp_path / "payload.zip", [("payload.py", code)])

    inspect_zip_archive(archive_path)

    assert not marker.exists()


@pytest.mark.parametrize(
    "member_name",
    [
        "../outside.txt",
        "/absolute.txt",
        "C:/outside.txt",
        "folder/../../outside.txt",
        r"folder\outside.txt",
        "folder//file.txt",
        "./file.txt",
    ],
)
def test_inspect_zip_rejects_unsafe_paths(tmp_path, member_name):
    archive_path = tmp_path / "unsafe.zip"

    if "\\" in member_name:
        # zipfile normalizes backslashes when writing on Windows. Build a valid
        # archive first, then change the same-length filename bytes in both
        # ZIP headers so the test exercises the actual untrusted raw name.
        normalized_name = member_name.replace("\\", "/")
        _make_archive(archive_path, [(normalized_name, b"data")])
        raw_archive = archive_path.read_bytes()
        safe_bytes = normalized_name.encode("utf-8")
        unsafe_bytes = member_name.encode("utf-8")
        assert len(safe_bytes) == len(unsafe_bytes)
        assert raw_archive.count(safe_bytes) == 2
        archive_path.write_bytes(raw_archive.replace(safe_bytes, unsafe_bytes))
    else:
        _make_archive(archive_path, [(member_name, b"data")])

    with pytest.raises(PackageInspectionError, match="Unsafe|normalized"):
        inspect_zip_archive(archive_path)


def test_inspect_zip_rejects_duplicate_entries(tmp_path):
    archive_path = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("same.txt", b"first")
        archive.writestr("same.txt", b"second")

    with pytest.raises(PackageInspectionError, match="Duplicate"):
        inspect_zip_archive(archive_path)


def test_inspect_zip_rejects_file_directory_conflicts(tmp_path):
    archive_path = _make_archive(
        tmp_path / "conflict.zip",
        [("node", b"file"), ("node/child.txt", b"child")],
    )

    with pytest.raises(PackageInspectionError, match="conflict"):
        inspect_zip_archive(archive_path)


def test_inspect_zip_rejects_symbolic_link_entries(tmp_path):
    archive_path = tmp_path / "symlink.zip"
    link = zipfile.ZipInfo("link")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(link, "target.txt")

    with pytest.raises(PackageInspectionError, match="Symbolic-link"):
        inspect_zip_archive(archive_path)


def test_inspect_zip_enforces_entry_count_including_directories(tmp_path):
    archive_path = _make_archive(
        tmp_path / "many.zip",
        [("folder/", b""), ("folder/a.txt", b"a")],
    )

    with pytest.raises(PackageInspectionError, match="entry count"):
        inspect_zip_archive(archive_path, max_entries=1)


def test_inspect_zip_enforces_uncompressed_size_before_reading(tmp_path):
    archive_path = _make_archive(
        tmp_path / "compressed.zip",
        [("repetitive.bin", b"A" * (2 * 1024 * 1024))],
    )

    with pytest.raises(PackageInspectionError, match="Declared uncompressed size"):
        inspect_zip_archive(archive_path, max_uncompressed_size=1024)


def test_inspect_zip_accepts_empty_archive_and_zero_limits(tmp_path):
    archive_path = _make_archive(tmp_path / "empty.zip")

    result = inspect_zip_archive(
        archive_path,
        max_entries=0,
        max_uncompressed_size=0,
    )

    assert result.entries == ()
    assert result.max_entries == 0
    assert result.max_uncompressed_size_bytes == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_entries": -1},
        {"max_entries": True},
        {"max_uncompressed_size": -1},
        {"max_uncompressed_size": False},
    ],
)
def test_inspect_zip_rejects_invalid_limits(tmp_path, kwargs):
    archive_path = _make_archive(tmp_path / "empty.zip")

    with pytest.raises(ValueError, match="non-negative integer"):
        inspect_zip_archive(archive_path, **kwargs)


def test_inspect_zip_rejects_malformed_archive(tmp_path):
    archive_path = tmp_path / "broken.zip"
    archive_path.write_bytes(b"this is not a ZIP archive")

    with pytest.raises(PackageInspectionError, match="Unable to inspect"):
        inspect_zip_archive(archive_path)


def test_inspect_zip_detects_crc_corruption(tmp_path):
    archive_path = _make_archive(tmp_path / "corrupt.zip", [("data.bin", b"payload-data")])
    with zipfile.ZipFile(archive_path) as archive:
        info = archive.getinfo("data.bin")
        header_offset = info.header_offset

    with archive_path.open("r+b") as handle:
        handle.seek(header_offset)
        local_header = handle.read(30)
        filename_length, extra_length = struct.unpack("<HH", local_header[26:30])
        data_offset = header_offset + 30 + filename_length + extra_length
        handle.seek(data_offset)
        original = handle.read(1)
        handle.seek(data_offset)
        handle.write(bytes([original[0] ^ 0xFF]))

    with pytest.raises(PackageInspectionError, match="Unable to read ZIP entry"):
        inspect_zip_archive(archive_path)


def test_package_report_contains_limits_summary_and_hashes(tmp_path):
    archive_path = _make_archive(tmp_path / "app.zip", [("app.txt", b"application")])
    inspection = inspect_zip_archive(
        archive_path,
        max_entries=25,
        max_uncompressed_size=4096,
    )

    payload = package_inspection_to_dict(inspection)

    assert payload["tool"] == "ThreatDiff"
    assert payload["package_report_schema_version"] == "1.0"
    assert payload["complete"] is True
    assert payload["limits"] == {
        "max_entries": 25,
        "max_uncompressed_size_bytes": 4096,
    }
    assert payload["summary"]["files"] == 1
    assert payload["entries"][0]["sha256"] is not None

    output = write_package_report(inspection, tmp_path / "reports" / "package.json")
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved["tool"] == payload["tool"]
    assert saved["entries"] == payload["entries"]
    assert saved["summary"] == payload["summary"]


def test_inspect_zip_reports_default_limits(tmp_path):
    archive_path = _make_archive(tmp_path / "defaults.zip", [])

    result = inspect_zip_archive(archive_path)

    assert result.max_entries == DEFAULT_MAX_ENTRIES
    assert result.max_uncompressed_size_bytes == DEFAULT_MAX_UNCOMPRESSED_SIZE
