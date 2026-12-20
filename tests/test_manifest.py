import json
import os

import pytest

from threatdiff.exceptions import ManifestError
from threatdiff.manifest import create_manifest, write_manifest
from threatdiff.manifest_loader import load_manifest


def _write_valid_manifest(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "b.txt").write_text("second", encoding="utf-8")
    (source / "nested").mkdir()
    (source / "nested" / "a.txt").write_text("first", encoding="utf-8")

    manifest = create_manifest(
        source,
        name="Example App",
        version="1.2.3",
        vendor="Example Vendor",
        source="Operator supplied release archive",
    )
    destination = tmp_path / "baseline.json"
    write_manifest(manifest, destination)
    return destination


def test_create_manifest_records_sorted_file_inventory_and_metadata(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "z.txt").write_text("z", encoding="utf-8")
    (source / "a.txt").write_text("a", encoding="utf-8")

    manifest = create_manifest(source, name="Example", version="2.0")

    assert manifest.manifest_schema_version == "1.0"
    assert manifest.algorithm == "sha256"
    assert manifest.total_files == 2
    assert [record.path for record in manifest.files] == ["a.txt", "z.txt"]
    assert manifest.metadata.name == "Example"
    assert manifest.metadata.version == "2.0"
    assert manifest.metadata.vendor is None
    assert manifest.metadata.source is None
    assert manifest.generated_at.endswith("Z")


def test_create_manifest_supports_empty_directory(tmp_path):
    source = tmp_path / "empty"
    source.mkdir()

    manifest = create_manifest(source)

    assert manifest.total_files == 0
    assert manifest.files == ()


def test_create_manifest_rejects_blank_operator_metadata(tmp_path):
    source = tmp_path / "source"
    source.mkdir()

    with pytest.raises(ManifestError):
        create_manifest(source, name="   ")


def test_create_manifest_rejects_nonportable_paths(tmp_path):
    if os.name == "nt":
        pytest.skip("Windows does not allow creating this filename.")

    source = tmp_path / "source"
    source.mkdir()
    (source / "stream:name.txt").write_text("content", encoding="utf-8")

    with pytest.raises(ManifestError, match="represented portably"):
        create_manifest(source)


def test_manifest_round_trip_preserves_inventory_and_metadata(tmp_path):
    destination = _write_valid_manifest(tmp_path)

    manifest = load_manifest(destination)

    assert manifest.total_files == 2
    assert [record.path for record in manifest.files] == ["b.txt", "nested/a.txt"]
    assert manifest.metadata.name == "Example App"
    assert manifest.metadata.version == "1.2.3"
    assert manifest.metadata.vendor == "Example Vendor"
    assert manifest.metadata.source == "Operator supplied release archive"


def test_load_manifest_rejects_malformed_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(ManifestError, match="valid JSON"):
        load_manifest(path)


def test_load_manifest_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"tool":"ThreatDiff","tool":"Other"}', encoding="utf-8")

    with pytest.raises(ManifestError, match="Duplicate JSON object key"):
        load_manifest(path)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda data: data.update({"tool": "Other"}), "not generated for ThreatDiff"),
        (lambda data: data.update({"manifest_schema_version": "99.0"}), "Unsupported manifest schema"),
        (lambda data: data["inventory"].update({"algorithm": "md5"}), "Unsupported inventory algorithm"),
        (lambda data: data["inventory"].update({"total_files": True}), "non-negative integer"),
        (lambda data: data["inventory"].update({"total_files": 99}), "does not match"),
        (lambda data: data["metadata"].update({"unexpected": "value"}), "unsupported fields"),
        (lambda data: data.update({"unexpected": "value"}), "unsupported fields"),
        (lambda data: data.update({"generated_at": "not-a-date"}), "ISO 8601"),
        (lambda data: data.update({"generated_at": "2026-12-20T12:00:00+01:00"}), "UTC timezone"),
    ],
)
def test_load_manifest_rejects_invalid_manifest_fields(tmp_path, mutate, message):
    destination = _write_valid_manifest(tmp_path)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    mutate(payload)
    destination.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ManifestError, match=message):
        load_manifest(destination)


@pytest.mark.parametrize(
    ("path_value", "message"),
    [
        ("../outside.txt", "unsafe"),
        ("/absolute/file.txt", "Unsafe"),
        ("nested\\\\file.txt", "Unsafe"),
        ("nested//file.txt", "normalized"),
        ("C:/outside.txt", "drive or stream"),
        ("nested/./file.txt", "normalized or is unsafe"),
    ],
)
def test_load_manifest_rejects_unsafe_file_paths(tmp_path, path_value, message):
    destination = _write_valid_manifest(tmp_path)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    payload["inventory"]["files"][0]["path"] = path_value
    destination.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ManifestError, match=message):
        load_manifest(destination)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("sha256", "not-a-hash", "invalid SHA-256"),
        ("size_bytes", -1, "invalid size_bytes"),
        ("size_bytes", True, "invalid size_bytes"),
    ],
)
def test_load_manifest_rejects_invalid_file_records(tmp_path, field, value, message):
    destination = _write_valid_manifest(tmp_path)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    payload["inventory"]["files"][0][field] = value
    destination.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ManifestError, match=message):
        load_manifest(destination)


def test_load_manifest_rejects_duplicate_file_paths(tmp_path):
    destination = _write_valid_manifest(tmp_path)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    payload["inventory"]["files"][1]["path"] = payload["inventory"]["files"][0]["path"]
    destination.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ManifestError, match="duplicate file paths"):
        load_manifest(destination)


def test_load_manifest_rejects_unsorted_file_records(tmp_path):
    destination = _write_valid_manifest(tmp_path)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    payload["inventory"]["files"].reverse()
    destination.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ManifestError, match="sorted by relative path"):
        load_manifest(destination)
