from threatdiff.comparator import compare_inventories
from threatdiff.inventory import build_inventory
from threatdiff.manifest import create_manifest


def test_compare_manifest_inventory_with_candidate_inventory(tmp_path):
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()

    (baseline / "same.txt").write_text("same", encoding="utf-8")
    (baseline / "changed.txt").write_text("old", encoding="utf-8")
    (baseline / "removed.txt").write_text("removed", encoding="utf-8")

    (candidate / "same.txt").write_text("same", encoding="utf-8")
    (candidate / "changed.txt").write_text("new", encoding="utf-8")
    (candidate / "added.txt").write_text("added", encoding="utf-8")

    manifest = create_manifest(baseline, name="Reference build")
    baseline_inventory = {record.path: record for record in manifest.files}
    candidate_inventory = build_inventory(candidate)

    result = compare_inventories(
        baseline_inventory,
        candidate_inventory,
        baseline_name=manifest.metadata.name or "baseline",
        candidate_name=candidate.name,
    )

    assert result.baseline_name == "Reference build"
    assert result.candidate_name == "candidate"
    assert result.summary.to_dict() == {
        "added": 1,
        "removed": 1,
        "modified": 1,
        "unchanged": 1,
    }
    assert {change.path: change.status for change in result.changes} == {
        "added.txt": "added",
        "changed.txt": "modified",
        "removed.txt": "removed",
    }


def test_compare_inventories_rejects_same_digest_with_different_sizes():
    import pytest

    from threatdiff.exceptions import ComparisonError
    from threatdiff.models import FileRecord

    digest = "a" * 64
    baseline = {
        "sample.bin": FileRecord(
            path="sample.bin",
            sha256=digest,
            size_bytes=10,
        )
    }
    candidate = {
        "sample.bin": FileRecord(
            path="sample.bin",
            sha256=digest,
            size_bytes=11,
        )
    }

    with pytest.raises(ComparisonError, match="same SHA-256 but different sizes"):
        compare_inventories(
            baseline,
            candidate,
            baseline_name="baseline",
            candidate_name="candidate",
        )
