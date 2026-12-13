import hashlib

import pytest

from threatdiff.comparator import compare_directories
from threatdiff.exceptions import ComparisonError


def test_compare_directories_classifies_all_file_states(tmp_path):
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()

    (baseline / "same.txt").write_text("same", encoding="utf-8")
    (candidate / "same.txt").write_text("same", encoding="utf-8")

    (baseline / "changed.txt").write_text("old", encoding="utf-8")
    (candidate / "changed.txt").write_text("new", encoding="utf-8")

    (baseline / "removed.txt").write_text("gone", encoding="utf-8")
    (candidate / "added.txt").write_text("new file", encoding="utf-8")

    result = compare_directories(baseline, candidate)

    assert result.summary.to_dict() == {
        "added": 1,
        "removed": 1,
        "modified": 1,
        "unchanged": 1,
    }

    changes = {change.path: change for change in result.changes}
    assert changes["added.txt"].status == "added"
    assert changes["removed.txt"].status == "removed"
    assert changes["changed.txt"].status == "modified"
    assert "same.txt" not in changes

    assert changes["changed.txt"].baseline_sha256 == hashlib.sha256(b"old").hexdigest()
    assert changes["changed.txt"].candidate_sha256 == hashlib.sha256(b"new").hexdigest()


def test_compare_directories_rejects_same_root(tmp_path):
    root = tmp_path / "same"
    root.mkdir()

    with pytest.raises(ComparisonError):
        compare_directories(root, root)


def test_compare_directories_rejects_nested_roots(tmp_path):
    baseline = tmp_path / "baseline"
    candidate = baseline / "candidate"
    candidate.mkdir(parents=True)

    with pytest.raises(ComparisonError):
        compare_directories(baseline, candidate)
