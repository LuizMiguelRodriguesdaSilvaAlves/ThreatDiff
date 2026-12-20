import hashlib

import pytest

from threatdiff.exceptions import HashingError
from threatdiff.hashing import calculate_sha256


def test_calculate_sha256_matches_known_digest(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"hello world")

    assert calculate_sha256(file_path) == hashlib.sha256(b"hello world").hexdigest()


def test_calculate_sha256_supports_small_chunks(tmp_path):
    file_path = tmp_path / "sample.bin"
    content = b"abcdef" * 100
    file_path.write_bytes(content)

    assert calculate_sha256(file_path, chunk_size=7) == hashlib.sha256(content).hexdigest()


def test_calculate_sha256_rejects_zero_chunk_size(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("content", encoding="utf-8")

    with pytest.raises(ValueError):
        calculate_sha256(file_path, chunk_size=0)


def test_calculate_sha256_rejects_missing_file(tmp_path):
    with pytest.raises(HashingError):
        calculate_sha256(tmp_path / "missing.txt")
