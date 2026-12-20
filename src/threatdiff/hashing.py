"""File hashing utilities."""

import hashlib
import os
import stat
from pathlib import Path

from threatdiff.exceptions import HashingError

DEFAULT_CHUNK_SIZE = 1024 * 1024


def calculate_sha256(
    file_path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Calculate a file's SHA-256 digest without loading it all into memory.

    Symbolic links and non-regular files are rejected. Basic file metadata is
    checked before and after reading so a file changing during hashing does
    not silently produce a trusted-looking digest.
    """
    path = Path(file_path)

    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    try:
        if path.is_symlink():
            raise HashingError(f"Symbolic links are not hashed: {path}")

        before = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise HashingError(f"Not a regular file: {path}")

        digest = hashlib.sha256()
        with path.open("rb") as file_handle:
            opened = os.fstat(file_handle.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise HashingError(f"Not a regular file: {path}")

            before_signature = (before.st_size, before.st_mtime_ns, before.st_ino)
            opened_signature = (opened.st_size, opened.st_mtime_ns, opened.st_ino)
            if before_signature != opened_signature:
                raise HashingError(f"File changed before hashing began: {path}")

            while chunk := file_handle.read(chunk_size):
                digest.update(chunk)

            after = os.fstat(file_handle.fileno())

        after_signature = (after.st_size, after.st_mtime_ns, after.st_ino)
        if opened_signature != after_signature:
            raise HashingError(f"File changed while being hashed: {path}")

        return digest.hexdigest()
    except HashingError:
        raise
    except OSError as exc:
        raise HashingError(f"Unable to hash '{path}': {exc}") from exc
