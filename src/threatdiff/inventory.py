"""Directory inventory utilities."""

import os
import stat
from pathlib import Path

from threatdiff.exceptions import InventoryError
from threatdiff.hashing import calculate_sha256
from threatdiff.models import FileRecord


def build_inventory(directory: str | Path) -> dict[str, FileRecord]:
    """Build a SHA-256 inventory of regular files below directory.

    Relative paths use POSIX separators for consistent report output across
    operating systems. Symbolic links are deliberately skipped; traversal
    does not follow symlinked directories.

    An inventory is all-or-nothing: traversal or hashing errors raise an
    exception instead of returning a partial result.
    """
    root = Path(directory).expanduser()

    if root.is_symlink():
        raise InventoryError(f"Symbolic-link roots are not supported: {root}")
    if not root.exists():
        raise InventoryError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise InventoryError(f"Path is not a directory: {root}")

    try:
        root = root.resolve(strict=True)
    except OSError as exc:
        raise InventoryError(f"Unable to resolve directory '{root}': {exc}") from exc

    inventory: dict[str, FileRecord] = {}

    def raise_walk_error(error: OSError) -> None:
        raise InventoryError(f"Unable to inventory directory: {error}") from error

    try:
        for current_root, directory_names, file_names in os.walk(
            root,
            topdown=True,
            followlinks=False,
            onerror=raise_walk_error,
        ):
            current_path = Path(current_root)
            directory_names[:] = [
                name
                for name in directory_names
                if not (current_path / name).is_symlink()
            ]

            for file_name in file_names:
                file_path = current_path / file_name

                try:
                    if file_path.is_symlink():
                        continue

                    file_stat = file_path.stat(follow_symlinks=False)
                    if not stat.S_ISREG(file_stat.st_mode):
                        continue

                    relative_path = file_path.relative_to(root).as_posix()
                    digest = calculate_sha256(file_path)
                    verified_stat = file_path.stat(follow_symlinks=False)

                    initial_signature = (
                        file_stat.st_size,
                        file_stat.st_mtime_ns,
                        file_stat.st_ino,
                    )
                    verified_signature = (
                        verified_stat.st_size,
                        verified_stat.st_mtime_ns,
                        verified_stat.st_ino,
                    )
                    if initial_signature != verified_signature:
                        raise InventoryError(
                            f"File changed during inventory: {file_path}"
                        )

                    inventory[relative_path] = FileRecord(
                        path=relative_path,
                        sha256=digest,
                        size_bytes=verified_stat.st_size,
                    )
                except InventoryError:
                    raise
                except OSError as exc:
                    raise InventoryError(
                        f"Unable to inventory file '{file_path}': {exc}"
                    ) from exc
    except InventoryError:
        raise
    except OSError as exc:
        raise InventoryError(f"Unable to inventory '{root}': {exc}") from exc

    return dict(sorted(inventory.items()))
