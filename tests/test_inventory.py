import pytest

from threatdiff.exceptions import InventoryError
from threatdiff.inventory import build_inventory


def test_build_inventory_recurses_and_uses_posix_paths(tmp_path):
    root = tmp_path / "release"
    nested = root / "bin" / "plugins"
    nested.mkdir(parents=True)
    (root / "README.txt").write_text("release", encoding="utf-8")
    (nested / "plugin.dat").write_bytes(b"plugin")

    inventory = build_inventory(root)

    assert list(inventory) == ["README.txt", "bin/plugins/plugin.dat"]
    assert inventory["README.txt"].size_bytes == len(b"release")
    assert len(inventory["README.txt"].sha256) == 64


def test_build_inventory_rejects_missing_directory(tmp_path):
    with pytest.raises(InventoryError):
        build_inventory(tmp_path / "missing")


def test_build_inventory_rejects_file_as_root(tmp_path):
    file_path = tmp_path / "file.txt"
    file_path.write_text("not a directory", encoding="utf-8")

    with pytest.raises(InventoryError):
        build_inventory(file_path)


def test_build_inventory_skips_symbolic_links(tmp_path):
    root = tmp_path / "release"
    root.mkdir()
    target = root / "target.txt"
    target.write_text("target", encoding="utf-8")

    link = root / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available in this environment.")

    inventory = build_inventory(root)

    assert "target.txt" in inventory
    assert "link.txt" not in inventory
