import json
import zipfile

from threatdiff.cli import main


def _write_archive(path, members):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in members:
            archive.writestr(name, content)
    return path


def test_cli_package_inspect_writes_report_without_extracting(tmp_path, capsys):
    archive = _write_archive(
        tmp_path / "release.zip",
        [("README.md", b"notes"), ("bin/app.bin", b"application"), ("docs/", b"")],
    )
    output = tmp_path / "reports" / "package.json"

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(output),
    ])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "package inspection completed" in captured.out.lower()
    assert "nothing was extracted or executed" in captured.out.lower()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["archive"]["name"] == "release.zip"
    assert report["summary"]["entries"] == 3
    assert report["summary"]["files"] == 2
    assert report["summary"]["directories"] == 1
    assert report["summary"]["total_uncompressed_size_bytes"] == len(b"notes") + len(b"application")
    assert report["summary"]["total_compressed_size_bytes"] >= 0


def test_cli_package_inspect_accepts_configurable_entry_limit(tmp_path, capsys):
    archive = _write_archive(tmp_path / "small.zip", [("a.txt", b"a"), ("b.txt", b"b")])

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(tmp_path / "report.json"),
        "--max-entries", "1",
    ])

    assert exit_code == 2
    assert "entry count" in capsys.readouterr().err


def test_cli_package_inspect_accepts_configurable_uncompressed_limit(tmp_path, capsys):
    archive = _write_archive(tmp_path / "small.zip", [("a.txt", b"content")])

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(tmp_path / "report.json"),
        "--max-uncompressed-size", "1",
    ])

    assert exit_code == 2
    assert "Declared uncompressed size" in capsys.readouterr().err


def test_cli_package_inspect_rejects_unsafe_paths(tmp_path, capsys):
    archive = _write_archive(tmp_path / "unsafe.zip", [("../outside.txt", b"data")])

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(tmp_path / "report.json"),
    ])

    assert exit_code == 2
    assert "Unsafe ZIP entry path" in capsys.readouterr().err


def test_cli_package_inspect_rejects_output_that_would_replace_archive(tmp_path, capsys):
    archive = _write_archive(tmp_path / "same.zip", [("a.txt", b"a")])

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(archive),
    ])

    assert exit_code == 2
    assert "must not overwrite the ZIP archive" in capsys.readouterr().err
    assert archive.exists()


def test_cli_package_inspect_reports_malformed_archive(tmp_path, capsys):
    archive = tmp_path / "broken.zip"
    archive.write_bytes(b"not a zip")

    exit_code = main([
        "package",
        "inspect",
        "--archive", str(archive),
        "--output", str(tmp_path / "report.json"),
    ])

    assert exit_code == 2
    assert "Unable to inspect" in capsys.readouterr().err
