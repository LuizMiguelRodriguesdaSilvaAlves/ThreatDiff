import json

from threatdiff.cli import main


def test_cli_compare_writes_json_report(tmp_path, capsys):
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()

    (baseline / "old.txt").write_text("old", encoding="utf-8")
    (candidate / "new.txt").write_text("new", encoding="utf-8")

    output = tmp_path / "reports" / "comparison.json"
    exit_code = main([
        "compare",
        "--baseline", str(baseline),
        "--candidate", str(candidate),
        "--output", str(output),
    ])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "comparison completed" in captured.out.lower()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["tool"] == "ThreatDiff"
    assert report["schema_version"] == "1.0"
    assert report["complete"] is True
    assert report["summary"]["added"] == 1
    assert report["summary"]["removed"] == 1


def test_cli_creates_validates_and_uses_baseline_manifest(tmp_path, capsys):
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()

    (baseline / "same.txt").write_text("same", encoding="utf-8")
    (baseline / "changed.txt").write_text("old", encoding="utf-8")
    (candidate / "same.txt").write_text("same", encoding="utf-8")
    (candidate / "changed.txt").write_text("new", encoding="utf-8")
    (candidate / "added.txt").write_text("new file", encoding="utf-8")

    manifest_path = tmp_path / "baselines" / "reference.json"
    create_code = main([
        "baseline",
        "create",
        "--source", str(baseline),
        "--output", str(manifest_path),
        "--name", "Example App",
        "--version", "1.2.3",
        "--vendor", "Example Vendor",
        "--origin", "Operator supplied",
    ])
    assert create_code == 0
    assert "manifest created" in capsys.readouterr().out.lower()

    validate_code = main([
        "baseline",
        "validate",
        "--manifest", str(manifest_path),
    ])
    assert validate_code == 0
    assert "structurally valid" in capsys.readouterr().out.lower()

    report_path = tmp_path / "reports" / "manifest-comparison.json"
    compare_code = main([
        "compare",
        "--baseline-manifest", str(manifest_path),
        "--candidate", str(candidate),
        "--output", str(report_path),
    ])
    assert compare_code == 0
    assert "comparison completed" in capsys.readouterr().out.lower()

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["baseline"]["name"] == "Example App"
    assert report["summary"] == {
        "added": 1,
        "removed": 0,
        "modified": 1,
        "unchanged": 1,
    }


def test_cli_rejects_manifest_output_inside_source_directory(tmp_path, capsys):
    source = tmp_path / "source"
    source.mkdir()
    output = source / "baseline.json"

    exit_code = main([
        "baseline",
        "create",
        "--source", str(source),
        "--output", str(output),
    ])

    assert exit_code == 2
    assert "outside all source directories" in capsys.readouterr().err


def test_cli_rejects_report_inside_candidate_directory_for_manifest_compare(
    tmp_path,
    capsys,
):
    from threatdiff.manifest import create_manifest, write_manifest

    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()
    (baseline / "sample.txt").write_text("baseline", encoding="utf-8")

    manifest_path = tmp_path / "baseline.json"
    write_manifest(create_manifest(baseline), manifest_path)

    exit_code = main([
        "compare",
        "--baseline-manifest", str(manifest_path),
        "--candidate", str(candidate),
        "--output", str(candidate / "report.json"),
    ])

    assert exit_code == 2
    assert "outside all source directories" in capsys.readouterr().err
