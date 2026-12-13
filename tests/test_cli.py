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
