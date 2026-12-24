import json

import pytest

from threatdiff.cli import main


def _write_tree(root, files):
    root.mkdir(parents=True, exist_ok=True)
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return root


def test_cli_analyze_writes_static_analysis_report(tmp_path, capsys):
    baseline = _write_tree(tmp_path / "baseline", {"app.py": "print('safe')\n"})
    candidate = _write_tree(
        tmp_path / "candidate",
        {"app.py": "print('safe')\neval(user_input)\n"},
    )
    output = tmp_path / "reports" / "analysis.json"

    exit_code = main([
        "analyze",
        "--baseline", str(baseline),
        "--candidate", str(candidate),
        "--output", str(output),
    ])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "static analysis completed" in captured.out.lower()
    assert "threat assessment: not determined" in captured.out.lower()

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["static_analysis_schema_version"] == "1.0"
    assert report["summary"]["findings"] == 1
    assert report["findings"][0]["rule_id"] == "TD-EXEC-001"


def test_cli_analyze_rejects_report_inside_input_directory(tmp_path, capsys):
    baseline = _write_tree(tmp_path / "baseline", {})
    candidate = _write_tree(tmp_path / "candidate", {})

    exit_code = main([
        "analyze",
        "--baseline", str(baseline),
        "--candidate", str(candidate),
        "--output", str(candidate / "analysis.json"),
    ])

    assert exit_code == 2
    assert "outside" in capsys.readouterr().err.lower()


def test_cli_analyze_accepts_custom_file_size_limit(tmp_path, capsys):
    baseline = _write_tree(tmp_path / "baseline", {})
    candidate = _write_tree(tmp_path / "candidate", {"app.py": "x" * 20})
    output = tmp_path / "analysis.json"

    exit_code = main([
        "analyze",
        "--baseline", str(baseline),
        "--candidate", str(candidate),
        "--output", str(output),
        "--max-file-size-bytes", "10",
    ])

    assert exit_code == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["skipped_files"] == 1
    assert report["skipped_files"][0]["reason"] == "file_too_large"


def test_cli_analyze_rejects_negative_file_size_limit(tmp_path, capsys):
    baseline = _write_tree(tmp_path / "baseline", {})
    candidate = _write_tree(tmp_path / "candidate", {})

    with pytest.raises(SystemExit) as exc_info:
        main([
            "analyze",
            "--baseline", str(baseline),
            "--candidate", str(candidate),
            "--max-file-size-bytes", "-1",
        ])

    assert exc_info.value.code == 2
    assert "non-negative integer" in capsys.readouterr().err.lower()
