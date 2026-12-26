from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyber_compliance_cli.io_csv import CsvImportError, export_assessment_csv, import_assessment_csv
from cyber_compliance_cli.main import app
from cyber_compliance_cli.mcp_client import (
    AssessmentLoadError,
    MCPUnavailableError,
    load_assessment,
    parse_server_command,
    save_assessment,
    set_control_status,
    summarize_all,
)
from cyber_compliance_cli.safe_io import csv_neutralize
from cyber_compliance_cli.reporting import write_markdown_report


runner = CliRunner()


def test_parse_server_command_splits_args():
    command, args = parse_server_command("python -m cyber_compliance_mcp")
    assert command == "python"
    assert args == ["-m", "cyber_compliance_mcp"]


def test_parse_server_command_rejects_empty():
    with pytest.raises(MCPUnavailableError):
        parse_server_command("   ")


def test_parse_server_command_rejects_nul():
    with pytest.raises(MCPUnavailableError):
        parse_server_command("evil\x00bin")


def test_load_assessment_rejects_invalid_json(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(AssessmentLoadError):
        load_assessment(str(path))


def test_load_assessment_rejects_non_object(tmp_path: Path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(AssessmentLoadError):
        load_assessment(str(path))


def test_save_assessment_atomic_roundtrip(tmp_path: Path):
    path = tmp_path / "nested" / "assessment.json"
    payload = {"frameworks": {"nist_csf": {"statuses": {"A": "implemented"}}}}
    save_assessment(path, payload)
    assert path.exists()
    loaded = load_assessment(str(path))
    assert loaded["frameworks"]["nist_csf"]["statuses"]["A"] == "implemented"
    leftovers = list(path.parent.glob(".assessment.json.*.tmp"))
    assert leftovers == []


def test_set_control_status_rejects_invalid():
    with pytest.raises(ValueError):
        set_control_status({"frameworks": {}}, "nist_csf", "A", "weird")


def test_csv_formula_neutralization(tmp_path: Path):
    assessment = tmp_path / "assessment.json"
    assessment.write_text(
        json.dumps(
            {
                "frameworks": {
                    "nist_csf": {
                        "statuses": {
                            "=cmd|' /C calc'!A0": "implemented",
                            "+1+1": "partial",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    csv_out = tmp_path / "out.csv"
    export_assessment_csv(str(assessment), str(csv_out))
    text = csv_out.read_text(encoding="utf-8")
    assert "'=cmd|' /C calc'!A0" in text
    assert "'+1+1" in text
    assert csv_neutralize("=HYPERLINK()") == "'=HYPERLINK()"


def test_csv_import_rejects_unknown_framework(tmp_path: Path):
    csv_path = tmp_path / "bad.csv"
    csv_path.write_text(
        "framework,control,status\nnot_a_fw,Control A,implemented\n",
        encoding="utf-8",
    )
    assessment = tmp_path / "assessment.json"
    with pytest.raises(CsvImportError):
        import_assessment_csv(str(csv_path), str(assessment))


def test_csv_import_rejects_invalid_status(tmp_path: Path):
    csv_path = tmp_path / "bad.csv"
    csv_path.write_text(
        "framework,control,status\nnist_csf,Control A,banana\n",
        encoding="utf-8",
    )
    assessment = tmp_path / "assessment.json"
    with pytest.raises(CsvImportError):
        import_assessment_csv(str(csv_path), str(assessment))


def test_init_assessment_refuses_overwrite(tmp_path: Path):
    target = tmp_path / "assessment.json"
    target.write_text('{"frameworks":{}}', encoding="utf-8")
    result = runner.invoke(app, ["init-assessment", "--output", str(target)])
    assert result.exit_code == 1
    assert "Refusing to overwrite" in result.stdout
    assert target.read_text(encoding="utf-8") == '{"frameworks":{}}'


def test_init_assessment_force_overwrite(tmp_path: Path):
    target = tmp_path / "assessment.json"
    target.write_text('{"frameworks":{}}', encoding="utf-8")
    result = runner.invoke(app, ["init-assessment", "--output", str(target), "--force"])
    assert result.exit_code == 0
    data = json.loads(target.read_text(encoding="utf-8"))
    assert "nist_csf" in data["frameworks"]


def test_markdown_report_creates_parent_dirs(tmp_path: Path):
    out = tmp_path / "reports" / "deep" / "report.md"
    write_markdown_report(
        out,
        {
            "frameworks": [
                {
                    "framework": "nist_csf",
                    "risk_level": "low",
                    "risk_score": 10,
                    "implemented": 1,
                    "partial": 0,
                    "missing": 0,
                }
            ],
            "priority_actions": [],
        },
    )
    assert out.exists()


def test_invalid_transport_exits_cleanly():
    result = runner.invoke(app, ["checklist", "--framework", "nist_csf", "--transport", "telepathy"])
    assert result.exit_code == 1
    assert "Unsupported transport" in result.stdout


def test_local_fallback_summarize_all_works_without_mcp():
    out = summarize_all(None)
    assert len(out["frameworks"]) == 4
    assert isinstance(out["priority_actions"], list)
