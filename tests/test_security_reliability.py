from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyber_compliance_cli.diffing import DiffInputError, compare_assessments
from cyber_compliance_cli.io_csv import CsvImportError, export_assessment_csv, import_assessment_csv
from cyber_compliance_cli.main import app
from cyber_compliance_cli.mcp_client import (
    AssessmentLoadError,
    InvalidFrameworkError,
    MCPUnavailableError,
    load_assessment,
    parse_server_command,
    save_assessment,
    set_control_status,
    summarize_all,
    summarize_framework,
)
from cyber_compliance_cli.reporting import write_markdown_report
from cyber_compliance_cli.safe_io import atomic_write_text, csv_neutralize, csv_unescape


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


MCP_ALIGNED_STATUSES = {
    "iso27001": {
        "5.1 Information security policies": "implemented",
        "5.7 Threat intelligence": "implemented",
        "8.9 Configuration management": "implemented",
        "8.15 Logging": "implemented",
        "8.16 Monitoring activities": "implemented",
        "8.23 Web filtering": "implemented",
    },
    "soc2": {
        "CC1 Control environment": "implemented",
        "CC2 Communication and information": "implemented",
        "CC6 Logical and physical access controls": "implemented",
        "CC7 System operations": "implemented",
        "CC8 Change management": "implemented",
        "A1 Additional criteria for availability": "implemented",
    },
    "cis_v8": {
        "1.1 Inventory and control of enterprise assets": "implemented",
        "4.1 Secure configuration process": "implemented",
        "5.1 Account management": "implemented",
        "8.2 Audit log management": "implemented",
        "12.1 Network infrastructure management": "implemented",
        "17.1 Incident response process": "implemented",
    },
}


@pytest.mark.parametrize("framework", ["iso27001", "soc2", "cis_v8"])
def test_local_fallback_scores_mcp_control_names(framework: str):
    assessment = {"frameworks": {framework: {"statuses": MCP_ALIGNED_STATUSES[framework]}}}
    summary = summarize_framework(framework, assessment)
    assert summary["implemented"] == 6
    assert summary["missing"] == 0
    assert summary["partial"] == 0
    assert summary["risk_score"] == 0.0
    assert summary["risk_level"] == "low"
    assert summary["controls_total"] == 6


@pytest.mark.parametrize(
    "framework,control_id",
    [("iso27001", "5.1"), ("soc2", "CC1"), ("cis_v8", "1.1")],
)
def test_local_fallback_matches_control_ids(framework: str, control_id: str):
    assessment = {"frameworks": {framework: {"statuses": {control_id: "implemented"}}}}
    summary = summarize_framework(framework, assessment)
    assert summary["implemented"] == 1
    assert summary["controls_total"] == 6


def test_unknown_framework_raises_instead_of_zero_low_score():
    with pytest.raises(InvalidFrameworkError, match="not_a_fw"):
        summarize_framework("not_a_fw", {"frameworks": {}})


def test_unknown_framework_cli_exits_nonzero(tmp_path: Path):
    assessment = tmp_path / "assessment.json"
    assessment.write_text('{"frameworks":{}}', encoding="utf-8")
    result = runner.invoke(
        app,
        ["checklist", "--framework", "not_a_fw", "--assessment-file", str(assessment)],
    )
    assert result.exit_code != 0
    assert "Unsupported framework" in result.stdout
    assert "LOW" not in result.stdout


def test_csv_import_normalizes_padded_headers(tmp_path: Path):
    csv_path = tmp_path / "padded.csv"
    csv_path.write_text(
        " framework , control , status \nnist_csf,GV.OV-01 Governance strategy defined,implemented\n",
        encoding="utf-8",
    )
    assessment = tmp_path / "assessment.json"
    imported = import_assessment_csv(str(csv_path), str(assessment))
    assert (
        imported["frameworks"]["nist_csf"]["statuses"]["GV.OV-01 Governance strategy defined"]
        == "implemented"
    )


def test_csv_import_preserves_legitimate_leading_apostrophe(tmp_path: Path):
    csv_path = tmp_path / "apostrophe.csv"
    csv_path.write_text(
        "framework,control,status\nnist_csf,'Legitimate control,implemented\n",
        encoding="utf-8",
    )
    assessment = tmp_path / "assessment.json"
    imported = import_assessment_csv(str(csv_path), str(assessment))
    assert imported["frameworks"]["nist_csf"]["statuses"]["'Legitimate control"] == "implemented"


def test_csv_roundtrip_undoes_formula_escape_only(tmp_path: Path):
    assessment = tmp_path / "assessment.json"
    assessment.write_text(
        json.dumps(
            {
                "frameworks": {
                    "nist_csf": {
                        "statuses": {
                            "=cmd|' /C calc'!A0": "implemented",
                            "'Legitimate control": "partial",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    csv_out = tmp_path / "out.csv"
    export_assessment_csv(str(assessment), str(csv_out))
    imported_path = tmp_path / "imported.json"
    imported = import_assessment_csv(str(csv_out), str(imported_path))
    statuses = imported["frameworks"]["nist_csf"]["statuses"]
    assert statuses["=cmd|' /C calc'!A0"] == "implemented"
    assert statuses["'Legitimate control"] == "partial"
    assert csv_unescape("'=HYPERLINK()") == "=HYPERLINK()"
    assert csv_unescape("'Legitimate control") == "'Legitimate control"


def test_csv_neutralize_leading_whitespace_formula_bypass():
    assert csv_neutralize(" =cmd|' /C calc'!A0") == "' =cmd|' /C calc'!A0"
    assert csv_neutralize("\t=1+1") == "'\t=1+1"
    assert csv_neutralize("\n@SUM(A1)") == "'\n@SUM(A1)"
    assert csv_neutralize("plain text") == "plain text"


def test_csv_export_neutralizes_leading_space_formula(tmp_path: Path):
    assessment = tmp_path / "assessment.json"
    assessment.write_text(
        json.dumps(
            {
                "frameworks": {
                    "nist_csf": {"statuses": {" =cmd|' /C calc'!A0": "implemented"}}
                }
            }
        ),
        encoding="utf-8",
    )
    csv_out = tmp_path / "out.csv"
    export_assessment_csv(str(assessment), str(csv_out))
    text = csv_out.read_text(encoding="utf-8")
    assert "' =cmd|' /C calc'!A0" in text


def test_atomic_write_preserves_existing_mode(tmp_path: Path):
    path = tmp_path / "assessment.json"
    path.write_text("old", encoding="utf-8")
    path.chmod(0o644)
    atomic_write_text(path, "new\n")
    assert path.read_text(encoding="utf-8") == "new\n"
    assert (path.stat().st_mode & 0o777) == 0o644


def test_atomic_write_respects_umask_for_new_files(tmp_path: Path):
    path = tmp_path / "fresh.json"
    previous = os.umask(0o027)
    try:
        atomic_write_text(path, "{}\n")
    finally:
        os.umask(previous)
    assert (path.stat().st_mode & 0o777) == 0o640


def test_compare_assessments_rejects_non_dict_frameworks():
    with pytest.raises(DiffInputError, match="frameworks"):
        compare_assessments({"frameworks": []}, {"frameworks": {}})


def test_diff_cli_rejects_non_dict_frameworks(tmp_path: Path):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text('{"frameworks":[]}', encoding="utf-8")
    new.write_text('{"frameworks":{}}', encoding="utf-8")
    result = runner.invoke(app, ["diff", "--old-file", str(old), "--new-file", str(new)])
    assert result.exit_code == 1
    assert "frameworks" in result.stdout.lower()
    assert "Traceback" not in result.stdout
    assert result.exception is None or isinstance(result.exception, SystemExit)
