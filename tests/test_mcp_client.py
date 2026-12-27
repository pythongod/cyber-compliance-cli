import shutil

import pytest

from cyber_compliance_cli.mcp_client import (
    MCPUnavailableError,
    _unwrap_result,
    set_control_status,
    summarize_all,
)


def test_summarize_all_has_frameworks():
    out = summarize_all(None)
    assert "frameworks" in out
    assert len(out["frameworks"]) == 4


def test_priority_actions_present():
    out = summarize_all(None)
    assert isinstance(out["priority_actions"], list)


def test_set_control_status_updates_assessment():
    assessment = {"frameworks": {}}
    set_control_status(assessment, "nist_csf", "GV.OV-01 Governance strategy defined", "implemented")
    assert (
        assessment["frameworks"]["nist_csf"]["statuses"]["GV.OV-01 Governance strategy defined"]
        == "implemented"
    )


def test_unwrap_result_ok_payload():
    out = _unwrap_result({"ok": True, "a": 1}, "ctx")
    assert out["a"] == 1
    assert "ok" not in out


def test_unwrap_result_error_raises():
    with pytest.raises(MCPUnavailableError):
        _unwrap_result({"ok": False, "error": {"code": "X", "message": "bad"}}, "ctx")


def test_unwrap_result_error_has_hint():
    with pytest.raises(MCPUnavailableError) as ex:
        _unwrap_result({"ok": False, "error": {"code": "INVALID_FRAMEWORK", "message": "bad fw"}}, "ctx")
    assert "Hint:" in str(ex.value)
    assert "nist_csf" in str(ex.value)


def test_stdio_transport_smoke():
    if shutil.which("cyber-compliance-mcp") is None:
        pytest.skip("cyber-compliance-mcp executable not installed")
    out = summarize_all(None, transport="stdio", server_command="cyber-compliance-mcp")
    assert len(out["frameworks"]) == 4
