from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any, Dict, List, Tuple

import anyio

from .data.framework_catalog import FRAMEWORK_CATALOG, control_label, list_controls
from .safe_io import atomic_write_text

SUPPORTED_FRAMEWORKS = ["nist_csf", "iso27001", "soc2", "cis_v8"]
VALID_STATUSES = {"implemented", "partial", "missing"}
VALID_TRANSPORTS = {"python", "stdio"}

ERROR_HINTS = {
    "INVALID_FRAMEWORK": "Use one of: nist_csf, iso27001, soc2, cis_v8.",
    "INVALID_ORG_TYPE": "Provide a non-empty org type, e.g. saas, enterprise, fintech.",
    "INVALID_CONTROLS": "Pass controls as a list of {control, status} objects.",
    "INVALID_GAPS": "Pass gaps as a list of control names/strings.",
    "INVALID_STATUS": "Use status values: implemented, partial, missing.",
    "INVALID_ASSESSMENT_ID": "Use 2-64 chars matching [a-zA-Z0-9._:-].",
    "INVALID_CONTROL": "Provide a non-empty control identifier/name.",
    "ASSESSMENT_EXISTS": "Use a new assessment_id or fetch existing with get_assessment.",
    "ASSESSMENT_NOT_FOUND": "Create it first or check the assessment_id typo.",
}


class MCPUnavailableError(RuntimeError):
    pass


class AssessmentLoadError(ValueError):
    """Raised when an assessment file exists but cannot be loaded safely."""


class InvalidFrameworkError(ValueError):
    """Raised when a framework name is not supported for scoring/checklists."""


def parse_server_command(server_command: str) -> Tuple[str, List[str]]:
    """Parse --server-command into executable + argv without invoking a shell.

    Supports values like ``cyber-compliance-mcp`` or ``python -m cyber_compliance_mcp``.
    """
    if not isinstance(server_command, str) or not server_command.strip():
        raise MCPUnavailableError("server_command must be a non-empty string")
    if "\x00" in server_command:
        raise MCPUnavailableError("server_command contains NUL bytes")

    try:
        parts = shlex.split(server_command, posix=(os.name == "posix"))
    except ValueError as exc:
        raise MCPUnavailableError(f"Invalid server_command: {exc}") from exc

    if not parts:
        raise MCPUnavailableError("server_command must include an executable")

    command, *args = parts
    if not command or "\x00" in command or any("\x00" in arg for arg in args):
        raise MCPUnavailableError("Invalid server_command executable/args")
    return command, args


def _unwrap_result(result: Dict[str, Any], context: str) -> Dict[str, Any]:
    if not isinstance(result, dict):
        raise MCPUnavailableError(f"{context} returned non-object response")

    ok_flag = result.get("ok")
    if ok_flag is False:
        err = result.get("error", {})
        code = err.get("code", "UNKNOWN_ERROR")
        message = err.get("message", "Unknown error")
        hint = ERROR_HINTS.get(str(code), "")
        suffix = f" Hint: {hint}" if hint else ""
        raise MCPUnavailableError(f"{context} failed [{code}]: {message}{suffix}")

    if ok_flag is True:
        payload = dict(result)
        payload.pop("ok", None)
        return payload

    if "error" in result and isinstance(result.get("error"), dict):
        err = result["error"]
        code = err.get("code", "UNKNOWN_ERROR")
        message = err.get("message", "Unknown error")
        hint = ERROR_HINTS.get(str(code), "")
        suffix = f" Hint: {hint}" if hint else ""
        raise MCPUnavailableError(f"{context} failed [{code}]: {message}{suffix}")

    return result


def _local_calculate_risk_score(controls: List[dict]) -> dict:
    implemented = partial = missing = 0
    for item in controls:
        status = str(item.get("status", "missing")).lower().strip()
        if status == "implemented":
            implemented += 1
        elif status == "partial":
            partial += 1
        else:
            missing += 1

    total = implemented + partial + missing
    if total == 0:
        risk_score = 0.0
        risk_level = "low"
    else:
        risk_score = ((partial * 5) + (missing * 10)) / (total * 10) * 100
        if risk_score < 25:
            risk_level = "low"
        elif risk_score < 50:
            risk_level = "medium"
        elif risk_score < 75:
            risk_level = "high"
        else:
            risk_level = "critical"

    return {
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "implemented": implemented,
        "partial": partial,
        "missing": missing,
        "controls_total": total,
    }


def normalize_framework(framework: str) -> str:
    return str(framework or "").lower().strip()


def require_supported_framework(framework: str) -> str:
    fw = normalize_framework(framework)
    if fw not in SUPPORTED_FRAMEWORKS:
        allowed = ", ".join(SUPPORTED_FRAMEWORKS)
        raise InvalidFrameworkError(
            f"{framework}. Use one of: {allowed}."
        )
    return fw


def _status_lookup_keys(control_name: str) -> List[str]:
    name = str(control_name).strip()
    keys = [name]
    if " " in name:
        keys.append(name.split(" ", 1)[0])
    return keys


def lookup_control_status(status_map: Any, control_name: str) -> str:
    """Resolve a control status by full name or control ID."""
    if not isinstance(status_map, dict) or not status_map:
        return "missing"

    for key in _status_lookup_keys(control_name):
        if key in status_map:
            return str(status_map[key])

    lowered = {str(k).strip().lower(): v for k, v in status_map.items()}
    for key in _status_lookup_keys(control_name):
        found = lowered.get(key.lower())
        if found is not None:
            return str(found)

    control_id = _status_lookup_keys(control_name)[-1].lower()
    for raw_key, value in status_map.items():
        token = str(raw_key).strip().split(" ", 1)[0].lower()
        if token == control_id:
            return str(value)
    return "missing"


def _local_generate_checklist(framework: str, org_type: str = "saas") -> dict:
    fw = require_supported_framework(framework)
    controls = list_controls(fw)
    checklist = [
        {"control": control_label(row), "status": "not_started"}
        for row in controls
    ]
    return {"framework": fw, "org_type": org_type, "checklist": checklist}


def _local_recommend_next_actions(framework: str, gaps: List[str]) -> dict:
    actions = [f"Remediate gap: {gap}" for gap in gaps[:4]]
    if not actions:
        actions = [f"Maintain {framework} controls and reassess periodically"]
    return {"recommended_actions": actions}


def _local_toolset():
    return _local_calculate_risk_score, _local_generate_checklist, _local_recommend_next_actions


def _import_mcp_tools():
    try:
        from cyber_compliance_mcp.core import (  # type: ignore
            calculate_risk_score,
            generate_checklist,
            recommend_next_actions,
        )

        return calculate_risk_score, generate_checklist, recommend_next_actions
    except Exception:
        pass

    import sys

    sibling = Path(__file__).resolve().parents[2] / "cyber-compliance-mcp"
    if sibling.exists():
        sys.path.insert(0, str(sibling))
        try:
            from cyber_compliance_mcp.core import (  # type: ignore
                calculate_risk_score,
                generate_checklist,
                recommend_next_actions,
            )

            return calculate_risk_score, generate_checklist, recommend_next_actions
        except Exception as exc:
            raise MCPUnavailableError(f"Could not import MCP tools: {exc}") from exc

    raise MCPUnavailableError(
        "cyber-compliance-mcp is not importable. Install it or keep sibling repo in workspace."
    )


async def _call_tool_stdio(server_command: str, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    command, args = parse_server_command(server_command)
    server = StdioServerParameters(command=command, args=args)
    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            result = await session.call_tool(tool_name, arguments)

            dumped = result.model_dump()
            if dumped.get("isError"):
                raise MCPUnavailableError(f"MCP tool call failed: {tool_name}")

            content = dumped.get("content", [])
            if not content:
                return {}

            text = content[0].get("text", "{}")
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise MCPUnavailableError(f"{tool_name} returned invalid JSON: {exc}") from exc
            if not isinstance(parsed, dict):
                raise MCPUnavailableError(f"{tool_name} returned non-object JSON")
            return _unwrap_result(parsed, tool_name)


def _toolset(transport: str = "python", server_command: str = "cyber-compliance-mcp"):
    if transport == "python":
        try:
            calculate_risk_score, generate_checklist, recommend_next_actions = _import_mcp_tools()
        except MCPUnavailableError:
            # Offline / CI-friendly fallback when the MCP package is not installed.
            return _local_toolset()

        def _calc(controls: List[dict]) -> dict:
            return _unwrap_result(calculate_risk_score(controls), "calculate_risk_score")

        def _check(framework: str, org_type: str = "saas") -> dict:
            return _unwrap_result(generate_checklist(framework, org_type), "generate_checklist")

        def _rec(framework: str, gaps: List[str]) -> dict:
            return _unwrap_result(recommend_next_actions(framework, gaps), "recommend_next_actions")

        return _calc, _check, _rec

    if transport != "stdio":
        raise MCPUnavailableError(f"Unsupported transport: {transport}")

    # Validate command shape early so callers get a clear error before anyio.run.
    parse_server_command(server_command)

    def _calculate_risk_score(controls: List[dict]) -> dict:
        return anyio.run(_call_tool_stdio, server_command, "calculate_risk_score", {"controls": controls})

    def _generate_checklist(framework: str, org_type: str = "saas") -> dict:
        return anyio.run(_call_tool_stdio, server_command, "generate_checklist", {"framework": framework, "org_type": org_type})

    def _recommend_next_actions(framework: str, gaps: List[str]) -> dict:
        return anyio.run(_call_tool_stdio, server_command, "recommend_next_actions", {"framework": framework, "gaps": gaps})

    return _calculate_risk_score, _generate_checklist, _recommend_next_actions


def load_assessment(path: str | Path | None) -> Dict[str, Any]:
    if not path:
        return {"frameworks": {}}

    p = Path(path)
    if not p.exists():
        return {"frameworks": {}}

    try:
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise AssessmentLoadError(f"Invalid JSON in assessment file {p}: {exc}") from exc
    except OSError as exc:
        raise AssessmentLoadError(f"Could not read assessment file {p}: {exc}") from exc

    if not isinstance(data, dict):
        raise AssessmentLoadError(f"Assessment root must be a JSON object: {p}")

    data.setdefault("frameworks", {})
    if not isinstance(data["frameworks"], dict):
        raise AssessmentLoadError(f"Assessment 'frameworks' must be an object: {p}")
    return data


def save_assessment(path: str | Path, assessment: Dict[str, Any]) -> None:
    atomic_write_text(path, json.dumps(assessment, indent=2) + "\n")


def set_control_status(assessment: Dict[str, Any], framework: str, control: str, status: str) -> None:
    normalized = status.lower().strip()
    if normalized not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status '{status}' (allowed: {', '.join(sorted(VALID_STATUSES))})"
        )

    frameworks = assessment.setdefault("frameworks", {})
    fw_data = frameworks.setdefault(framework, {})
    statuses = fw_data.setdefault("statuses", {})
    statuses[control] = normalized


def summarize_framework(
    framework: str,
    assessment: Dict[str, Any],
    org_type: str = "saas",
    transport: str = "python",
    server_command: str = "cyber-compliance-mcp",
) -> Dict[str, Any]:
    framework = require_supported_framework(framework)
    calculate_risk_score, generate_checklist, recommend_next_actions = _toolset(transport, server_command)

    checklist_result = generate_checklist(framework=framework, org_type=org_type)
    checklist = checklist_result["checklist"]
    frameworks = assessment.get("frameworks", {}) if isinstance(assessment, dict) else {}
    if not isinstance(frameworks, dict):
        frameworks = {}
    framework_assessment = frameworks.get(framework, {})
    if not isinstance(framework_assessment, dict):
        framework_assessment = {}
    status_map = framework_assessment.get("statuses", {})

    controls_for_score: List[Dict[str, str]] = []
    controls_out: List[Dict[str, str]] = []
    missing_gaps: List[str] = []

    for item in checklist:
        control_name = item["control"]
        status = lookup_control_status(status_map, control_name).lower().strip()
        if status not in VALID_STATUSES:
            status = "missing"

        controls_for_score.append({"control": control_name, "status": status})
        controls_out.append({"control": control_name, "status": status})
        if status == "missing":
            missing_gaps.append(control_name)

    score = calculate_risk_score(controls_for_score)
    recommendations = recommend_next_actions(framework=framework, gaps=missing_gaps[:4])

    return {
        "framework": framework,
        "risk_score": score.get("risk_score", 100.0),
        "risk_level": score.get("risk_level", "critical"),
        "missing": score.get("missing", 0),
        "partial": score.get("partial", 0),
        "implemented": score.get("implemented", 0),
        "controls_total": score.get("controls_total", len(controls_for_score)),
        "actions": recommendations.get("recommended_actions", []),
        "controls": controls_out,
    }


def summarize_all(
    assessment_path: str | None,
    org_type: str = "saas",
    transport: str = "python",
    server_command: str = "cyber-compliance-mcp",
) -> Dict[str, Any]:
    assessment = load_assessment(assessment_path)
    summaries = [
        summarize_framework(
            fw,
            assessment,
            org_type=org_type,
            transport=transport,
            server_command=server_command,
        )
        for fw in SUPPORTED_FRAMEWORKS
    ]

    all_actions: List[str] = []
    for row in summaries:
        all_actions.extend(row.get("actions", []))

    dedup_actions = []
    seen = set()
    for action in all_actions:
        if action not in seen:
            seen.add(action)
            dedup_actions.append(action)

    framework_details = {row["framework"]: row.get("controls", []) for row in summaries}

    return {
        "frameworks": summaries,
        "framework_details": framework_details,
        "priority_actions": dedup_actions[:6],
        "assessment_path": assessment_path,
    }


def get_requirements(
    framework: str,
    query: str = "",
    transport: str = "python",
    server_command: str = "cyber-compliance-mcp",
) -> Dict[str, Any]:
    """Get requirements from MCP service (primary source for catalogs)."""
    fw = framework.lower().strip()
    if transport == "stdio":
        return anyio.run(
            _call_tool_stdio,
            server_command,
            "get_requirements",
            {"framework": fw, "query": query},
        )

    try:
        from cyber_compliance_mcp.requirements import get_requirements as req_tool  # type: ignore
    except Exception:
        import sys

        sibling = Path(__file__).resolve().parents[2] / "cyber-compliance-mcp"
        if sibling.exists():
            sys.path.insert(0, str(sibling))
            from cyber_compliance_mcp.requirements import get_requirements as req_tool  # type: ignore
        else:
            # Local catalog fallback
            rows = list_controls(fw, query=query or None)
            if fw not in FRAMEWORK_CATALOG and not rows:
                raise MCPUnavailableError("MCP requirements tool unavailable")
            return {"framework": fw, "query": query, "requirements": rows}

    return _unwrap_result(req_tool(fw, query), "get_requirements")


def list_requirement_frameworks(
    transport: str = "python",
    server_command: str = "cyber-compliance-mcp",
) -> List[str]:
    if transport == "stdio":
        out = anyio.run(_call_tool_stdio, server_command, "list_requirement_frameworks", {})
        return out.get("frameworks", [])

    try:
        from cyber_compliance_mcp.requirements import list_requirement_frameworks as list_tool  # type: ignore
    except Exception:
        import sys

        sibling = Path(__file__).resolve().parents[2] / "cyber-compliance-mcp"
        if sibling.exists():
            sys.path.insert(0, str(sibling))
            from cyber_compliance_mcp.requirements import list_requirement_frameworks as list_tool  # type: ignore
        else:
            from .data.framework_catalog import list_frameworks

            return list_frameworks()

    out = _unwrap_result(list_tool(), "list_requirement_frameworks")
    return out.get("frameworks", [])
