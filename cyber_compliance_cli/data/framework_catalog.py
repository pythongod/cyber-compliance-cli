from __future__ import annotations

from typing import Dict, List

FRAMEWORK_CATALOG: Dict[str, List[dict]] = {
    "nist_csf": [
        {"id": "GV.OV-01", "title": "Governance strategy defined", "domain": "Govern"},
        {"id": "ID.AM-01", "title": "Asset inventory maintained", "domain": "Identify"},
        {"id": "PR.AA-01", "title": "Identity and access managed", "domain": "Protect"},
        {"id": "DE.CM-01", "title": "Continuous monitoring enabled", "domain": "Detect"},
        {"id": "RS.RP-01", "title": "Incident response plan executed", "domain": "Respond"},
        {"id": "RC.RP-01", "title": "Recovery plan validated", "domain": "Recover"},
    ],
    # Keep IDs/titles aligned with cyber-compliance-mcp FRAMEWORK_CONTROLS so
    # offline scoring matches assessment keys written by the MCP checklist.
    "iso27001": [
        {"id": "5.1", "title": "Information security policies", "domain": "Organizational"},
        {"id": "5.7", "title": "Threat intelligence", "domain": "Organizational"},
        {"id": "8.9", "title": "Configuration management", "domain": "Technological"},
        {"id": "8.15", "title": "Logging", "domain": "Technological"},
        {"id": "8.16", "title": "Monitoring activities", "domain": "Technological"},
        {"id": "8.23", "title": "Web filtering", "domain": "Technological"},
    ],
    "soc2": [
        {"id": "CC1", "title": "Control environment", "domain": "CC1"},
        {"id": "CC2", "title": "Communication and information", "domain": "CC2"},
        {"id": "CC6", "title": "Logical and physical access controls", "domain": "CC6"},
        {"id": "CC7", "title": "System operations", "domain": "CC7"},
        {"id": "CC8", "title": "Change management", "domain": "CC8"},
        {"id": "A1", "title": "Additional criteria for availability", "domain": "A1"},
    ],
    "cis_v8": [
        {"id": "1.1", "title": "Inventory and control of enterprise assets", "domain": "Assets"},
        {"id": "4.1", "title": "Secure configuration process", "domain": "Configuration"},
        {"id": "5.1", "title": "Account management", "domain": "Identity"},
        {"id": "8.2", "title": "Audit log management", "domain": "Logging"},
        {"id": "12.1", "title": "Network infrastructure management", "domain": "Network"},
        {"id": "17.1", "title": "Incident response process", "domain": "Response"},
    ],
    "pci_dss": [
        {"id": "1", "title": "Install and maintain network security controls", "domain": "Network Security"},
        {"id": "2", "title": "Apply secure configurations to all system components", "domain": "Secure Configuration"},
        {"id": "3", "title": "Protect stored account data", "domain": "Data Protection"},
        {"id": "4", "title": "Protect cardholder data with strong cryptography during transmission", "domain": "Crypto"},
        {"id": "5", "title": "Protect systems and networks from malicious software", "domain": "Malware Defense"},
        {"id": "6", "title": "Develop and maintain secure systems and software", "domain": "Secure SDLC"},
        {"id": "7", "title": "Restrict access to system components and cardholder data", "domain": "Access Control"},
        {"id": "8", "title": "Identify users and authenticate access", "domain": "Identity/Auth"},
        {"id": "9", "title": "Restrict physical access to cardholder data", "domain": "Physical Security"},
        {"id": "10", "title": "Log and monitor all access to system components and cardholder data", "domain": "Logging/Monitoring"},
        {"id": "11", "title": "Test security of systems and networks regularly", "domain": "Security Testing"},
        {"id": "12", "title": "Support information security with organizational policies", "domain": "Governance"},
    ],
}


def list_frameworks() -> List[str]:
    return sorted(FRAMEWORK_CATALOG.keys())


def control_label(row: dict) -> str:
    """Return the canonical assessment/checklist key for a catalog row."""
    return f"{row['id']} {row['title']}"


def list_controls(framework: str, query: str | None = None) -> List[dict]:
    key = framework.lower().strip()
    controls = FRAMEWORK_CATALOG.get(key, [])
    if not query:
        return list(controls)
    q = query.lower().strip()
    return [c for c in controls if q in c["id"].lower() or q in c["title"].lower() or q in c["domain"].lower()]
