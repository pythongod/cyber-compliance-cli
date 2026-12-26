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
    "iso27001": [
        {"id": "A.5.1", "title": "Policies for information security", "domain": "Organizational"},
        {"id": "A.8.1", "title": "User endpoint devices", "domain": "Technological"},
        {"id": "A.8.2", "title": "Privileged access rights", "domain": "Technological"},
        {"id": "A.8.24", "title": "Use of cryptography", "domain": "Technological"},
        {"id": "A.5.24", "title": "Information security incident management planning", "domain": "Organizational"},
    ],
    "soc2": [
        {"id": "CC1.1", "title": "Control environment integrity and ethics", "domain": "CC1"},
        {"id": "CC6.1", "title": "Logical access security", "domain": "CC6"},
        {"id": "CC7.2", "title": "System monitoring", "domain": "CC7"},
        {"id": "CC8.1", "title": "Change management", "domain": "CC8"},
        {"id": "CC9.1", "title": "Risk mitigation", "domain": "CC9"},
    ],
    "cis_v8": [
        {"id": "1", "title": "Inventory and Control of Enterprise Assets", "domain": "Assets"},
        {"id": "5", "title": "Account Management", "domain": "Identity"},
        {"id": "6", "title": "Access Control Management", "domain": "Access"},
        {"id": "8", "title": "Audit Log Management", "domain": "Logging"},
        {"id": "17", "title": "Incident Response Management", "domain": "Response"},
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


def list_controls(framework: str, query: str | None = None) -> List[dict]:
    key = framework.lower().strip()
    controls = FRAMEWORK_CATALOG.get(key, [])
    if not query:
        return list(controls)
    q = query.lower().strip()
    return [c for c in controls if q in c["id"].lower() or q in c["title"].lower() or q in c["domain"].lower()]
