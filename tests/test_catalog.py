from cyber_compliance_cli.data.framework_catalog import control_label, list_frameworks, list_controls


def test_catalog_has_pci_and_nist():
    fws = list_frameworks()
    assert "nist_csf" in fws
    assert "pci_dss" in fws
    assert "iso27001" in fws
    assert "soc2" in fws
    assert "cis_v8" in fws


def test_pci_controls_exist():
    rows = list_controls("pci_dss")
    assert len(rows) >= 12


def test_control_query_filters():
    rows = list_controls("pci_dss", query="cryptography")
    assert any("cryptography" in r["title"].lower() for r in rows)


def test_fallback_catalog_matches_mcp_control_names():
    iso = [control_label(row) for row in list_controls("iso27001")]
    soc = [control_label(row) for row in list_controls("soc2")]
    cis = [control_label(row) for row in list_controls("cis_v8")]
    assert iso == [
        "5.1 Information security policies",
        "5.7 Threat intelligence",
        "8.9 Configuration management",
        "8.15 Logging",
        "8.16 Monitoring activities",
        "8.23 Web filtering",
    ]
    assert soc == [
        "CC1 Control environment",
        "CC2 Communication and information",
        "CC6 Logical and physical access controls",
        "CC7 System operations",
        "CC8 Change management",
        "A1 Additional criteria for availability",
    ]
    assert cis == [
        "1.1 Inventory and control of enterprise assets",
        "4.1 Secure configuration process",
        "5.1 Account management",
        "8.2 Audit log management",
        "12.1 Network infrastructure management",
        "17.1 Incident response process",
    ]
