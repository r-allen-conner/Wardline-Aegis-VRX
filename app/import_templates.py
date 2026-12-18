"""Preloaded column-mapping templates for major vulnerability-scanner exports."""

TEMPLATES = {
    "generic": {
        "name": "Generic CSV / XLSX",
        "description": "Standard columns used by the basic importer",
        "mappings": {
            "hostname": ["hostname", "host", "host_name", "dns"],
            "ip": ["ip", "ip_address", "ipv4", "address"],
            "os": ["os", "operating_system", "operating system"],
            "owner": ["owner", "owner_email"],
            "criticality": ["criticality", "risk", "severity"],
            "source": ["source"],
            "notes": ["notes", "comment", "description"],
        },
    },
    "tenable": {
        "name": "Tenable.sc / Nessus CSV",
        "description": "Common Tenable vulnerability or asset export columns",
        "mappings": {
            "hostname": ["Host", "host", "Hostname", "FQDN", "host_name"],
            "ip": ["IP Address", "IP", "IPv4 Address", "ipv4_addresses", "Host IP"],
            "os": ["Operating System", "OS", "display_operating_system", "operating_systems"],
            "owner": ["Owner", "owner"],
            "criticality": ["Risk", "Severity", "CVSS"],
            "source": ["source"],
            "notes": ["Name", "Synopsis", "Plugin Name"],
        },
    },
    "qualys": {
        "name": "Qualys CSV",
        "description": "Common Qualys host / detection export columns",
        "mappings": {
            "hostname": ["Hostname", "DNS", "NetBIOS", "Asset Name"],
            "ip": ["IP Address", "IP", "ipv4"],
            "os": ["Operating System", "OS"],
            "owner": ["Owner"],
            "criticality": ["Severity", "Vulnerability Score"],
            "source": ["Source"],
            "notes": ["Title", "Solution", "QID"],
        },
    },
    "rapid7": {
        "name": "Rapid7 InsightVM / Nexpose CSV",
        "description": "Common Rapid7 asset export columns",
        "mappings": {
            "hostname": ["Host Name", "Hostname", "host_name"],
            "ip": ["IP", "Ip", "IP Address"],
            "os": ["Operating System", "OS"],
            "owner": ["Owner"],
            "criticality": ["Risk", "Critical Vulnerabilities"],
            "source": ["source"],
            "notes": ["Asset Type", "Tags"],
        },
    },
}

def get_template_choices():
    """Return list of (key, display_name) for the dropdown."""
    return [(k, v["name"]) for k, v in TEMPLATES.items()]

def get_mapping(template_key: str) -> dict:
    return TEMPLATES.get(template_key, TEMPLATES["generic"])["mappings"]
