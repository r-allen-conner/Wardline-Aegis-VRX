"""Preloaded column-mapping templates for major vulnerability-scanner exports."""

TEMPLATES = {
    "generic": {
        "name": "Generic CSV / XLSX",
        "description": "Standard columns used by the basic importer",
        "mappings": {
            "hostname": ["hostname", "host", "host_name", "dns", "Hostname", "Host"],
            "ip": ["ip", "ip_address", "ipv4", "address", "IP", "IP Address", "IPv4 Address"],
            "os": ["os", "operating_system", "operating system", "OS", "Operating System"],
            "owner": ["owner", "owner_email", "Owner"],
            "criticality": ["criticality", "risk", "severity", "Criticality", "Risk", "Severity"],
            "source": ["source", "Source"],
            "notes": ["notes", "comment", "description", "Notes"],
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
            "criticality": ["Risk", "Severity", "CVSS", "Criticality", "criticality"],
            "source": ["source", "Source"],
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
            "criticality": ["Severity", "Vulnerability Score", "Criticality"],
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
            "criticality": ["Risk", "Critical Vulnerabilities", "Criticality"],
            "source": ["source", "Source"],
            "notes": ["Asset Type", "Tags"],
        },
    },
    "defender": {
        "name": "Microsoft Defender for Endpoint",
        "description": "Common Defender asset export columns",
        "mappings": {
            "hostname": ["DeviceName", "ComputerName", "Hostname"],
            "ip": ["IPAddress", "LastIPAddress", "IP"],
            "os": ["OSPlatform", "OS", "OperatingSystem"],
            "owner": ["Owner", "DeviceOwner"],
            "criticality": ["ExposureLevel", "RiskLevel", "Criticality"],
            "source": ["source"],
            "notes": ["DeviceId", "Tags"],
        },
    },
    "crowdstrike": {
        "name": "CrowdStrike Falcon",
        "description": "Common CrowdStrike host export columns",
        "mappings": {
            "hostname": ["hostname", "computerName", "device_id"],
            "ip": ["local_ip", "external_ip", "ip"],
            "os": ["os_version", "platform", "os"],
            "owner": ["owner"],
            "criticality": ["criticality", "severity"],
            "source": ["source"],
            "notes": ["tags", "notes"],
        },
    },
}

def get_template_choices():
    """Return list of (key, display_name) for the dropdown."""
    return [(k, v["name"]) for k, v in TEMPLATES.items()]

def get_mapping(template_key: str) -> dict:
    return TEMPLATES.get(template_key, TEMPLATES["generic"])["mappings"]
