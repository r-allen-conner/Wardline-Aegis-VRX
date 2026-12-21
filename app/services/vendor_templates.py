"""Preloaded vendor import templates for common vulnerability scan exports."""

VENDOR_TEMPLATES = {
    "tenable_sc": {
        "name": "Tenable.sc",
        "description": "Tenable Security Center CSV export",
        "column_map": {
            "cve": ["CVE", "Plugin ID", "CVE ID"],
            "hostname": ["DNS Name", "IP Address", "Hostname", "Asset"],
            "severity": ["Severity", "Risk"],
            "title": ["Plugin Name", "Name", "Title"],
            "description": ["Synopsis", "Description"],
        },
        "severity_map": {
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
            "Info": "Info",
            "4": "Critical",
            "3": "High",
            "2": "Medium",
            "1": "Low",
            "0": "Info",
        },
    },
    "qualys": {
        "name": "Qualys",
        "description": "Qualys VM CSV export",
        "column_map": {
            "cve": ["CVE ID", "CVE", "QID"],
            "hostname": ["IP", "DNS", "Hostname", "Asset Name"],
            "severity": ["Severity", "CVSS"],
            "title": ["Title", "Vulnerability Title"],
            "description": ["Threat", "Impact", "Solution"],
        },
        "severity_map": {
            "5": "Critical",
            "4": "High",
            "3": "Medium",
            "2": "Low",
            "1": "Info",
        },
    },
    "rapid7": {
        "name": "Rapid7 InsightVM",
        "description": "Rapid7 CSV export",
        "column_map": {
            "cve": ["CVE", "Vulnerability ID"],
            "hostname": ["Asset Name", "IP Address", "Hostname"],
            "severity": ["Severity", "Risk Score"],
            "title": ["Vulnerability Title", "Name"],
            "description": ["Description", "Solution"],
        },
        "severity_map": {
            "Critical": "Critical",
            "Severe": "High",
            "Moderate": "Medium",
            "Low": "Low",
        },
    },
    "defender": {
        "name": "Microsoft Defender",
        "description": "Microsoft Defender Vulnerability Management export",
        "column_map": {
            "cve": ["CVE", "Vulnerability ID"],
            "hostname": ["Device Name", "Machine Name", "Hostname"],
            "severity": ["Severity"],
            "title": ["Vulnerability Name", "Title"],
            "description": ["Description"],
        },
        "severity_map": {
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
        },
    },
    "crowdstrike": {
        "name": "CrowdStrike Falcon",
        "description": "CrowdStrike Spotlight export",
        "column_map": {
            "cve": ["CVE", "CVE ID"],
            "hostname": ["Hostname", "Device Name"],
            "severity": ["Severity", "Base Score"],
            "title": ["Vulnerability Title", "Name"],
            "description": ["Description"],
        },
        "severity_map": {
            "Critical": "Critical",
            "High": "High",
            "Medium": "Medium",
            "Low": "Low",
        },
    },
}

def get_template(vendor_key: str):
    return VENDOR_TEMPLATES.get(vendor_key)

def list_templates():
    return [{"key": k, **v} for k, v in VENDOR_TEMPLATES.items()]
