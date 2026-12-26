"""Suggested SSVC answers from the KEV flag and CISA's published SSVC data (Vulnrichment).

Only the CVE ID is sent out. Mission and well-being is never suggested.
"""
import re

import requests

URL = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{group}xxx/{cve}.json"
CVE_ID = re.compile(r"CVE-([0-9]{4})-([0-9]{4,7})")
KEYS = {"Exploitation": ("exploitation", ("none", "poc", "active")),
        "Automatable": ("automatable", ("no", "yes")),
        "Technical Impact": ("impact", ("partial", "total"))}


def parse(record: dict):
    """Return (answers, date) from a CVE record. Unknown values are ignored."""
    for container in record.get("containers", {}).get("adp", []):
        for metric in container.get("metrics", []):
            other = metric.get("other", {})
            if other.get("type") != "ssvc" or other.get("content", {}).get("role") != "CISA Coordinator":
                continue
            answers = {}
            for option in other["content"].get("options", []):
                for label, value in option.items():
                    name, allowed = KEYS.get(label, (None, ()))
                    if str(value).lower() in allowed:
                        answers[name] = str(value).lower()
            return answers, str(other["content"].get("timestamp", ""))[:10]
    return {}, ""


def suggest_for(cve_id: str, kev: bool):
    """Return (answers, notes explaining where each came from)."""
    match = CVE_ID.fullmatch(cve_id)
    if not match:
        return {}, ["That is not a valid CVE ID."]
    year, number = match.groups()
    answers, notes = {}, []
    try:
        reply = requests.get(URL.format(year=year, group=int(number) // 1000, cve=cve_id),
                             timeout=8, allow_redirects=False)
        if reply.status_code == 404:
            notes.append("CISA has not published data for this CVE.")
        elif reply.status_code != 200:
            notes.append("CISA data is not available right now.")
        else:
            answers, date = parse(reply.json())
            if answers:
                listed = ", ".join(f"{k} = {v}" for k, v in answers.items())
                notes.append(f"CISA assessment dated {date or 'unknown'}: {listed}.")
            else:
                notes.append("CISA has not published SSVC answers for this CVE.")
    except (requests.RequestException, ValueError, AttributeError, TypeError, KeyError):
        notes.append("Could not reach or read CISA data.")
    if kev:
        answers["exploitation"] = "active"
        notes.append("Listed in KEV, so Exploitation is set to active.")
    return answers, notes
