import json
import os
from datetime import datetime, timedelta
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low")
# Days to fix: "normal" for KEV- and "kev" for KEV+ (known exploited)
DEFAULT_SLA = {
    "Critical": {"normal": 7, "kev": 3},
    "High": {"normal": 14, "kev": 7},
    "Medium": {"normal": 30, "kev": 14},
    "Low": {"normal": 90, "kev": 30},
}
CONFIG_PATH = Path(os.getenv("SLA_CONFIG_PATH", "data/sla_config.json"))


def load_sla() -> dict:
    sla = {s: dict(d) for s, d in DEFAULT_SLA.items()}
    try:
        saved = json.loads(CONFIG_PATH.read_text())
        for s in SEVERITIES:
            sla[s].update({k: int(saved[s][k]) for k in ("normal", "kev")})
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return sla


def save_sla(sla: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(sla, indent=2))


def calculate_priority(finding) -> dict:
    """Priority and SLA from severity and KEV status."""
    severity = finding.severity if finding.severity in SEVERITIES else "Low"
    kev = bool(getattr(finding, "is_kev", False))
    base = {"Critical": 90, "High": 70, "Medium": 40, "Low": 10}[severity]
    sla_days = load_sla()[severity]["kev" if kev else "normal"]
    now = datetime.utcnow()
    due = getattr(finding, "due_date", None) or (finding.discovered_at or now) + timedelta(days=sla_days)
    due = due.replace(tzinfo=None)
    if getattr(finding, "status", None) == "Verified Closed":
        closed = getattr(finding, "closed_at", None)
        sla_status = "Closed Late" if closed and closed.replace(tzinfo=None) > due else "Closed"
    elif now > due:
        sla_status = "Overdue"
    elif (due - now).days < 3:
        sla_status = "At Risk"
    else:
        sla_status = "On Track"
    return {
        "priority_score": min(100, base + (15 if kev else 0)),
        "kev_label": "KEV+" if kev else "KEV-",
        "sla_due": due,
        "sla_status": sla_status,
        "sla_days": sla_days,
    }
