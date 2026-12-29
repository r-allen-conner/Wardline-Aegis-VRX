"""Light tests for prioritization helpers."""
from datetime import datetime
from app.services.prioritization import calculate_priority

class DummyFinding:
    def __init__(self, severity="High", is_kev=False):
        self.severity = severity
        self.is_kev = is_kev
        self.discovered_at = datetime(2026, 12, 1)

def test_priority_returns_dict():
    f = DummyFinding(severity="Critical", is_kev=True)
    result = calculate_priority(f)
    assert isinstance(result, dict)
    assert "priority_score" in result
    assert "sla_status" in result
    assert result["priority_score"] >= 90

def test_priority_score_range():
    f = DummyFinding(severity="Medium", is_kev=False)
    result = calculate_priority(f)
    assert 0 <= result["priority_score"] <= 100

def test_closed_is_never_overdue():
    f = DummyFinding()
    assert calculate_priority(f)["sla_status"] == "Overdue"
    f.status = "Verified Closed"
    assert calculate_priority(f)["sla_status"] == "Closed"
