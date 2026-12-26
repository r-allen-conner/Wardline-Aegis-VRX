"""SSVC decision logic: CISA Coordinator decision table v2.0.3.

Source: https://github.com/CERTCC/SSVC (data/csv/cisa/cisa_coordinator_2_0_3.csv)
"""
EXPLOITATION = ("none", "poc", "active")
AUTOMATABLE = ("no", "yes")
TECHNICAL_IMPACT = ("partial", "total")
MISSION = ("low", "medium", "high")  # Mission and Well-Being Impact

TRACK, TRACK_STAR, ATTEND, ACT = "Track", "Track*", "Attend", "Act"

# (exploitation, automatable, technical impact): decision for low, medium, high mission impact
_TABLE = {
    ("none", "no", "partial"): (TRACK, TRACK, TRACK),
    ("none", "no", "total"): (TRACK, TRACK, TRACK_STAR),
    ("none", "yes", "partial"): (TRACK, TRACK, ATTEND),
    ("none", "yes", "total"): (TRACK, TRACK, ATTEND),
    ("poc", "no", "partial"): (TRACK, TRACK, TRACK_STAR),
    ("poc", "no", "total"): (TRACK, TRACK_STAR, ATTEND),
    ("poc", "yes", "partial"): (TRACK, TRACK, ATTEND),
    ("poc", "yes", "total"): (TRACK, TRACK_STAR, ATTEND),
    ("active", "no", "partial"): (TRACK, TRACK, ATTEND),
    ("active", "no", "total"): (TRACK, ATTEND, ACT),
    ("active", "yes", "partial"): (ATTEND, ATTEND, ACT),
    ("active", "yes", "total"): (ATTEND, ACT, ACT),
}


def decide(exploitation: str, automatable: str, technical_impact: str, mission: str) -> str:
    """Return Track, Track*, Attend or Act. Raises ValueError for an unknown value."""
    row = _TABLE.get((exploitation, automatable, technical_impact))
    if row is None or mission not in MISSION:
        raise ValueError("Unknown SSVC value")
    return row[MISSION.index(mission)]
