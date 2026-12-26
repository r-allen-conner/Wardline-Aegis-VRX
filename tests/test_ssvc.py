import pytest

from app.services.ssvc import decide

# The 36 rows of the official table, in its order
OFFICIAL = """
none no partial: track track track
none no total: track track track*
none yes partial: track track attend
none yes total: track track attend
poc no partial: track track track*
poc no total: track track* attend
poc yes partial: track track attend
poc yes total: track track* attend
active no partial: track track attend
active no total: track attend act
active yes partial: attend attend act
active yes total: attend act act
"""


def official_rows():
    for line in OFFICIAL.strip().splitlines():
        inputs, outcomes = line.split(":")
        for mission, outcome in zip(("low", "medium", "high"), outcomes.split()):
            yield (*inputs.split(), mission, outcome)


@pytest.mark.parametrize("e,a,t,m,outcome", list(official_rows()))
def test_every_branch(e, a, t, m, outcome):
    assert decide(e, a, t, m).lower() == outcome


def test_unknown_value_is_rejected():
    with pytest.raises(ValueError):
        decide("maybe", "no", "partial", "low")
