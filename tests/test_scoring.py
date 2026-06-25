import pytest

from conftest import failure, incident, make_threat
from riskledger import scoring
from riskledger.models import Assessment


@pytest.mark.parametrize(
    "score,expected",
    [(1, "Low"), (4, "Low"), (5, "Medium"), (9, "Medium"), (10, "High"), (16, "High"), (20, "Critical"), (25, "Critical")],
)
def test_level_bands(score, expected):
    assert scoring.level(score) == expected


def test_level_rejects_out_of_range():
    with pytest.raises(ValueError):
        scoring.level(0)
    with pytest.raises(ValueError):
        scoring.level(26)


def test_success_in_lab_is_almost_certain(web):
    lik, why = scoring.likelihood([incident(severity="low", success=True)], web)
    assert lik == 5 and "succeeded" in why


@pytest.mark.parametrize(
    "evs,expected",
    [
        ([incident("high")], 4),
        ([incident("critical")], 4),
        ([incident("medium", count=3)], 3),
        ([incident("medium", count=1)], 2),
    ],
)
def test_attempt_likelihood(web, evs, expected):
    assert scoring.likelihood(evs, web)[0] == expected


def test_control_failure_likelihood_adds_exposure(web, db):
    assert scoring.likelihood([failure("medium")], web)[0] == 3  # 2 + internet-facing
    assert scoring.likelihood([failure("medium")], db)[0] == 2
    assert scoring.likelihood([failure("critical")], web)[0] == 5


def test_attack_against_failed_control_raises_likelihood(web):
    lik, why = scoring.likelihood([incident("high"), failure("high")], web)
    assert lik == 5 and "known failed control" in why


def test_likelihood_never_exceeds_five(web):
    assert scoring.likelihood([incident(success=True), failure("critical")], web)[0] == 5


def test_impact_uses_highest_affected_property(web, db):
    assets = {"AST-01": web, "AST-05": db}
    assert scoring.impact(web, make_threat(affects=("A",)), assets)[0] == 3
    assert scoring.impact(web, make_threat(affects=("C", "A")), assets)[0] == 4


def test_impact_counts_linked_data_only_when_threat_reaches_data(web, db):
    assets = {"AST-01": web, "AST-05": db}
    assert scoring.impact(web, make_threat(), assets)[0] == 4
    assert scoring.impact(web, make_threat(reaches_data=True), assets)[0] == 5


def test_impact_modifier_is_clamped(web, db):
    assets = {"AST-01": web, "AST-05": db}
    assert scoring.impact(web, make_threat(impact_modifier=-1), assets)[0] == 3
    assert scoring.impact(web, make_threat(impact_modifier=+3), assets)[0] == 5


def test_due_date_by_inherent_level(appetite):
    assert scoring.due_date("2026-12-02", "Critical", appetite) == "2026-12-16"
    assert scoring.due_date("2026-12-02", "Medium", appetite) == "2027-03-02"


def test_assessment_score():
    assert Assessment(4, 5).score == 20
