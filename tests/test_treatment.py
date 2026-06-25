from conftest import Mitigation, Transfer, make_threat
from riskledger.models import Assessment
from riskledger.scoring import decide_treatment


def test_low_risk_is_accepted(appetite):
    d = decide_treatment(Assessment(2, 2), make_threat(), appetite)
    assert d["treatment"] == "accept"
    assert d["residual"].score == 4


def test_avoidable_exposure_is_avoided(appetite):
    d = decide_treatment(Assessment(3, 4), make_threat(avoidable=True), appetite)
    assert d["treatment"] == "avoid"
    assert (d["residual"].likelihood, d["residual"].impact) == (1, 4)


def test_avoid_not_used_when_already_acceptable(appetite):
    assert decide_treatment(Assessment(1, 4), make_threat(avoidable=True), appetite)["treatment"] == "accept"


def test_medium_with_costly_mitigation_is_accepted(appetite):
    t = make_threat(mitigation=Mitigation(actions=("waf",), likelihood_reduction=1, cost="medium"))
    d = decide_treatment(Assessment(3, 3), t, appetite)
    assert d["treatment"] == "accept" and d["residual"].score == 9


def test_medium_with_cheap_mitigation_is_mitigated(appetite):
    t = make_threat(mitigation=Mitigation(actions=("x",), likelihood_reduction=1, cost="low"))
    d = decide_treatment(Assessment(2, 4), t, appetite)
    assert d["treatment"] == "mitigate" and d["residual"].score == 4


def test_high_risk_is_mitigated_even_if_costly(appetite):
    t = make_threat(mitigation=Mitigation(actions=("x",), likelihood_reduction=2, cost="high"))
    d = decide_treatment(Assessment(4, 4), t, appetite)
    assert d["treatment"] == "mitigate" and d["residual"].score == 8


def test_transfer_added_only_when_mitigation_misses_appetite(appetite):
    t = make_threat(transfer=Transfer("insurance", 1))
    reached = decide_treatment(Assessment(5, 4), t, appetite)  # 2x4=8 after mitigation
    assert reached["secondary"] == "" and reached["residual"].score == 8
    missed = decide_treatment(Assessment(5, 5), t, appetite)  # 2x5=10 -> transfer -> 2x4=8
    assert missed["treatment"] == "mitigate" and missed["secondary"] == "transfer"
    assert missed["residual"].score == 8


def test_residual_can_stay_above_appetite_without_transfer(appetite):
    t = make_threat(mitigation=Mitigation(actions=("x",), likelihood_reduction=1))
    d = decide_treatment(Assessment(5, 5), t, appetite)
    assert d["residual"].score == 20 and d["secondary"] == ""
