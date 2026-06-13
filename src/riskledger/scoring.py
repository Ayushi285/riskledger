"""Risk scoring, risk appetite and treatment selection.

Every rule here is written out in docs/methodology.md. The functions are small and pure so
they can be tested one by one and explained in a sentence each.
"""

from __future__ import annotations

from datetime import date, timedelta

from .config import Appetite
from .models import SEVERITY_ORDER, Assessment, Asset, Evidence, Threat

LEVELS = ("Low", "Medium", "High", "Critical")

# Control failure severity -> likelihood before exposure is considered.
CONTROL_FAILURE_LIKELIHOOD = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def clamp(value: int, low: int = 1, high: int = 5) -> int:
    return max(low, min(high, value))


def level(score: int) -> str:
    """5x5 matrix bands: 1-4 Low, 5-9 Medium, 10-16 High, 20-25 Critical."""
    if not 1 <= score <= 25:
        raise ValueError(f"score out of range: {score}")
    if score <= 4:
        return "Low"
    if score <= 9:
        return "Medium"
    if score <= 16:
        return "High"
    return "Critical"


def incident_likelihood(incidents: list[Evidence]) -> tuple[int, str]:
    """Likelihood from what the SOC actually saw happen to this asset."""
    if not incidents:
        return 0, ""
    if any(e.success for e in incidents):
        hit = next(e for e in incidents if e.success)
        return 5, f"5: threat succeeded in the lab ({hit.title})"
    worst = max(incidents, key=lambda e: SEVERITY_ORDER[e.severity])
    events = sum(e.count for e in incidents)
    if SEVERITY_ORDER[worst.severity] >= SEVERITY_ORDER["high"]:
        return 4, f"4: attempted, {worst.severity} alert ({worst.title}), no sign of success"
    if events >= 2:
        return 3, f"3: attempted, {events} medium/low events, no sign of success"
    return 2, "2: single low-impact attempt"


def control_likelihood(failures: list[Evidence], asset: Asset) -> tuple[int, str]:
    """Likelihood from failed configuration controls (no attack observed yet)."""
    if not failures:
        return 0, ""
    worst = max(failures, key=lambda e: SEVERITY_ORDER[e.severity])
    value = CONTROL_FAILURE_LIKELIHOOD[worst.severity]
    why = f"{value}: {worst.severity} control failure ({worst.check_id})"
    if asset.internet_facing:
        value += 1
        why += " +1 internet-facing"
    return clamp(value), why


def likelihood(evidence: list[Evidence], asset: Asset) -> tuple[int, str]:
    incidents = [e for e in evidence if e.kind == "incident"]
    failures = [e for e in evidence if e.kind == "control_failure"]
    li, why_i = incident_likelihood(incidents)
    lc, why_c = control_likelihood(failures, asset)
    value = max(li, lc)
    reasons = [r for r in (why_i, why_c) if r]
    if incidents and failures and value < 5:
        value += 1
        reasons.append("+1 attacks seen against a known failed control")
    return clamp(value), "; ".join(reasons)


def impact(asset: Asset, threat: Threat, assets: dict[str, Asset]) -> tuple[int, str]:
    """Impact = highest CIA value the threat can harm, on the asset (and its data if reaches_data)."""
    best, where = 0, ""
    for prop in threat.affects:
        if asset.value(prop) > best:
            best, where = asset.value(prop), f"{asset.id} {prop}={asset.value(prop)}"
    if threat.reaches_data:
        for linked_id in asset.linked_data:
            linked = assets[linked_id]
            for prop in threat.affects:
                if prop in ("C", "I") and linked.value(prop) > best:
                    best, where = linked.value(prop), f"linked data {linked.id} {prop}={linked.value(prop)}"
    value = clamp(best + threat.impact_modifier)
    why = f"{value}: max of {'/'.join(threat.affects)} ({where})"
    if threat.impact_modifier:
        why += f" {threat.impact_modifier:+d} catalogue modifier"
    return value, why


def mitigated(inherent: Assessment, threat: Threat) -> Assessment:
    m = threat.mitigation
    return Assessment(
        clamp(inherent.likelihood - m.likelihood_reduction),
        clamp(inherent.impact - m.impact_reduction),
        f"after mitigation: likelihood -{m.likelihood_reduction}",
        f"after mitigation: impact -{m.impact_reduction}",
    )


def decide_treatment(inherent: Assessment, threat: Threat, appetite: Appetite) -> dict:
    """Pick the ISO 27005 treatment option and the target residual risk.

    1. score <= accept_max                          -> accept
    2. avoidable and above accept_max               -> avoid (remove the exposure)
    3. Medium and mitigation is not low-cost        -> accept (owner sign-off, quarterly review)
    4. otherwise                                    -> mitigate
    5. mitigated residual still above tolerable_max and a transfer option exists
                                                    -> also transfer (secondary treatment)
    """
    score = inherent.score
    if score <= appetite.accept_max:
        return {"treatment": "accept", "secondary": "", "residual": _copy(inherent, "accepted as is")}
    if threat.avoidable:
        residual = Assessment(1, inherent.impact, "1: exposure removed", "impact unchanged")
        return {"treatment": "avoid", "secondary": "", "residual": residual}
    if score <= appetite.tolerable_max and threat.mitigation.cost != "low":
        return {"treatment": "accept", "secondary": "", "residual": _copy(inherent, "accepted within appetite")}
    residual = mitigated(inherent, threat)
    secondary = ""
    if residual.score > appetite.tolerable_max and threat.transfer:
        residual = Assessment(
            residual.likelihood,
            clamp(residual.impact - threat.transfer.impact_reduction),
            residual.likelihood_rationale,
            f"after mitigation and transfer: impact -{threat.mitigation.impact_reduction + threat.transfer.impact_reduction}",
        )
        secondary = "transfer"
    return {"treatment": "mitigate", "secondary": secondary, "residual": residual}


def _copy(a: Assessment, note: str) -> Assessment:
    return Assessment(a.likelihood, a.impact, note, note)


def within_appetite(score: int, appetite: Appetite) -> bool:
    return score <= appetite.tolerable_max


def due_date(assessment_date: str, inherent_level: str, appetite: Appetite) -> str:
    start = date.fromisoformat(assessment_date)
    return (start + timedelta(days=appetite.due_days[inherent_level.lower()])).isoformat()
