"""Build the risk register: evidence -> (asset, threat) scenarios -> scored, treated risks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import scoring
from .config import AssetResolver, Organisation
from .models import Asset, Evidence, Mitigation, Risk, Threat


@dataclass
class BuildResult:
    risks: list[Risk]
    warnings: list[str] = field(default_factory=list)
    unmapped: list[Evidence] = field(default_factory=list)


def _keyword_hit(keyword: str, text: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(keyword)}(?![\w-])", text, re.IGNORECASE) is not None


def match_threat(ev: Evidence, catalogue: list[Threat]) -> Threat | None:
    if ev.kind == "incident":
        return next((t for t in catalogue if ev.technique in t.techniques), None)
    return next((t for t in catalogue if any(_keyword_hit(k, ev.title) for k in t.controlwatch_keywords)), None)


def config_threat(ev: Evidence) -> Threat:
    """Fallback scenario for a failed control that no catalogue entry covers."""
    return Threat(
        key=f"config-{ev.check_id}",
        threat="Exploitation of an insecure configuration",
        vulnerability=f"{ev.title}: not met ({ev.ref})",
        affects=("C", "I", "A"),
        annex_a=ev.controls,
        mitigation=Mitigation(actions=(ev.remediation,), likelihood_reduction=2, cost="low"),
    )


def resolve_asset(ev: Evidence, resolver: AssetResolver) -> Asset | None:
    """Pick the asset under attack. Observers (IDS, SIEM) hand over to the attacked host."""
    asset = resolver.resolve(ev.host)
    if asset and asset.role != "observer":
        return asset
    for other in ev.context_hosts:
        candidate = resolver.resolve(other)
        if candidate and candidate.role != "observer":
            return candidate
    return asset


def build(
    evidence: list[Evidence],
    catalogue: list[Threat],
    assets: dict[str, Asset],
    org: Organisation,
) -> BuildResult:
    resolver = AssetResolver(assets)
    result = BuildResult(risks=[])
    grouped: dict[tuple[str, str], tuple[Asset, Threat, list[Evidence]]] = {}

    for ev in evidence:
        asset = resolve_asset(ev, resolver)
        if asset is None:
            result.unmapped.append(ev)
            result.warnings.append(f"no inventory asset for host {ev.host!r} ({ev.ref})")
            continue
        threat = match_threat(ev, catalogue)
        if threat is None:
            if ev.kind == "control_failure":
                threat = config_threat(ev)
            else:
                result.unmapped.append(ev)
                result.warnings.append(f"no catalogue threat for technique {ev.technique} ({ev.ref})")
                continue
        key = (asset.id, threat.key)
        grouped.setdefault(key, (asset, threat, []))[2].append(ev)

    appetite = org.appetite
    for n, key in enumerate(sorted(grouped), start=1):
        asset, threat, evs = grouped[key]
        risk = Risk(id=f"RISK-{n:03d}", asset=asset, threat=threat, evidence=evs)
        lik, lik_why = scoring.likelihood(evs, asset)
        imp, imp_why = scoring.impact(asset, threat, assets)
        risk.inherent = scoring.Assessment(lik, imp, lik_why, imp_why)
        decision = scoring.decide_treatment(risk.inherent, threat, appetite)
        risk.treatment = decision["treatment"]
        risk.secondary_treatment = decision["secondary"]
        risk.residual = decision["residual"]
        risk.actions = _actions(risk, threat, evs)
        risk.controls = sorted(
            {*threat.annex_a, *(c for e in evs for c in e.controls)}, key=_control_sort_key
        )
        residual_level = scoring.level(risk.residual.score)
        risk.approval = appetite.approval[residual_level.lower()]
        risk.treatment_due = scoring.due_date(org.assessment_date, scoring.level(risk.inherent.score), appetite)
        result.risks.append(risk)
    return result


def _actions(risk: Risk, threat: Threat, evs: list[Evidence]) -> list[str]:
    if risk.treatment == "accept":
        return ["Accept; monitor through the SOC detections and review at the next risk assessment"]
    if risk.treatment == "avoid":
        return [threat.avoid_action or "Remove the activity or component that creates the exposure"]
    actions = list(threat.mitigation.actions)
    for e in evs:
        if e.kind == "control_failure" and e.remediation and e.remediation not in actions:
            actions.append(f"{e.check_id}: {e.remediation}")
    if risk.secondary_treatment == "transfer" and threat.transfer:
        actions.append(f"Transfer: {threat.transfer.action}")
    return actions


def _control_sort_key(cid: str) -> tuple[int, int]:
    _, theme, num = cid.split(".")
    return int(theme), int(num)
