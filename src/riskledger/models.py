"""Core data model: assets, evidence, threat scenarios and risks."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CIA = ("C", "I", "A")


@dataclass(frozen=True)
class Asset:
    """An entry in the asset inventory (ISO 27001 A.5.9)."""

    id: str
    name: str
    type: str
    owner: str
    c: int
    i: int
    a: int
    internet_facing: bool = False
    role: str = "target"  # "observer" for sensors/SIEM that report on other hosts
    aliases: tuple[str, ...] = ()
    linked_data: tuple[str, ...] = ()  # asset ids whose data this asset can reach
    description: str = ""

    def value(self, prop: str) -> int:
        return {"C": self.c, "I": self.i, "A": self.a}[prop]


@dataclass(frozen=True)
class Evidence:
    """One observation that supports a risk: an incident alert or a failed control."""

    kind: str  # "incident" or "control_failure"
    source: str  # "logsentinel", "nightwatch-soc", "controlwatch"
    ref: str  # human readable reference back to the source record
    title: str
    host: str  # host name as written in the source
    severity: str  # low / medium / high / critical (as the source rated it)
    link: str = ""
    technique: str | None = None  # MITRE ATT&CK id for incidents
    count: int = 1
    success: bool = False  # the alert shows the attacker achieved an objective
    first_seen: str | None = None
    context_hosts: tuple[str, ...] = ()  # other hosts in the same incident (observer fallback)
    # control-failure specific
    check_id: str | None = None
    controls: tuple[str, ...] = ()  # Annex A controls named by the source
    remediation: str = ""


@dataclass(frozen=True)
class Mitigation:
    actions: tuple[str, ...]
    likelihood_reduction: int
    impact_reduction: int = 0
    cost: str = "low"  # low / medium / high


@dataclass(frozen=True)
class Transfer:
    action: str
    impact_reduction: int


@dataclass(frozen=True)
class Threat:
    """A threat scenario from the catalogue (threat + the vulnerability it exploits)."""

    key: str
    threat: str
    vulnerability: str
    affects: tuple[str, ...]
    annex_a: tuple[str, ...]
    mitigation: Mitigation
    techniques: tuple[str, ...] = ()
    controlwatch_keywords: tuple[str, ...] = ()
    reaches_data: bool = False
    impact_modifier: int = 0
    avoidable: bool = False
    avoid_action: str = ""
    transfer: Transfer | None = None


@dataclass
class Assessment:
    likelihood: int
    impact: int
    likelihood_rationale: str = ""
    impact_rationale: str = ""

    @property
    def score(self) -> int:
        return self.likelihood * self.impact


@dataclass
class Risk:
    id: str
    asset: Asset
    threat: Threat
    evidence: list[Evidence] = field(default_factory=list)
    inherent: Assessment | None = None
    residual: Assessment | None = None
    treatment: str = ""
    secondary_treatment: str = ""
    actions: list[str] = field(default_factory=list)
    controls: list[str] = field(default_factory=list)
    approval: str = ""
    treatment_due: str = ""

    @property
    def source_type(self) -> str:
        kinds = {e.kind for e in self.evidence}
        if kinds == {"incident", "control_failure"}:
            return "incident + control failure"
        return "incident" if "incident" in kinds else "control failure"

    @property
    def max_source_severity(self) -> str:
        return max((e.severity for e in self.evidence), key=SEVERITY_ORDER.__getitem__)
