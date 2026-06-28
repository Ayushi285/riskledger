"""Loaders for the organisation profile, asset inventory, threat catalogue and Annex A list."""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml

from .models import Asset, Mitigation, Threat, Transfer

CONTROL_ID = re.compile(r"^A\.(5|6|7|8)\.\d{1,2}$")


class ConfigError(ValueError):
    pass


def _read_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


# --------------------------------------------------------------------------- Annex A


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    theme: str


def load_annex_a() -> list[Control]:
    text = resources.files("riskledger.resources").joinpath("annex_a_2022.yaml").read_text("utf-8")
    raw = yaml.safe_load(text)
    themes = raw["themes"]
    return [Control(cid, name, themes[cid.split(".")[1]]) for cid, name in raw["controls"].items()]


# --------------------------------------------------------------------------- organisation


@dataclass(frozen=True)
class Appetite:
    """Risk acceptance criteria (ISO 27001 6.1.2 a)."""

    accept_max: int  # scores at or below this are accepted without treatment
    tolerable_max: int  # residual scores at or below this are within appetite
    due_days: dict[str, int]  # treatment deadline per inherent level
    approval: dict[str, str]  # who signs off the residual risk, per residual level


@dataclass(frozen=True)
class Organisation:
    name: str
    scope: str
    assessment_date: str
    appetite: Appetite
    statement: str


def load_organisation(path: Path) -> Organisation:
    raw = _read_yaml(path)
    ap = raw["risk_appetite"]
    appetite = Appetite(
        accept_max=int(ap["accept_max"]),
        tolerable_max=int(ap["tolerable_max"]),
        due_days={k.lower(): int(v) for k, v in ap["treatment_due_days"].items()},
        approval={k.lower(): str(v) for k, v in ap["residual_approval"].items()},
    )
    if not 1 <= appetite.accept_max < appetite.tolerable_max <= 25:
        raise ConfigError("risk_appetite: need 1 <= accept_max < tolerable_max <= 25")
    return Organisation(
        name=raw["name"],
        scope=raw["scope"],
        assessment_date=str(raw["assessment_date"]),
        appetite=appetite,
        statement=raw.get("appetite_statement", "").strip(),
    )


# --------------------------------------------------------------------------- inventory


def _cia(value, field_name: str, asset_id: str) -> int:
    v = int(value)
    if not 1 <= v <= 5:
        raise ConfigError(f"{asset_id}: {field_name} must be 1..5, got {v}")
    return v


def load_inventory(path: Path) -> dict[str, Asset]:
    raw = _read_yaml(path)
    assets: dict[str, Asset] = {}
    for a in raw["assets"]:
        aid = a["id"]
        cia = a["cia"]
        asset = Asset(
            id=aid,
            name=a["name"],
            type=a["type"],
            owner=a["owner"],
            c=_cia(cia["c"], "cia.c", aid),
            i=_cia(cia["i"], "cia.i", aid),
            a=_cia(cia["a"], "cia.a", aid),
            internet_facing=bool(a.get("internet_facing", False)),
            role=a.get("role", "target"),
            aliases=tuple(str(x) for x in a.get("aliases", [])),
            linked_data=tuple(a.get("linked_data", [])),
            description=a.get("description", ""),
        )
        if aid in assets:
            raise ConfigError(f"duplicate asset id {aid}")
        assets[aid] = asset
    for asset in assets.values():
        for linked in asset.linked_data:
            if linked not in assets:
                raise ConfigError(f"{asset.id}: linked_data refers to unknown asset {linked}")
    return assets


class AssetResolver:
    """Maps host names / IPs as they appear in logs to inventory assets."""

    def __init__(self, assets: dict[str, Asset]):
        self.assets = assets
        self._index: dict[str, Asset] = {}
        for asset in assets.values():
            for key in (asset.id, *asset.aliases):
                self._index[key.lower()] = asset

    def resolve(self, name: str | None) -> Asset | None:
        if not name:
            return None
        name = name.removeprefix("host:").lower()
        # ControlWatch writes assets as "host/component" (web01/sshd, web01/apache2)
        return self._index.get(name) or self._index.get(name.split("/", 1)[0])


# --------------------------------------------------------------------------- threat catalogue


def load_catalogue(path: Path) -> list[Threat]:
    raw = _read_yaml(path)
    threats: list[Threat] = []
    seen: set[str] = set()
    for t in raw["threats"]:
        if t["key"] in seen:
            raise ConfigError(f"duplicate threat key {t['key']}")
        seen.add(t["key"])
        m = t["mitigation"]
        tr = t.get("transfer")
        threat = Threat(
            key=t["key"],
            threat=t["threat"],
            vulnerability=t["vulnerability"],
            affects=tuple(t["affects"]),
            annex_a=tuple(t["annex_a"]),
            mitigation=Mitigation(
                actions=tuple(m["actions"]),
                likelihood_reduction=int(m["likelihood_reduction"]),
                impact_reduction=int(m.get("impact_reduction", 0)),
                cost=m.get("cost", "low"),
            ),
            techniques=tuple(t.get("techniques", [])),
            controlwatch_keywords=tuple(t.get("controlwatch_keywords", [])),
            reaches_data=bool(t.get("reaches_data", False)),
            impact_modifier=int(t.get("impact_modifier", 0)),
            avoidable=bool(t.get("avoidable", False)),
            avoid_action=t.get("avoid_action", ""),
            transfer=Transfer(tr["action"], int(tr["impact_reduction"])) if tr else None,
        )
        bad = [c for c in threat.annex_a if not CONTROL_ID.match(c)]
        if bad or not set(threat.affects) <= {"C", "I", "A"}:
            raise ConfigError(f"{threat.key}: bad annex_a {bad} or affects {threat.affects}")
        threats.append(threat)
    return threats
