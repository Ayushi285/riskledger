from pathlib import Path

import pytest

from riskledger.config import Appetite, load_catalogue, load_inventory, load_organisation
from riskledger.models import Asset, Evidence, Mitigation, Threat, Transfer

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SAMPLE = ROOT / "tests" / "fixtures" / "controlwatch-baseline.sample.json"
REAL_SCAN = DATA / "inputs" / "controlwatch" / "findings.json"


@pytest.fixture
def appetite() -> Appetite:
    return Appetite(
        accept_max=4,
        tolerable_max=9,
        due_days={"low": 365, "medium": 90, "high": 30, "critical": 14},
        approval={"low": "Risk owner", "medium": "Risk owner", "high": "CEO", "critical": "CEO"},
    )


@pytest.fixture
def web() -> Asset:
    return Asset("AST-01", "web", "server", "Eng", c=4, i=4, a=3, internet_facing=True,
                 aliases=("web01",), linked_data=("AST-05",))


@pytest.fixture
def db() -> Asset:
    return Asset("AST-05", "db", "database", "DPO", c=5, i=5, a=4)


def make_threat(**kw) -> Threat:
    base = dict(
        key="t", threat="t", vulnerability="v", affects=("C", "I"), annex_a=("A.8.5",),
        mitigation=Mitigation(actions=("fix",), likelihood_reduction=3, cost="low"),
    )
    base.update(kw)
    return Threat(**base)


def incident(severity="high", success=False, count=1, technique="T1110.001") -> Evidence:
    return Evidence(kind="incident", source="test", ref="r", title="alert", host="web01",
                    severity=severity, success=success, count=count, technique=technique)


def failure(severity="high", title="Ensure sshd PermitRootLogin is disabled") -> Evidence:
    return Evidence(kind="control_failure", source="cw", ref="CW-001", title=title, host="web01",
                    severity=severity, check_id="CW-001", controls=("A.8.5",))


@pytest.fixture
def real_data():
    return (
        load_organisation(DATA / "organisation.yaml"),
        load_inventory(DATA / "inventory.yaml"),
        load_catalogue(DATA / "threat-catalogue.yaml"),
    )


__all__ = ["make_threat", "incident", "failure", "Transfer", "Mitigation"]
