"""Statement of Applicability (ISO/IEC 27001:2022 clause 6.1.3 d) across all 93 Annex A controls."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import ConfigError, Control, load_annex_a
from .importers.controlwatch import Finding
from .models import Risk

STATUSES = ("implemented", "partially implemented", "planned", "not implemented")


@dataclass
class SoaEntry:
    control: Control
    applicable: bool
    justification: str
    status: str
    linked_risks: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


def load_baseline(path: Path, controls: list[Control]) -> dict[str, dict]:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)["controls"]
    known = {c.id for c in controls}
    missing = sorted(known - raw.keys())
    extra = sorted(raw.keys() - known)
    if missing or extra:
        raise ConfigError(f"SoA baseline must list exactly the 93 controls; missing={missing} unknown={extra}")
    for cid, entry in raw.items():
        if entry["applicable"] and entry.get("status") not in STATUSES:
            raise ConfigError(f"{cid}: status must be one of {STATUSES}")
        if not entry.get("justification"):
            raise ConfigError(f"{cid}: justification is required")
    return raw


def build(baseline_path: Path, risks: list[Risk], findings: list[Finding]) -> tuple[list[SoaEntry], list[str]]:
    controls = load_annex_a()
    baseline = load_baseline(baseline_path, controls)
    warnings: list[str] = []

    risk_links: dict[str, list[str]] = {}
    for risk in risks:
        for cid in risk.controls:
            risk_links.setdefault(cid, []).append(risk.id)

    entries = []
    for control in controls:
        base = baseline[control.id]
        entry = SoaEntry(
            control=control,
            applicable=bool(base["applicable"]),
            justification=base["justification"],
            status=base.get("status", "not applicable") if base["applicable"] else "not applicable",
            linked_risks=risk_links.get(control.id, []),
        )
        if entry.linked_risks:
            if not entry.applicable:
                warnings.append(f"{control.id} excluded in baseline but treats {entry.linked_risks}; marked applicable")
                entry.applicable = True
                entry.status = "planned"
            entry.justification += f". Selected to treat {', '.join(entry.linked_risks)}"

        for f in findings:
            if control.id not in f.iso27001:
                continue
            entry.evidence.append(f"ControlWatch {f.check_id} {f.result}")
            if f.result == "failed" and entry.status == "implemented":
                entry.status = "partially implemented"
        entries.append(entry)
    return entries, warnings


def summary(entries: list[SoaEntry]) -> dict:
    applicable = [e for e in entries if e.applicable]
    by_theme: dict[str, dict[str, int]] = {}
    for e in entries:
        t = by_theme.setdefault(e.control.theme, {"controls": 0, "applicable": 0, "not_applicable": 0})
        t["controls"] += 1
        t["applicable" if e.applicable else "not_applicable"] += 1
    return {
        "controls": len(entries),
        "applicable": len(applicable),
        "not_applicable": len(entries) - len(applicable),
        "linked_to_risks": sum(1 for e in entries if e.linked_risks),
        "status": {s: sum(1 for e in applicable if e.status == s) for s in STATUSES},
        "by_theme": by_theme,
    }
