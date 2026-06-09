"""Import ControlWatch configuration-compliance findings (schema controlwatch.findings/v1).

The file is validated against the JSON Schema shipped in riskledger/resources, then checked
for internal consistency (score counts match the findings, timestamps parse). Any problem
raises ControlWatchError, so a malformed file never silently produces a partial register.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path

import jsonschema

from ..models import Evidence
from . import ImportResult, SourceInfo

SCHEMA_ID = "controlwatch.findings/v1"


class ControlWatchError(ValueError):
    pass


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    cis_ref: str
    result: str
    severity: str
    asset: str
    remediation: str
    iso27001: tuple[str, ...]
    nist_csf: tuple[str, ...]
    scan_label: str


def schema() -> dict:
    text = resources.files("riskledger.resources").joinpath("controlwatch.findings.v1.schema.json")
    return json.loads(text.read_text("utf-8"))


def _is_iso8601(value: str) -> bool:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def validate(doc: dict) -> list[str]:
    """Return a list of problems; empty means the document is valid. Warnings are prefixed."""
    validator = jsonschema.Draft202012Validator(schema())
    errors = [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    ]
    if errors:
        return errors

    findings = doc["findings"]
    score = doc["score"]
    counts = {r: sum(1 for f in findings if f["result"] == r) for r in ("passed", "failed", "not_applicable")}
    for key, n in counts.items():
        if score[key] != n:
            errors.append(f"score/{key}: says {score[key]} but findings contain {n}")
    if score["total"] != len(findings):
        errors.append(f"score/total: says {score['total']} but there are {len(findings)} findings")
    ids = [f["check_id"] for f in findings]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        errors.append(f"findings: duplicate check_id {', '.join(dupes)}")
    if not _is_iso8601(doc["generated_at"]):
        errors.append(f"generated_at: not ISO-8601: {doc['generated_at']!r}")
    for n, f in enumerate(findings):
        if not _is_iso8601(f["evidence"]["collected_at"]):
            errors.append(f"findings/{n}/evidence/collected_at: not ISO-8601")
    return errors


def percent_note(doc: dict) -> str | None:
    """The schema does not define the percent formula; report if it matches neither common one."""
    s = doc["score"]
    candidates = []
    if s["passed"] + s["failed"]:
        candidates.append(100 * s["passed"] / (s["passed"] + s["failed"]))
    if s["total"]:
        candidates.append(100 * s["passed"] / s["total"])
    if candidates and all(abs(c - s["percent"]) > 0.1 for c in candidates):
        return f"score/percent {s['percent']} matches neither passed/(passed+failed) nor passed/total"
    return None


def load(path: Path, source: SourceInfo) -> ImportResult:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ControlWatchError(f"{path}: not valid JSON ({exc})") from exc
    problems = validate(doc)
    if problems:
        raise ControlWatchError(f"{path}: does not match {SCHEMA_ID}:\n  " + "\n  ".join(problems))

    result = ImportResult(
        meta={
            "host": doc["host"],
            "benchmark": doc["benchmark"],
            "scan_label": doc["scan_label"],
            "generated_at": doc["generated_at"],
            "score": doc["score"],
            "sample": "sample" in path.name,
        }
    )
    if note := percent_note(doc):
        result.warnings.append(f"{path.name}: {note}")
    if result.meta["sample"]:
        result.warnings.append(f"{path.name}: SAMPLE ControlWatch input, replace with the real scan")

    findings = []
    for f in doc["findings"]:
        finding = Finding(
            check_id=f["check_id"],
            title=f["title"],
            cis_ref=f["cis_ref"],
            result=f["result"],
            severity=f["severity"],
            asset=f["asset"] or doc["host"],
            remediation=f["remediation"],
            iso27001=tuple(f["iso27001"]),
            nist_csf=tuple(f["nist_csf"]),
            scan_label=doc["scan_label"],
        )
        findings.append(finding)
        if finding.result != "failed":
            continue
        cis = f" (CIS {finding.cis_ref})" if finding.cis_ref else ""
        result.evidence.append(
            Evidence(
                kind="control_failure",
                source=source.name,
                ref=f"ControlWatch {doc['scan_label']} {finding.check_id}{cis}",
                title=finding.title,
                host=finding.asset,
                severity=finding.severity,
                link=source.file,
                check_id=finding.check_id,
                controls=finding.iso27001,
                remediation=finding.remediation,
                first_seen=f["evidence"]["collected_at"],
                context_hosts=(doc["host"],),
            )
        )
    result.meta["findings"] = findings
    return result
