import copy
import json

import pytest

from conftest import REAL_SCAN, SAMPLE
from riskledger.importers import SourceInfo
from riskledger.importers.controlwatch import ControlWatchError, load, percent_note, validate


@pytest.fixture
def doc():
    return json.loads(SAMPLE.read_text())


def test_sample_is_valid(doc):
    assert validate(doc) == []
    assert percent_note(doc) is None


def test_load_returns_failed_checks_as_evidence():
    res = load(SAMPLE, SourceInfo("controlwatch", "controlwatch", str(SAMPLE)))
    assert len(res.evidence) == res.meta["score"]["failed"]
    assert all(e.kind == "control_failure" for e in res.evidence)
    assert res.meta["sample"] is True


@pytest.mark.parametrize(
    "mutate,fragment",
    [
        (lambda d: d.update(schema="controlwatch.findings/v2"), "schema"),
        (lambda d: d.update(scan_label="final"), "scan_label"),
        (lambda d: d.pop("benchmark"), "benchmark"),
        (lambda d: d.update(extra="x"), "Additional properties"),
        (lambda d: d["findings"][0].update(result="pass"), "findings/0/result"),
        (lambda d: d["findings"][0].update(severity="severe"), "findings/0/severity"),
        (lambda d: d["findings"][0].update(check_id="X-1"), "findings/0/check_id"),
        (lambda d: d["findings"][0]["evidence"].pop("command"), "findings/0/evidence"),
        (lambda d: d["findings"][0].update(iso27001=["A.8.35"]), "findings/0/iso27001/0"),  # no such control
        (lambda d: d["findings"][0].update(iso27001=["A.12.6.1"]), "findings/0/iso27001/0"),  # 2013 numbering
        (lambda d: d["findings"][0].update(nist_csf=["PR.AC-1"]), "findings/0/nist_csf/0"),  # CSF 1.1 style
        (lambda d: d["score"].update(percent=120), "score/percent"),
    ],
)
def test_schema_rejects(doc, mutate, fragment):
    bad = copy.deepcopy(doc)
    mutate(bad)
    problems = validate(bad)
    assert problems, "expected validation errors"
    assert any(fragment in p for p in problems), problems


def test_score_counts_must_match_findings(doc):
    doc["score"]["failed"] += 1
    assert any("score/failed" in p for p in validate(doc))


def test_total_must_match(doc):
    doc["score"]["total"] = 99
    assert any("score/total" in p for p in validate(doc))


def test_duplicate_check_ids(doc):
    doc["findings"][1]["check_id"] = doc["findings"][0]["check_id"]
    assert any("duplicate" in p for p in validate(doc))


def test_timestamps_must_be_iso8601(doc):
    doc["generated_at"] = "yesterday afternoon"
    assert any("generated_at" in p for p in validate(doc))


def test_percent_formula_mismatch_is_only_a_note(doc):
    doc["score"]["percent"] = 12.0
    assert validate(doc) == []
    assert percent_note(doc)


def test_load_raises_on_invalid_file(tmp_path, doc):
    doc["findings"][0]["result"] = "unknown"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
    with pytest.raises(ControlWatchError):
        load(bad, SourceInfo("cw", "controlwatch", str(bad)))


def test_real_controlwatch_scan_is_valid():
    doc = json.loads(REAL_SCAN.read_text())
    assert validate(doc) == []
    res = load(REAL_SCAN, SourceInfo("controlwatch", "controlwatch", str(REAL_SCAN)))
    assert res.meta["sample"] is False
    assert (res.meta["score"]["passed"], res.meta["score"]["failed"], res.meta["score"]["not_applicable"]) == (8, 31, 3)
    assert len(res.evidence) == 31
