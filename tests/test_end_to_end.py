"""The committed reports/ must be exactly what the tool produces from the committed inputs."""

import os

from conftest import ROOT
from riskledger.cli import main


def test_build_reproduces_committed_reports(tmp_path, capsys):
    cwd = os.getcwd()
    os.chdir(ROOT)
    try:
        assert main(["build", "--out", str(tmp_path)]) == 0
    finally:
        os.chdir(cwd)
    capsys.readouterr()
    for name in ("risk-register.csv", "statement-of-applicability.csv", "management-report.html",
                 "management-report.md", "run-summary.json"):
        assert (tmp_path / name).read_text() == (ROOT / "reports" / name).read_text(), name


def test_validate_command(capsys):
    assert main(["validate", str(ROOT / "data" / "inputs" / "controlwatch" / "findings.json")]) == 0
    assert "OK" in capsys.readouterr().out
