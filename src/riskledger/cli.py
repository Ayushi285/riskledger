"""Command line interface.

    riskledger build                      # inputs listed in data/inputs/sources.yaml, outputs to reports/
    riskledger validate FILE.json         # check a ControlWatch file against controlwatch.findings/v1
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from . import register, reports, soa
from .config import load_catalogue, load_inventory, load_organisation
from .importers import SourceInfo, controlwatch, logsentinel, nightwatch
from .scoring import level

IMPORTERS = {"nightwatch": nightwatch.load, "logsentinel": logsentinel.load}


def _load_sources(sources_file: Path) -> list[SourceInfo]:
    raw = yaml.safe_load(sources_file.read_text(encoding="utf-8"))["sources"]
    return [SourceInfo(**{k: str(v).strip() for k, v in s.items()}) for s in raw]


def cmd_build(args: argparse.Namespace) -> int:
    data = Path(args.data)
    org = load_organisation(data / "organisation.yaml")
    assets = load_inventory(data / "inventory.yaml")
    catalogue = load_catalogue(data / "threat-catalogue.yaml")

    evidence, warnings, files, findings = [], [], [], []

    def add_controlwatch(path: Path, src: SourceInfo) -> None:
        res = controlwatch.load(path, src)
        evidence.extend(res.evidence)
        warnings.extend(res.warnings)
        findings.extend(res.meta["findings"])
        origin = f"{src.repo.rsplit('/', 1)[-1]}@{src.commit[:7]} " if src.repo else ""
        files.append(f"ControlWatch {res.meta['scan_label']} scan ({origin}{src.origin_path or path.name})")
        sc = res.meta["score"]
        print(f"  {'controlwatch':<15} {len(res.evidence):>3} failed checks from {path} "
              f"({sc['passed']} passed, {sc['failed']} failed, {sc['not_applicable']} n/a)")

    sources_file = data / "inputs" / "sources.yaml"
    for src in _load_sources(sources_file):
        path = sources_file.parent / src.file
        if src.type == "controlwatch":
            if not args.controlwatch:  # --controlwatch replaces the recorded scan
                add_controlwatch(path, src)
            continue
        res = IMPORTERS[src.type](path, src)
        evidence += res.evidence
        warnings += res.warnings
        files.append(f"{src.name} ({src.repo.rsplit('/', 1)[-1]}@{src.commit[:7]} {src.origin_path})")
        print(f"  {src.name:<15} {len(res.evidence):>3} evidence items from {path}")

    for cw in args.controlwatch or []:
        path = Path(cw)
        add_controlwatch(path, SourceInfo(name="controlwatch", type="controlwatch", file=str(path)))

    built = register.build(evidence, catalogue, assets, org)
    warnings += built.warnings
    entries, soa_warnings = soa.build(data / "soa-baseline.yaml", built.risks, findings)
    warnings += soa_warnings

    inputs = {"files": files, "evidence_items": len(evidence), "unmapped_evidence": len(built.unmapped)}
    summary = reports.summarise(built.risks, org, soa.summary(entries), inputs)
    written = reports.write_all(Path(args.out), built.risks, org, entries, summary)

    print(f"\n{summary['risks']} risks | high/critical {summary['high_or_critical_inherent']} -> "
          f"{summary['high_or_critical_residual']} after treatment | "
          f"SoA {summary['soa']['applicable']} applicable / {summary['soa']['not_applicable']} not applicable")
    for r in reports.ranked(built.risks):
        print(f"  {r.id} {r.asset.id} {r.threat.key:<22} {r.inherent.score:>2} {level(r.inherent.score):<8} "
              f"-> {r.treatment:<8} -> {r.residual.score:>2} {level(r.residual.score)}")
    if warnings:
        print("\nNotes:")
        for w in warnings:
            print(f"  - {w}")
    print("\nWrote: " + ", ".join(str(p) for p in written))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    status = 0
    for name in args.files:
        try:
            doc = json.loads(Path(name).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"FAIL {name}: {exc}")
            status = 1
            continue
        problems = controlwatch.validate(doc)
        if problems:
            status = 1
            print(f"FAIL {name}")
            for p in problems:
                print(f"  - {p}")
        else:
            note = controlwatch.percent_note(doc)
            print(f"OK   {name} ({len(doc['findings'])} findings){' - note: ' + note if note else ''}")
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="riskledger", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="build the risk register, SoA and management report")
    b.add_argument("--data", default="data", help="folder with organisation, inventory, catalogue, SoA baseline")
    b.add_argument("--controlwatch", action="append", default=None,
                   help="ControlWatch findings file (repeatable); replaces the scan in sources.yaml")
    b.add_argument("--out", default="reports", help="output folder")
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("validate", help="validate ControlWatch files against controlwatch.findings/v1")
    v.add_argument("files", nargs="+")
    v.set_defaults(func=cmd_validate)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
