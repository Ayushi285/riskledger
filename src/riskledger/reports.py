"""Write the outputs: risk register CSV, SoA CSV, management report (HTML + Markdown), run summary."""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from pathlib import Path

from .config import Organisation
from .models import Risk
from .scoring import LEVELS, level
from .soa import SoaEntry

TREATMENTS = ("mitigate", "transfer", "avoid", "accept")

REGISTER_COLUMNS = [
    "risk_id", "asset_id", "asset", "risk_owner", "threat", "vulnerability", "source_type",
    "sources", "source_links", "max_source_severity",
    "inherent_likelihood", "inherent_impact", "inherent_score", "inherent_level",
    "likelihood_rationale", "impact_rationale",
    "treatment", "secondary_treatment", "treatment_actions", "annex_a_controls",
    "residual_likelihood", "residual_impact", "residual_score", "residual_level",
    "within_appetite", "residual_approval", "treatment_due", "status",
]


def ranked(risks: list[Risk]) -> list[Risk]:
    """Priority order: inherent score, then impact, then likelihood, then id."""
    return sorted(
        risks, key=lambda r: (-r.inherent.score, -r.inherent.impact, -r.inherent.likelihood, r.id)
    )


def _sources(risk: Risk) -> tuple[str, str]:
    refs, links = [], []
    for e in risk.evidence:
        count = f" x{e.count}" if e.count > 1 else ""
        refs.append(f"{e.ref}: {e.title}{count}")
        if e.link and e.link not in links:
            links.append(e.link)
    return " | ".join(refs), " | ".join(links)


def register_rows(risks: list[Risk], org: Organisation) -> list[dict]:
    rows = []
    for r in risks:
        refs, links = _sources(r)
        rows.append({
            "risk_id": r.id,
            "asset_id": r.asset.id,
            "asset": r.asset.name,
            "risk_owner": r.asset.owner,
            "threat": r.threat.threat,
            "vulnerability": r.threat.vulnerability,
            "source_type": r.source_type,
            "sources": refs,
            "source_links": links,
            "max_source_severity": r.max_source_severity,
            "inherent_likelihood": r.inherent.likelihood,
            "inherent_impact": r.inherent.impact,
            "inherent_score": r.inherent.score,
            "inherent_level": level(r.inherent.score),
            "likelihood_rationale": r.inherent.likelihood_rationale,
            "impact_rationale": r.inherent.impact_rationale,
            "treatment": r.treatment,
            "secondary_treatment": r.secondary_treatment,
            "treatment_actions": " | ".join(r.actions),
            "annex_a_controls": " ".join(r.controls),
            "residual_likelihood": r.residual.likelihood,
            "residual_impact": r.residual.impact,
            "residual_score": r.residual.score,
            "residual_level": level(r.residual.score),
            "within_appetite": "yes" if r.residual.score <= org.appetite.tolerable_max else "no",
            "residual_approval": r.approval,
            "treatment_due": r.treatment_due,
            "status": "Open",
        })
    return rows


def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def soa_rows(entries: list[SoaEntry]) -> list[dict]:
    return [
        {
            "control_id": e.control.id,
            "control": e.control.name,
            "theme": e.control.theme,
            "applicable": "Yes" if e.applicable else "No",
            "justification": e.justification,
            "implementation_status": e.status,
            "linked_risks": " ".join(e.linked_risks),
            "evidence": "; ".join(e.evidence),
        }
        for e in entries
    ]


SOA_COLUMNS = ["control_id", "control", "theme", "applicable", "justification",
               "implementation_status", "linked_risks", "evidence"]


# --------------------------------------------------------------------------- summary


def summarise(risks: list[Risk], org: Organisation, soa_summary: dict, inputs: dict) -> dict:
    inh = Counter(level(r.inherent.score) for r in risks)
    res = Counter(level(r.residual.score) for r in risks)
    treat = Counter(r.treatment for r in risks)
    secondary = Counter(r.secondary_treatment for r in risks if r.secondary_treatment)
    return {
        "organisation": org.name,
        "assessment_date": org.assessment_date,
        "inputs": inputs,
        "risks": len(risks),
        "by_source_type": dict(Counter(r.source_type for r in risks)),
        "inherent_levels": {lv: inh.get(lv, 0) for lv in LEVELS},
        "residual_levels": {lv: res.get(lv, 0) for lv in LEVELS},
        "high_or_critical_inherent": inh["High"] + inh["Critical"],
        "high_or_critical_residual": res["High"] + res["Critical"],
        "within_appetite_after_treatment": sum(1 for r in risks if r.residual.score <= org.appetite.tolerable_max),
        "treatments": {t: treat.get(t, 0) for t in TREATMENTS},
        "secondary_treatments": dict(secondary),
        "total_inherent_score": sum(r.inherent.score for r in risks),
        "total_residual_score": sum(r.residual.score for r in risks),
        "soa": soa_summary,
    }


# --------------------------------------------------------------------------- heat map helpers


def heat_counts(risks: list[Risk], which: str) -> dict[tuple[int, int], list[str]]:
    cells: dict[tuple[int, int], list[str]] = {}
    for r in risks:
        a = getattr(r, which)
        cells.setdefault((a.likelihood, a.impact), []).append(r.id)
    return cells


LIKELIHOOD_LABELS = {5: "Almost certain", 4: "Likely", 3: "Possible", 2: "Unlikely", 1: "Rare"}
IMPACT_LABELS = {1: "Negligible", 2: "Minor", 3: "Moderate", 4: "Major", 5: "Severe"}


# --------------------------------------------------------------------------- markdown


def markdown_report(risks: list[Risk], org: Organisation, summary: dict, soa: list[SoaEntry]) -> str:
    top = ranked(risks)[:5]
    out = [
        f"# Information security risk report: {org.name}",
        "",
        f"Assessment date {org.assessment_date}. Method: ISO/IEC 27005 style, 5x5 likelihood x impact "
        "(see docs/methodology.md). Lab data and a fictional organisation.",
        "",
        f"**Scope.** {org.scope}",
        "",
        "## At a glance",
        "",
        "| Measure | Before treatment | After planned treatment |",
        "|---|---|---|",
        f"| Risks in register | {summary['risks']} | {summary['risks']} |",
        f"| Critical | {summary['inherent_levels']['Critical']} | {summary['residual_levels']['Critical']} |",
        f"| High | {summary['inherent_levels']['High']} | {summary['residual_levels']['High']} |",
        f"| Medium | {summary['inherent_levels']['Medium']} | {summary['residual_levels']['Medium']} |",
        f"| Low | {summary['inherent_levels']['Low']} | {summary['residual_levels']['Low']} |",
        f"| Within appetite (score <= {org.appetite.tolerable_max}) | "
        f"{sum(1 for r in risks if r.inherent.score <= org.appetite.tolerable_max)} | "
        f"{summary['within_appetite_after_treatment']} |",
        "",
        "## Top 5 risks",
        "",
        "| Risk | Asset | Threat | Inherent | Treatment | Target residual | Owner | Due |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in top:
        treat = r.treatment + (f" + {r.secondary_treatment}" if r.secondary_treatment else "")
        out.append(
            f"| {r.id} | {r.asset.name} | {r.threat.threat} | "
            f"{r.inherent.likelihood}x{r.inherent.impact}={r.inherent.score} {level(r.inherent.score)} | {treat} | "
            f"{r.residual.likelihood}x{r.residual.impact}={r.residual.score} {level(r.residual.score)} | "
            f"{r.asset.owner} | {r.treatment_due} |"
        )
    for title, which in (("Heat map: inherent risk", "inherent"), ("Heat map: target residual risk", "residual")):
        cells = heat_counts(risks, which)
        out += ["", f"## {title}", "", "Number of risks per cell (likelihood rows, impact columns).", "",
                "| Likelihood \\ Impact | 1 | 2 | 3 | 4 | 5 |", "|---|---|---|---|---|---|"]
        for lik in range(5, 0, -1):
            row = []
            for imp in range(1, 6):
                ids = cells.get((lik, imp), [])
                row.append(f"**{len(ids)}** {level(lik * imp)[0]}" if ids else level(lik * imp)[0])
            out.append(f"| {lik} {LIKELIHOOD_LABELS[lik]} | " + " | ".join(row) + " |")
        out += ["", "Letters: band of the cell (L Low, M Medium, H High, C Critical)."]
    out += ["", "## Treatment summary", "", "| Option | Risks | Meaning |", "|---|---|---|"]
    meaning = {
        "mitigate": "apply the controls listed in the register",
        "transfer": "share the remaining impact (insurance, contract)",
        "avoid": "remove the component or activity that creates the risk",
        "accept": "owner signs off, monitored by the SOC",
    }
    for t in TREATMENTS:
        n = summary["treatments"][t] + summary["secondary_treatments"].get(t, 0)
        note = " (secondary, after mitigation)" if t in summary["secondary_treatments"] else ""
        out.append(f"| {t} | {n}{note} | {meaning[t]} |")
    above = [r for r in risks if r.residual.score > org.appetite.tolerable_max]
    out += ["", "### Decisions needed", ""]
    if above:
        for r in above:
            out.append(f"- {r.id} {r.asset.name}: target residual {r.residual.score} "
                       f"({level(r.residual.score)}) is above appetite; needs {r.approval}.")
    else:
        out.append("- None: every risk reaches appetite once the planned treatment is in place.")
    s = summary["soa"]
    out += [
        "", "## Statement of Applicability",
        "",
        f"{s['controls']} Annex A controls: {s['applicable']} applicable, {s['not_applicable']} not applicable, "
        f"{s['linked_to_risks']} selected to treat at least one risk. Status of applicable controls: "
        + ", ".join(f"{v} {k}" for k, v in s["status"].items()) + ".",
        "",
        "Full SoA: `statement-of-applicability.csv`. Full register: `risk-register.csv`.",
        "",
        "## Limitations",
        "",
        "Fictional organisation; incident evidence comes from lab sample data (NightWatch SOC sample export, "
        "LogSentinel sample day); configuration findings come from a SAMPLE ControlWatch file until the real "
        "scan is plugged in. Residual scores are targets that assume the listed treatment is implemented.",
        "",
    ]
    return "\n".join(out)


# --------------------------------------------------------------------------- html

CSS = """
:root{--bg:#ffffff;--fg:#1d2433;--muted:#5b6476;--line:#d9dee7;--panel:#f5f7fa;
--low:#d8f0dc;--low-fg:#1e6b2d;--med:#fdf1c7;--med-fg:#7a5a00;--high:#fddcc2;--high-fg:#8a3d00;
--crit:#f8c9c9;--crit-fg:#8f1616;--accent:#24407a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1040px;margin:0 auto;padding:24px 16px 32px}
h1{font-size:20px;margin:0 0 2px;font-weight:600}
h2{font-size:14px;margin:22px 0 8px;font-weight:600;color:var(--accent);text-transform:uppercase;letter-spacing:.04em}
.sub{color:var(--muted);margin:0 0 4px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;margin-top:14px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.kpi b{display:block;font-size:20px;font-weight:600}
.kpi span{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid var(--line);padding:5px 6px;text-align:left;vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:1px 6px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
.Low{background:var(--low);color:var(--low-fg)}.Medium{background:var(--med);color:var(--med-fg)}
.High{background:var(--high);color:var(--high-fg)}.Critical{background:var(--crit);color:var(--crit-fg)}
.maps{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.heat{table-layout:fixed}
.heat td{height:46px;text-align:center;border:2px solid var(--bg);font-weight:600;font-size:15px}
.heat td small{display:block;font-weight:400;font-size:10px}
.heat th{border:none;text-align:center;font-weight:400;font-size:11px}
.heat th.row{text-align:right;padding-right:8px;width:92px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.note{color:var(--muted);font-size:12px}
.scroll{overflow-x:auto}
footer{margin-top:22px;border-top:1px solid var(--line);padding-top:10px;color:var(--muted);font-size:12px}
@media print{main{padding:0}body{font-size:11px}.kpi b{font-size:16px}h2{margin-top:14px}}
@page{size:A4 landscape;margin:12mm}
"""


def _e(text) -> str:
    return html.escape(str(text))


def _badge(score: int) -> str:
    lv = level(score)
    return f'<span class="badge {lv}">{score} {lv}</span>'


def _heatmap(risks: list[Risk], which: str, title: str) -> str:
    cells = heat_counts(risks, which)
    rows = []
    for lik in range(5, 0, -1):
        tds = []
        for imp in range(1, 6):
            ids = cells.get((lik, imp), [])
            lv = level(lik * imp)
            tip = _e(", ".join(ids)) if ids else ""
            content = f"{len(ids)}<small>{tip}</small>" if ids else ""
            tds.append(f'<td class="{lv}" title="{tip}">{content}</td>')
        rows.append(f'<tr><th class="row">{lik} {LIKELIHOOD_LABELS[lik]}</th>{"".join(tds)}</tr>')
    head = "".join(f"<th>{i}<br>{IMPACT_LABELS[i]}</th>" for i in range(1, 6))
    return (f'<div><h2>{_e(title)}</h2><table class="heat"><tr><th class="row">Likelihood ↓ / Impact →</th>'
            f'{head}</tr>{"".join(rows)}</table></div>')


def html_report(risks: list[Risk], org: Organisation, summary: dict, soa: list[SoaEntry]) -> str:
    top = ranked(risks)[:5]
    s = summary
    hc_before, hc_after = s["high_or_critical_inherent"], s["high_or_critical_residual"]
    above = [r for r in risks if r.residual.score > org.appetite.tolerable_max]
    kpis = [
        (s["risks"], "risks from incidents and failed controls"),
        (f"{hc_before} → {hc_after}", "high or critical, before → after planned treatment"),
        (f"{s['within_appetite_after_treatment']}/{s['risks']}", f"within appetite after treatment (score ≤ {org.appetite.tolerable_max})"),
        (len(above), "residual risks needing CEO acceptance"),
        (f"{s['soa']['applicable']}/{s['soa']['controls']}", "Annex A controls applicable"),
    ]
    kpi_html = "".join(f'<div class="kpi"><b>{_e(v)}</b><span>{_e(t)}</span></div>' for v, t in kpis)

    top_rows = []
    for r in top:
        treat = r.treatment + (f" + {r.secondary_treatment}" if r.secondary_treatment else "")
        top_rows.append(
            f"<tr><td>{r.id}</td><td>{_e(r.asset.name)}</td><td>{_e(r.threat.threat)}"
            f'<br><span class="note">{_e(r.source_type)}: {len(r.evidence)} evidence items</span></td>'
            f"<td>{r.inherent.likelihood}×{r.inherent.impact} {_badge(r.inherent.score)}</td>"
            f"<td>{_e(treat)}</td>"
            f"<td>{r.residual.likelihood}×{r.residual.impact} {_badge(r.residual.score)}</td>"
            f"<td>{_e(r.asset.owner)}</td><td>{r.treatment_due}</td></tr>"
        )

    treat_rows = []
    for t in TREATMENTS:
        primary = s["treatments"][t]
        sec = s["secondary_treatments"].get(t, 0)
        ids = [r.id for r in risks if r.treatment == t or r.secondary_treatment == t]
        label = f"{primary}" + (f" + {sec} as secondary" if sec else "")
        treat_rows.append(f"<tr><td>{t}</td><td>{label}</td><td class='note'>{_e(', '.join(ids))}</td></tr>")

    if above:
        decisions = "".join(
            f"<li><b>{r.id}</b> {_e(r.asset.name)}: target residual {_badge(r.residual.score)} stays above appetite. "
            f"Needs {_e(r.approval)} or further treatment.</li>" for r in above
        )
    else:
        decisions = "<li>None. Every risk reaches appetite once the planned treatment is in place.</li>"

    status = ", ".join(f"{v} {k}" for k, v in s["soa"]["status"].items())
    themes = " · ".join(
        f"{t.split()[0]} {v['applicable']}/{v['controls']}" for t, v in s["soa"]["by_theme"].items()
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Risk Report</title><style>{CSS}</style></head>
<body><main>
<h1>Information security risk report</h1>
<p class="sub">{_e(org.name)} · assessment {org.assessment_date} · ISO/IEC 27005 style 5×5 matrix · lab data, fictional organisation</p>
<p class="sub">{_e(org.statement)}</p>
<div class="kpis">{kpi_html}</div>

<h2>Top 5 risks</h2>
<div class="scroll"><table><tr><th>ID</th><th>Asset</th><th>Threat</th><th>Inherent L×I</th><th>Treatment</th><th>Target residual</th><th>Owner</th><th>Due</th></tr>
{"".join(top_rows)}</table></div>

<div class="maps">{_heatmap(risks, "inherent", "Heat map: inherent")}{_heatmap(risks, "residual", "Heat map: target residual")}</div>

<div class="cols">
<div><h2>Treatment summary</h2><table><tr><th>Option</th><th>Risks</th><th>Which</th></tr>{"".join(treat_rows)}</table></div>
<div><h2>Decisions needed</h2><ul>{decisions}</ul>
<h2>Statement of Applicability</h2>
<p>{s['soa']['controls']} Annex A controls: <b>{s['soa']['applicable']} applicable</b>, {s['soa']['not_applicable']} not applicable;
{s['soa']['linked_to_risks']} selected to treat a risk. {themes}.</p><p class="note">Applicable controls: {status}.</p></div>
</div>

<footer>Generated by RiskLedger from: {_e("; ".join(s["inputs"]["files"]))}.
Incident evidence is lab sample data from NightWatch SOC and LogSentinel; configuration findings come from a SAMPLE ControlWatch file until the real scan is plugged in.
Target residual scores assume the planned treatment is implemented. Full detail: risk-register.csv, statement-of-applicability.csv.</footer>
</main></body></html>
"""


def write_all(out_dir: Path, risks: list[Risk], org: Organisation, soa: list[SoaEntry], summary: dict) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "register": out_dir / "risk-register.csv",
        "soa": out_dir / "statement-of-applicability.csv",
        "html": out_dir / "management-report.html",
        "md": out_dir / "management-report.md",
        "summary": out_dir / "run-summary.json",
    }
    write_csv(paths["register"], REGISTER_COLUMNS, register_rows(risks, org))
    write_csv(paths["soa"], SOA_COLUMNS, soa_rows(soa))
    paths["html"].write_text(html_report(risks, org, summary, soa), encoding="utf-8")
    paths["md"].write_text(markdown_report(risks, org, summary, soa), encoding="utf-8")
    paths["summary"].write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return list(paths.values())
