# RiskLedger

**Risk Register and Statement of Applicability**

Python, ISO/IEC 27005, ISO/IEC 27001:2022

RiskLedger turns raw alerts and failed controls into a register a manager can act on. It reads
the incidents from my two SOC labs, [NightWatch SOC](https://github.com/Ayushi285/nightwatch-soc)
(Wazuh + Suricata) and [LogSentinel](https://github.com/Ayushi285/logsentinel) (log detection
engine), plus configuration findings from ControlWatch. It then scores every scenario on a 5 x 5
likelihood x impact matrix, picks a treatment against a written risk appetite, and produces an
ISO/IEC 27001:2022 Statement of Applicability. The idea comes from my paper *Cross-Cloud
Vulnerability Classification and Risk Prioritization Using Machine Learning*: prioritise by risk
to the business, not by the severity label a tool gives an alert.

## Inputs and outputs

```mermaid
flowchart LR
  NW["NightWatch SOC<br/>dashboard/data.js<br/>Wazuh + Suricata alerts"] --> I
  LS["LogSentinel<br/>triage.json<br/>scored incidents"] --> I
  CW["ControlWatch findings<br/>controlwatch.findings/v1<br/>(SAMPLE for now)"] --> V["schema validation"] --> I
  I["importers<br/>Evidence records"] --> M["scenario mapping<br/>asset x threat x vulnerability"]
  INV[("inventory.yaml<br/>owners, CIA 1-5")] --> M
  CAT[("threat-catalogue.yaml<br/>ATT&CK + keywords,<br/>Annex A controls")] --> M
  M --> S["5x5 scoring<br/>appetite + treatment"]
  ORG[("organisation.yaml<br/>risk appetite")] --> S
  S --> R1["risk-register.csv"]
  S --> R2["management-report.html / .md<br/>top 5, heat maps, treatment"]
  S --> SOA["SoA builder<br/>93 Annex A controls"]
  BASE[("soa-baseline.yaml")] --> SOA
  SOA --> R3["statement-of-applicability.csv"]
```

| Input | File in this repo | Where it came from |
|---|---|---|
| NightWatch SOC alerts | `data/inputs/nightwatch-soc/data.js` | `dashboard/data.js` in nightwatch-soc @ `2c4961e`, copied unchanged. It is the repo's committed sample export (`export_alerts.py --sample`, labelled `sample: true`), modelled on the six scripted attacks: 173 alerts (83 ATT&CK-mapped, 90 background noise), one incident `INC-2026-014`. |
| LogSentinel incidents | `data/inputs/logsentinel/triage.json` | Produced by running LogSentinel @ `3536336` on its own bundled sample day: `uv run logsentinel analyze samples --year 2026 --json triage.json` (3,090 events, 17 alerts, 7 incidents; same incidents as its `docs/examples/triage.md`). |
| ControlWatch findings | `examples/controlwatch-baseline.sample.json` | **Sample** written for this repo in the exact `controlwatch.findings/v1` schema (18 checks on web01). ControlWatch is still being built; drop the real file in with `--controlwatch`. |
| Asset inventory | `data/inventory.yaml` | 7 assets of the fictional Kestrel Analytics Ltd, each with owner and CIA values. |

Provenance (repo, pinned commit, command) for every SOC input is in `data/inputs/sources.yaml`,
and each register row links back to its source records.

## Run it

```bash
uv sync
uv run riskledger build                       # writes reports/
uv run riskledger build --controlwatch path/to/real-controlwatch.json
uv run riskledger validate examples/controlwatch-baseline.sample.json
uv run pytest
```

Outputs in [`reports/`](reports/):

* [`risk-register.csv`](reports/risk-register.csv): one row per risk with asset, owner, threat,
  vulnerability, source records and links, inherent L x I, rationale, treatment, actions,
  Annex A controls, target residual, appetite check, approver and due date
* [`management-report.html`](reports/management-report.html) (self-contained, print-ready) and
  [`management-report.md`](reports/management-report.md): one page with the top 5 risks, inherent and
  residual heat maps, treatment summary and decisions needed
* [`statement-of-applicability.csv`](reports/statement-of-applicability.csv): all 93 Annex A controls
* [`run-summary.json`](reports/run-summary.json): the counts quoted below

## Results from the committed run

All numbers below come from `reports/run-summary.json`, produced by `uv run riskledger build` on
the inputs in this repo. A test (`tests/test_end_to_end.py`) rebuilds the reports and fails if
they differ from the committed ones.

* **41 evidence items** (14 NightWatch SOC alert groups, 17 LogSentinel alerts, 10 failed ControlWatch
  checks) became **13 risks**: 7 from incidents only, 3 from control failures only, 3 from both.
  No evidence was left unmapped.
* **Inherent:** 7 Critical, 4 High, 2 Medium, 0 Low, so **11 high or critical**.
* **Target residual after planned treatment:** 0 Critical, 0 High, 9 Medium, 4 Low, so **0 high or
  critical**, and all 13 within appetite (score 9 or lower). Total risk score 213 → 85.
* **Treatment:** 11 mitigate (1 of them with transfer to cyber insurance as a secondary option),
  1 avoid (remove unused rpcbind/avahi services), 1 accept (reconnaissance scanning, Medium 9).
* **Statement of Applicability:** 93 controls, **89 applicable, 4 not applicable** (A.7.6, A.7.11,
  A.7.12, A.8.30), 28 selected to treat at least one risk. Applicable controls: 54 implemented,
  31 partially implemented, 2 planned, 2 not implemented.

Top 5 by inherent risk:

| Risk | Asset | Threat | Inherent | Treatment | Target residual |
|---|---|---|---|---|---|
| RISK-010 | web01 web server | Web application exploitation (SQLi, path traversal) | 5 x 5 = 25 Critical | mitigate + transfer | 2 x 4 = 8 Medium |
| RISK-013 | DC01 domain controller | Password guessing against remote login (RDP) | 4 x 5 = 20 Critical | mitigate | 1 x 5 = 5 Medium |
| RISK-001 | web01 web server | Command-and-control traffic | 5 x 4 = 20 Critical | mitigate | 2 x 4 = 8 Medium |
| RISK-003 | web01 web server | Password guessing against SSH | 5 x 4 = 20 Critical | mitigate | 2 x 4 = 8 Medium |
| RISK-004 | web01 web server | Security log tampering | 5 x 4 = 20 Critical | mitigate | 3 x 3 = 9 Medium |

**Risk vs severity, in one example.** LogSentinel ranked the RDP brute force against DC01 sixth of
its seven incidents (MEDIUM, score 6). RiskLedger puts it second (RISK-013, Critical 20) because
the target is the domain controller (CIA 5/5/5). Same alert, different priority once the asset
is taken into account.

## Methodology in short

Full rules with tables: [`docs/methodology.md`](docs/methodology.md).

* **Scenario** = asset x threat x vulnerability. Alerts map to threats by MITRE ATT&CK technique,
  ControlWatch failures by keyword; all evidence for the same (asset, threat) merges into one
  risk. Risk owner = asset owner.
* **Likelihood** comes from evidence: 5 if the attack succeeded in the lab, 4 if attempted with a
  high/critical alert, 3 if attempted repeatedly, 2 for a single low event; control failures
  start at their severity (1 to 4), +1 if internet-facing; +1 when attacks hit a known failed control.
* **Impact** is the asset's highest CIA value among the properties the threat harms; only
  data-focused threats (SQL injection) also count the linked customer database.
* **Levels:** 1-4 Low, 5-9 Medium, 10-16 High, 20-25 Critical.
* **Appetite:** accept 4 or lower; residual 9 or lower is within appetite with owner sign-off;
  anything above needs the CEO.
* **Treatment rules:** accept low; avoid what the business does not need; accept Medium when the
  fix is not cheap; otherwise mitigate, and add transfer if mitigation alone cannot reach appetite.
* **SoA:** baseline decisions per control plus, at build time, linked risks and ControlWatch
  evidence (a failed check lowers "implemented" to "partially implemented").

## Repository layout

```
src/riskledger/
  importers/            nightwatch.py, logsentinel.py, controlwatch.py (schema validation)
  resources/            annex_a_2022.yaml (93 controls), controlwatch.findings.v1.schema.json
  config.py             organisation, inventory, threat catalogue loaders
  scoring.py            likelihood, impact, levels, appetite, treatment
  register.py           evidence -> scenarios -> risks
  soa.py                Statement of Applicability
  reports.py            CSV, HTML, Markdown, JSON outputs
  cli.py
data/                   organisation, inventory, threat catalogue, SoA baseline, SOC inputs
examples/               controlwatch-baseline.sample.json
docs/methodology.md
reports/                generated outputs (committed)
tests/                  scoring, treatment, schema validation, SoA, end-to-end
```

## Limitations

* **Fictional organisation.** Kestrel Analytics Ltd, its asset values, owners and SoA baseline
  are invented for the exercise.
* **Lab data.** The NightWatch SOC export is the repo's labelled sample data, and the LogSentinel
  incidents come from its synthetic sample day. The two labs are treated as telemetry from the
  same environment (both call the web server `web01`).
* **Sample ControlWatch input** until the real ControlWatch scan is plugged in. Its `cis_ref`
  values are best-effort references to the CIS Ubuntu 24.04 benchmark and should be taken from
  the real tool's output; two checks are marked as non-CIS hardening items.
* **Residual scores are targets.** They assume the planned treatment is implemented, and the
  control-effect estimates in the catalogue are coarse. A `remediated` ControlWatch scan is the
  intended way to check them.
* Every risk reaching appetite after treatment is the result of these inputs and estimates,
  not a guarantee; the rules are written so that a risk that cannot reach appetite would be
  shown as needing CEO acceptance.

## License

MIT
