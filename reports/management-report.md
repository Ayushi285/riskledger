# Information security risk report: Kestrel Analytics Ltd (fictional)

Assessment date 2026-12-02. Method: ISO/IEC 27005 style, 5x5 likelihood x impact (see docs/methodology.md). Lab data and a fictional organisation.

**Scope.** The customer analytics portal (public web server and customer database), the identity service, staff workstations and the security monitoring stack (Wazuh SIEM, Suricata IDS) whose lab telemetry comes from the nightwatch-soc and logsentinel projects.

## At a glance

| Measure | Before treatment | After planned treatment |
|---|---|---|
| Risks in register | 13 | 13 |
| Critical | 7 | 0 |
| High | 4 | 0 |
| Medium | 2 | 9 |
| Low | 0 | 4 |
| Within appetite (score <= 9) | 2 | 13 |

## Top 5 risks

| Risk | Asset | Threat | Inherent | Treatment | Target residual | Owner | Due |
|---|---|---|---|---|---|---|---|
| RISK-010 | web01 public web server | Exploitation of the public web application (SQL injection, path traversal) | 5x5=25 Critical | mitigate + transfer | 2x4=8 Medium | Head of Engineering | 2026-12-16 |
| RISK-013 | DC01 domain controller | Password guessing and spraying against remote login (SSH, RDP) | 4x5=20 Critical | mitigate | 1x5=5 Medium | IT Operations Lead | 2026-12-16 |
| RISK-001 | web01 public web server | Command-and-control traffic leaving a compromised host | 5x4=20 Critical | mitigate | 2x4=8 Medium | Head of Engineering | 2026-12-16 |
| RISK-003 | web01 public web server | Password guessing and spraying against remote login (SSH, RDP) | 5x4=20 Critical | mitigate | 2x4=8 Medium | Head of Engineering | 2026-12-16 |
| RISK-004 | web01 public web server | Tampering with or clearing of security logs to hide activity | 5x4=20 Critical | mitigate | 3x3=9 Medium | Head of Engineering | 2026-12-16 |

## Heat map: inherent risk

Number of risks per cell (likelihood rows, impact columns).

| Likelihood \ Impact | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| 5 Almost certain | M | H | **1** H | **5** C | **1** C |
| 4 Likely | L | M | H | H | **1** C |
| 3 Possible | L | M | **1** M | **3** H | H |
| 2 Unlikely | L | L | M | **1** M | H |
| 1 Rare | L | L | L | L | M |

Letters: band of the cell (L Low, M Medium, H High, C Critical).

## Heat map: target residual risk

Number of risks per cell (likelihood rows, impact columns).

| Likelihood \ Impact | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| 5 Almost certain | M | H | H | C | C |
| 4 Likely | L | M | H | H | C |
| 3 Possible | L | **1** M | **2** M | H | H |
| 2 Unlikely | L | L | M | **5** M | H |
| 1 Rare | L | L | L | **4** L | **1** M |

Letters: band of the cell (L Low, M Medium, H High, C Critical).

## Treatment summary

| Option | Risks | Meaning |
|---|---|---|
| mitigate | 11 | apply the controls listed in the register |
| transfer | 1 (secondary, after mitigation) | share the remaining impact (insurance, contract) |
| avoid | 1 | remove the component or activity that creates the risk |
| accept | 1 | owner signs off, monitored by the SOC |

### Decisions needed

- None: every risk reaches appetite once the planned treatment is in place.

## Statement of Applicability

93 Annex A controls: 89 applicable, 4 not applicable, 28 selected to treat at least one risk. Status of applicable controls: 54 implemented, 31 partially implemented, 2 planned, 2 not implemented.

Full SoA: `statement-of-applicability.csv`. Full register: `risk-register.csv`.

## Limitations

Fictional organisation; incident evidence comes from lab sample data (NightWatch SOC sample export, LogSentinel sample day); configuration findings come from a SAMPLE ControlWatch file until the real scan is plugged in. Residual scores are targets that assume the listed treatment is implemented.
