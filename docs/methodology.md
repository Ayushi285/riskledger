# Risk methodology

RiskLedger follows the ISO/IEC 27001:2022 clause 6.1.2 risk assessment process
(identify, analyse, evaluate) and clause 6.1.3 risk treatment, using the vocabulary of
ISO/IEC 27005. Every rule below is implemented in `src/riskledger/scoring.py` or
`src/riskledger/register.py` and covered by a test in `tests/`.

## Why risk, not raw severity

My paper, *Cross-Cloud Vulnerability Classification and Risk Prioritization Using Machine
Learning*, argues for ranking findings by risk rather than by the severity label a tool
gives them. RiskLedger applies the same idea to SOC output. A SIEM rates an alert by how
alarming the event looks. A risk owner needs to know how likely the scenario is **for this
asset** and how much it would hurt **this business**.

The committed run shows the difference. LogSentinel rated the RDP brute force against `DC01`
as a MEDIUM incident (score 6, sixth of its seven incidents). In RiskLedger it is **RISK-018,
Critical (4 x 5 = 20)**, because the target is the domain controller that holds every staff
identity (CIA 5/5/5). Severity describes the event. Risk describes what it means for the
business.

## 1. Risk identification (6.1.2 c)

A risk is one **scenario**: *asset x threat x vulnerability*. Evidence is grouped into
scenarios like this:

| Evidence | Asset | Threat / vulnerability |
|---|---|---|
| SOC alert (LogSentinel, NightWatch SOC) | host in the alert, resolved through `aliases` in the inventory | ATT&CK technique matched to `techniques` in `data/threat-catalogue.yaml` |
| Failed ControlWatch check | `asset` field (or the scan `host`) | keyword in the check title matched to `controlwatch_keywords`; no match: grouped per asset and primary Annex A control (first control the check names) into one "insecure configuration" risk |

* Alerts reported by an **observer** (IDS sensor, SIEM) are attributed to the attacked host
  in the same incident, not to the sensor.
* NightWatch SOC alerts without an ATT&CK technique (keepalives, PAM sessions, dpkg) are
  background noise and are skipped.
* All evidence for the same *(asset, threat)* pair becomes **one** risk, so 46 failed SSH
  logins, a successful login and nine failed SSH, password and lockout checks produce one credential-attack risk
  with every source listed.
* The **risk owner** is the asset owner from the inventory (6.1.2 c 2).

## 2. Risk analysis: the 5 x 5 matrix (6.1.2 d)

### Likelihood (1 to 5)

Likelihood is based on evidence, not opinion. The highest applicable rule wins.

| Score | Label | From incidents (what the SOC saw) | From control failures (no attack seen) |
|---|---|---|---|
| 5 | Almost certain | The threat **succeeded** in the lab: an alert shows an achieved objective (valid login after brute force, SQL injection returning data, account or web shell created, C2 contact, logs cleared) | critical failure on an internet-facing asset |
| 4 | Likely | Attempted, at least one **high or critical** alert, no sign of success | critical failure, or high failure on an internet-facing asset |
| 3 | Possible | Attempted, two or more medium/low events | high failure, or medium on an internet-facing asset |
| 2 | Unlikely | A single medium/low event | medium failure, or low on an internet-facing asset |
| 1 | Rare | n/a | low failure |

Control failures start at low=1, medium=2, high=3, critical=4 and get **+1 if the asset is
internet-facing**. If the same risk has **both** attack evidence and a failed control, add
**+1** (an attacker is already trying the door we know is unlocked). The result is capped at 5.

Which alerts count as "success" is listed in each importer (`SUCCESS_RULES`) with a comment
per rule, so it can be challenged and changed.

### Impact (1 to 5)

| Score | Label | Meaning for Kestrel (fictional) |
|---|---|---|
| 5 | Severe | Breach of customer PII or identity store; regulator notification; business stops |
| 4 | Major | Compromise of a production system; customer-visible outage over a day |
| 3 | Moderate | Single internal system affected; limited data exposure; recoverable within a day |
| 2 | Minor | Short disruption, no sensitive data |
| 1 | Negligible | No noticeable effect |

Each asset has a business value for **C**onfidentiality, **I**ntegrity and **A**vailability on
that scale (`data/inventory.yaml`). Impact is the **highest value among the properties the
threat harms** (`affects` in the catalogue).

* `reaches_data: true` (only web-application exploitation in the catalogue): the threat's
  objective is the data, so the C/I values of `linked_data` assets also count. web01 links to
  the customer database, so SQL injection is scored at impact 5, not 4.
* Other threats are scored on the host itself. This avoids counting the same customer-data
  breach several times along one attack chain.
* `impact_modifier` adjusts a threat that only enables other attacks (reconnaissance: -1).

### Risk score and level

`score = likelihood x impact` (1 to 25).

| Score | Level |
|---|---|
| 1 to 4 | Low |
| 5 to 9 | Medium |
| 10 to 16 | High |
| 20 to 25 | Critical |

Ranking (top 5 in the report): score, then impact, then likelihood, then risk ID.

## 3. Risk evaluation: appetite (6.1.2 a, e)

Defined in `data/organisation.yaml`:

* **Accept threshold**: score 4 or lower is accepted without treatment.
* **Appetite**: a residual score of **9 or lower** is within appetite, with the risk owner's
  sign-off and quarterly review.
* **Outside appetite**: any residual score of 10 or more needs written acceptance by the CEO.
* **Deadlines** to implement treatment, from the assessment date: critical 14 days, high 30,
  medium 90, low 365.

## 4. Risk treatment (6.1.3)

The four ISO 27005 options are chosen by fixed rules, in this order:

1. **Accept** if the inherent score is 4 or lower.
2. **Avoid** if the exposure comes from something the business does not need (`avoidable`,
   e.g. the HTTP TRACE method and unneeded Apache modules on the web server): remove it. Residual likelihood becomes 1, and
   impact is kept so the register still shows what was at stake.
3. **Accept** a Medium risk (5 to 9) when its mitigation is not low cost. It is already
   within appetite, and the owner signs it off.
4. **Mitigate** everything else: apply the catalogue's actions and the ControlWatch
   remediation. Residual = likelihood minus `likelihood_reduction`, impact minus
   `impact_reduction` (floor 1).
5. **Transfer** as a *secondary* option when the mitigated residual is still above appetite
   and the catalogue has a transfer option (cyber insurance for the customer-data breach).
   It reduces impact by `transfer.impact_reduction`.

If a risk is still above appetite after all of this, the register says so and names the CEO
as approver. Nothing is forced under the line.

The reductions in the catalogue are estimates of control effect. For example, key-only SSH
plus MFA plus source restriction removes most password-guessing opportunity (likelihood -3).
They are deliberately coarse and easy to argue with. Residual scores are **targets**: they
assume the treatment is implemented, and they should be checked again with evidence (for
example a `remediated` ControlWatch scan) before the risk is closed.

## 5. Controls and the Statement of Applicability (6.1.3 b to d)

* Each catalogue threat lists the Annex A controls that treat it. Controls named in
  ControlWatch findings (`iso27001`) are added to the risk.
* The SoA covers all **93** ISO/IEC 27001:2022 Annex A controls (A.5 Organizational 37,
  A.6 People 8, A.7 Physical 14, A.8 Technological 34). For each one: applicable yes/no,
  justification, implementation status, the risks it treats and ControlWatch evidence.
* Baseline applicability and status come from `data/soa-baseline.yaml` (the organisation's
  own decisions, e.g. legal requirements). At build time RiskLedger:
  * appends "Selected to treat RISK-..." to the justification of every control a risk needs;
  * marks a control applicable (status planned) if a risk needs it but the baseline excluded
    it, and prints a warning;
  * lowers "implemented" to "partially implemented" when a ControlWatch check for that control
    failed.

## Known simplifications

* One likelihood scale for all threats; no threat-actor modelling.
* Control effectiveness is a catalogue estimate, not measured.
* The asset CIA values and SoA baseline describe a fictional organisation.
