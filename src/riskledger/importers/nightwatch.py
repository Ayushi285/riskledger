"""Import the nightwatch-soc SOC console export (dashboard/data.js).

The file is `window.SOC_DATA = {...};` written by dashboard/export_alerts.py, either from the
Wazuh indexer or with --sample. Alerts are grouped per (rule, agent) so 46 sshd failures become
one piece of evidence with count=46.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from ..models import Evidence
from . import ImportResult, SourceInfo

# Wazuh rules whose alert means the attacker achieved something, not just tried:
# valid login, data returned, account / key / file / listener created, C2 reached, logs altered.
SUCCESS_RULES = {
    "100101",  # successful SSH login after brute force
    "100110",  # SQL injection returned HTTP 200
    "100102",  # new local user
    "100103",  # user added to sudo
    "100104",  # authorized_keys modified
    "100105",  # web shell dropped
    "100121",  # C2 domain resolved / port 4444
    "100200",  # new listening port
    "591",  # log file size reduced
}


def _load(path: Path) -> dict:
    text = path.read_text(encoding="utf-8").strip()
    if path.suffix == ".js":
        start, end = text.index("{"), text.rindex("}")
        text = text[start : end + 1]
    return json.loads(text)


def load(path: Path, source: SourceInfo) -> ImportResult:
    data = _load(path)
    result = ImportResult(meta={"sample": bool(data.get("sample")), "generated": data.get("generated")})
    if data.get("sample"):
        result.warnings.append(f"{source.file}: marked sample=true by export_alerts.py (lab sample data)")

    incidents = data.get("incidents", [])
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    skipped = 0
    for alert in data.get("alerts", []):
        if not alert.get("mitre"):
            skipped += 1  # background noise (keepalives, PAM sessions, dpkg) has no technique
            continue
        groups[(alert["rule"], alert["agent"])].append(alert)
    result.meta.update(alerts=len(data.get("alerts", [])), noise_skipped=skipped)

    playbooks = source.url("playbooks/")
    for (rule, agent), alerts in sorted(groups.items()):
        first = min(alerts, key=lambda a: a["ts"])
        inc = next(
            (i for i in incidents if i.get("host") == agent and i.get("attacker") == first.get("srcip")),
            None,
        )
        ref = f"nightwatch-soc {inc['id'] if inc else 'alerts'} / Wazuh rule {rule}"
        if first.get("playbook"):
            ref += f" ({first['playbook']})"
        result.evidence.append(
            Evidence(
                kind="incident",
                source=source.name,
                ref=ref,
                title=first["desc"],
                host=agent,
                severity=first.get("severity", "low"),
                link=playbooks if first.get("playbook") else source.url(),
                technique=first["mitre"],
                count=len(alerts),
                success=rule in SUCCESS_RULES,
                first_seen=first["ts"],
            )
        )
    return result
