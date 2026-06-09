"""Import a LogSentinel JSON export (`logsentinel analyze ... --json triage.json`).

Each alert inside each correlated incident becomes one piece of evidence per target host.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Evidence
from . import ImportResult, SourceInfo

# LogSentinel rules whose alert shows an achieved objective rather than an attempt.
SUCCESS_RULES = {
    "LS-003",  # successful login after brute force
    "LS-005",  # local account created
    "LS-006",  # account added to admin group
    "LS-012",  # encoded PowerShell executed (process creation event 4688)
    "LS-013",  # security log cleared
}

# LS-015 passes Suricata signatures through without an ATT&CK id. Map the common ones.
SIGNATURE_TECHNIQUES = (
    ("ET SCAN", "T1595.002"),  # Active Scanning: Vulnerability Scanning
)


def load(path: Path, source: SourceInfo) -> ImportResult:
    data = json.loads(path.read_text(encoding="utf-8"))
    result = ImportResult(meta={"incidents": len(data["incidents"]), "alerts": data.get("alert_count")})
    link = source.url()
    for inc in data["incidents"]:
        inc_hosts = tuple(inc.get("iocs", {}).get("hosts") or ())
        for alert in inc["alerts"]:
            technique = (alert.get("attack") or {}).get("id")
            if not technique:
                technique = next(
                    (t for sig, t in SIGNATURE_TECHNIQUES if sig.lower() in alert["title"].lower()), None
                )
            if not technique:
                result.warnings.append(
                    f"logsentinel incident #{inc['id']} {alert['rule_id']}: no ATT&CK technique, skipped"
                )
                continue
            for host in alert.get("hosts") or inc_hosts or ("unknown",):
                result.evidence.append(
                    Evidence(
                        kind="incident",
                        source=source.name,
                        ref=f"logsentinel incident #{inc['id']} ({inc['entity']}) / {alert['rule_id']}",
                        title=alert["title"],
                        host=host,
                        severity=alert["severity"],
                        link=link,
                        technique=technique,
                        count=int(alert.get("count", 1)),
                        success=alert["rule_id"] in SUCCESS_RULES,
                        first_seen=alert.get("first"),
                        context_hosts=inc_hosts,
                    )
                )
    return result
