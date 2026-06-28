from collections import Counter

from conftest import DATA, failure, incident
from riskledger import register, soa
from riskledger.config import load_annex_a


def test_annex_a_has_93_controls_in_four_themes():
    controls = load_annex_a()
    assert len(controls) == 93
    assert len({c.id for c in controls}) == 93
    counts = Counter(c.theme for c in controls)
    assert counts == {
        "Organizational controls": 37,
        "People controls": 8,
        "Physical controls": 14,
        "Technological controls": 34,
    }


def test_annex_a_spot_check_names():
    names = {c.id: c.name for c in load_annex_a()}
    assert names["A.5.7"] == "Threat intelligence"
    assert names["A.5.23"] == "Information security for use of cloud services"
    assert names["A.7.4"] == "Physical security monitoring"
    assert names["A.8.9"] == "Configuration management"
    assert names["A.8.16"] == "Monitoring activities"
    assert names["A.8.28"] == "Secure coding"


def test_catalogue_controls_exist(real_data):
    known = {c.id for c in load_annex_a()}
    _, _, catalogue = real_data
    for threat in catalogue:
        assert set(threat.annex_a) <= known, threat.key


def test_incident_matches_by_technique_and_failure_by_keyword(real_data):
    _, _, catalogue = real_data
    assert register.match_threat(incident(technique="T1190"), catalogue).key == "web-app-exploitation"
    assert register.match_threat(failure(), catalogue).key == "credential-attack"
    # keyword must be a whole word: "updates" should not match "sshd"
    assert register.match_threat(failure(title="Ensure unattended-upgrades is on"), catalogue).key == "unpatched-software"
    assert register.match_threat(failure(title="Ensure AppArmor is enforcing"), catalogue) is None


def test_observer_alerts_are_attributed_to_attacked_host(real_data):
    _, assets, _ = real_data
    from riskledger.config import AssetResolver
    from riskledger.models import Evidence

    ev = Evidence(kind="incident", source="s", ref="r", title="IDS", host="sensor01", severity="medium",
                  technique="T1595.002", context_hosts=("sensor01", "web01"))
    assert register.resolve_asset(ev, AssetResolver(assets)).id == "AST-01"


def test_incident_and_failure_on_same_scenario_merge(real_data):
    org, assets, catalogue = real_data
    built = register.build([incident(success=True), failure()], catalogue, assets, org)
    assert len(built.risks) == 1
    risk = built.risks[0]
    assert risk.source_type == "incident + control failure"
    assert "A.8.5" in risk.controls


def test_unmatched_failures_group_by_primary_control(real_data):
    org, assets, catalogue = real_data
    evs = [failure(title="Ensure AppArmor is enforcing"), failure(title="ASLR is fully enabled")]
    built = register.build(evs, catalogue, assets, org)
    assert len(built.risks) == 1
    assert built.risks[0].threat.key == "config-A.8.5"
    assert len(built.risks[0].evidence) == 2


def test_controlwatch_component_assets_resolve(real_data):
    from riskledger.config import AssetResolver

    _, assets, _ = real_data
    resolver = AssetResolver(assets)
    assert resolver.resolve("web01/sshd").id == "AST-01"
    assert resolver.resolve("web01/apache2").id == "AST-01"
    assert resolver.resolve("nohost/sshd") is None


def test_real_scan_checks_map_to_expected_scenarios(real_data):
    _, _, catalogue = real_data
    cases = {
        "SSH root login is disabled": "credential-attack",
        "Failed logins lock the account (pam_faillock, deny <= 5)": "credential-attack",
        "Web root is not writable by the web server user": "persistence",
        "Host firewall is active with default deny inbound": "command-and-control",
        "auditd is installed": "log-tampering",
        "Automatic security updates are enabled": "unpatched-software",
    }
    for title, key in cases.items():
        assert register.match_threat(failure(title=title), catalogue).key == key, title


def test_soa_baseline_covers_all_controls_and_links_risks(real_data):
    org, assets, catalogue = real_data
    built = register.build([incident(success=True)], catalogue, assets, org)
    entries, warnings = soa.build(DATA / "soa-baseline.yaml", built.risks, [])
    assert len(entries) == 93
    a85 = next(e for e in entries if e.control.id == "A.8.5")
    assert a85.linked_risks == [built.risks[0].id]
    excluded = [e for e in entries if not e.applicable]
    assert all(e.justification for e in excluded)
    assert warnings == []
