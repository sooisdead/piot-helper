import json

import pytest

from piothelper import diagnose, firewall, fixes


@pytest.fixture
def firewall_state(tmp_path):
    exe = tmp_path / "ESM Control.exe"
    exe.touch()
    return {
        "services": [{"Name": "esm-cm-123", "PathName": f'"{exe}" --service'}],
        "profiles": [{"Name": "Private", "Enabled": "True", "Outbound": "Block", "LocalRules": "True"}],
        "rules": [],
    }


def test_firewall_offers_scoped_outbound_rule_before_an_error(firewall_state, monkeypatch, cfg):
    monkeypatch.setattr(firewall, "_snapshot", lambda: firewall_state)
    calls = []
    monkeypatch.setattr(fixes, "ps", lambda script, arg: calls.append((script, json.loads(arg))))

    finding = diagnose.check_firewall(cfg)[0]
    assert finding.fix and finding.fix.needs_admin and calls == []
    finding.fix.run()
    script, rule = calls[0]
    assert rule["exe"] == next(iter(firewall._service_programs(firewall_state)))
    assert rule["profile"] == "Private" and rule["ports"] == [443, 19100, 19101]
    assert "-Direction Outbound -Action Allow" in script and "-Program $item.exe" in script


def test_firewall_reports_explicit_block_and_never_tries_to_override_it(firewall_state):
    firewall_state["rules"].append({
        "Name": "custom", "Label": "Block country range", "Profile": "Private, Public",
        "Action": "Block", "Program": "Any", "Protocol": "TCP", "Ports": ["19100-19120"],
    })
    row, = firewall.audit(firewall_state)
    assert row[0] == "warn" and "Block country range" in row[2] and row[3] is None


@pytest.mark.parametrize("outbound,local,level", [("Allow", "True", "info"), ("Block", "False", "warn")])
def test_firewall_does_not_offer_allow_if_unneeded_or_policy_disables_local_rules(firewall_state, outbound, local, level):
    firewall_state["profiles"][0].update(Outbound=outbound, LocalRules=local)
    row, = firewall.audit(firewall_state)
    assert row[0] == level and row[3] is None


def test_allow_is_idempotent_when_scoped_rule_is_already_active(firewall_state, monkeypatch):
    exe = next(iter(firewall._service_programs(firewall_state)))
    firewall_state["rules"].append({
        "Name": firewall._rule_name(exe, "Private"), "Label": "ESM", "Profile": "Private",
        "Action": "Allow", "Program": exe, "Protocol": "TCP", "Ports": list(firewall.PORTS),
    })
    monkeypatch.setattr(firewall, "_snapshot", lambda: firewall_state)
    monkeypatch.setattr(fixes, "ps", lambda *args: pytest.fail("unexpected write"))
    assert "уже активно" in firewall.allow(exe, "Private")
