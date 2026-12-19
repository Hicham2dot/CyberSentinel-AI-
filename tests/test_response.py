"""Tests J7 : agent de réponse et rapport d'incident (sans réseau)."""

import json
import urllib.error

from product.agents import response
from product.report import build_report, save_report
from product.schemas import Alert, Analysis, Incident, ProposedAction


def make_action():
    return ProposedAction(ip="192.168.56.20", host_name="victim-linux", reason="48 échecs SSH")


def make_incident(decision="approved", action_result=None):
    alert = Alert(
        alert_id="ALERT-1",
        source_ip="192.168.56.20",
        host_name="victim-linux",
        failure_count=48,
        success_after_failures=False,
        usernames=["admin", "ro`ot"],
        first_seen="2026-12-07T14:02:11Z",
        last_seen="2026-12-07T14:03:40Z",
        severity="high",
    )
    analysis = Analysis(
        summary="Brute force SSH.",
        attack_technique_id="T1110",
        attack_technique_name="Brute Force",
        evidence=["48 échecs"],
        recommended_actions=["Bloquer l'IP"],
        confidence="high",
        compromise_likely=False,
        technique_verified=True,
    )
    return Incident(
        incident_id="INC-TEST",
        created_at="2026-12-07T14:05:00Z",
        alert=alert,
        analysis=analysis,
        proposed_action=make_action(),
        decision=decision,
        action_result=action_result,
    )


# --- agent de réponse ---

def test_execute_action_sends_signed_order(monkeypatch):
    sent = {}

    def fake_send_order(url, order):
        sent["url"] = url
        sent["order"] = order
        return {"status": "applied"}

    monkeypatch.setattr(response, "find_responder_url", lambda host_name: "http://agent:8700")
    monkeypatch.setattr(response, "send_order", fake_send_order)
    monkeypatch.setattr(response.config, "HOST_AGENT_SECRET", "secret")

    result = response.execute_action(make_action(), "INC-TEST")

    assert result == {"status": "applied"}
    assert sent["url"] == "http://agent:8700"
    assert sent["order"]["ip"] == "192.168.56.20"
    assert sent["order"]["incident_id"] == "INC-TEST"
    assert len(sent["order"]["signature"]) == 64


def test_execute_action_when_agent_is_down(monkeypatch):
    def fake_send_order(url, order):
        raise urllib.error.URLError("Connection refused")

    monkeypatch.setattr(response, "find_responder_url", lambda host_name: "http://agent:8700")
    monkeypatch.setattr(response, "send_order", fake_send_order)

    result = response.execute_action(make_action(), "INC-TEST")
    assert result["status"] == "error"


# --- rapport ---

def test_report_after_approval():
    report = build_report(make_incident("approved", {"status": "applied"}))
    assert "# Rapport d'incident INC-TEST" in report
    assert "192.168.56.20" in report
    assert "T1110" in report
    assert "'status': 'applied'" in report


def test_report_after_refusal():
    report = build_report(make_incident("rejected"))
    assert "aucune (blocage refusé)" in report


def test_attacker_usernames_cannot_break_markdown():
    report = build_report(make_incident())
    assert "`root`" in report


def test_save_report_writes_md_and_json(tmp_path):
    path = save_report(make_incident(), str(tmp_path))
    assert path.endswith("INC-TEST.md")
    data = json.loads((tmp_path / "INC-TEST.json").read_text(encoding="utf-8"))
    assert data["decision"] == "approved"
    assert data["alert"]["source_ip"] == "192.168.56.20"