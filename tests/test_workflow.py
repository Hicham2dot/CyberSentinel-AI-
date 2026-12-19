import pytest
from langgraph.types import Command

from product import main
from product.graph import workflow
from product.schemas import Alert, Analysis

THREAD = {"configurable": {"thread_id": "test"}}
INCIDENT_ID = "INC-TEST"


def make_alert():
    return Alert(
        alert_id="ALERT-1",
        source_ip="192.168.56.20",
        host_name="victim-linux",
        failure_count=48,
        success_after_failures=False,
        usernames=["admin", "root"],
        first_seen="2026-12-07T14:02:11Z",
        last_seen="2026-12-07T14:03:40Z",
        severity="high",
    )


def fake_investigate(alert):
    """Remplace le LLM. L'IP citée dans le texte est fausse exprès."""
    return Analysis(
        summary="Brute force from 10.0.0.1",
        attack_technique_id="T1110",
        attack_technique_name="Brute Force",
        evidence=["48 failed attempts"],
        recommended_actions=["Block 10.0.0.1"],
        confidence="high",
        compromise_likely=False,
        technique_verified=True,
    )


# Liste des ordres « envoyés » : permet de vérifier qu'aucun ordre ne part sans accord
sent_orders = []


def fake_execute_action(action, incident_id):
    """Remplace l'envoi réseau au host agent."""
    sent_orders.append(action.ip)
    return {"status": "applied", "mode": "simulation"}


@pytest.fixture
def graph(monkeypatch, tmp_path):
    """Un graphe neuf pour chaque test, sans Ollama, PostgreSQL ni host agent."""
    sent_orders.clear()
    monkeypatch.setattr(workflow, "investigate", fake_investigate)
    monkeypatch.setattr(workflow, "execute_action", fake_execute_action)
    monkeypatch.setattr(workflow.config, "REPORTS_DIR", str(tmp_path))
    return workflow.build_graph()


def start(graph):
    """Lance le graphe jusqu'à la pause."""
    return graph.invoke({"alert": make_alert(), "incident_id": INCIDENT_ID}, THREAD)


def test_graph_stops_before_decision(graph):
    state = start(graph)
    assert "__interrupt__" in state
    assert "decision" not in state


def test_ip_comes_from_alert_not_llm(graph):
    state = start(graph)
    assert state["proposed_action"].ip == "192.168.56.20"


def test_approval(graph):
    start(graph)
    state = graph.invoke(Command(resume=True), THREAD)
    assert state["decision"] == "approved"
    assert sent_orders == ["192.168.56.20"]
    assert state["action_result"]["status"] == "applied"


@pytest.mark.parametrize("answer", [False, "non", "oui", 1])
def test_anything_but_true_is_rejected(graph, answer):
    start(graph)
    state = graph.invoke(Command(resume=answer), THREAD)
    assert state["decision"] == "rejected"
    # Refus : aucun ordre envoyé, mais un rapport quand même
    assert sent_orders == []
    assert "action_result" not in state
    assert state["report_path"].endswith("INC-TEST.md")


def test_no_order_before_decision(graph):
    start(graph)
    assert sent_orders == []


def test_report_is_written_after_approval(graph, tmp_path):
    start(graph)
    graph.invoke(Command(resume=True), THREAD)
    report = (tmp_path / "INC-TEST.md").read_text(encoding="utf-8")
    assert "192.168.56.20" in report
    assert "approved" in report
    assert (tmp_path / "INC-TEST.json").exists()


@pytest.mark.parametrize("typed, expected", [("oui", True), (" OUI ", True), ("non", False), ("", False), ("o", False)])
def test_ask_human_accepts_only_oui(monkeypatch, typed, expected):
    monkeypatch.setattr("builtins.input", lambda prompt: typed)
    assert main.ask_human() is expected


def test_handle_alert_end_to_end(graph, monkeypatch):
    monkeypatch.setattr(main, "ask_human", lambda: True)
    final_state = main.handle_alert(graph, make_alert(), INCIDENT_ID)
    assert final_state["decision"] == "approved"
    assert sent_orders == ["192.168.56.20"]


def test_make_incident_id():
    incident_id = main.make_incident_id(2)
    assert incident_id.startswith("INC-")
    assert incident_id.endswith("-2")