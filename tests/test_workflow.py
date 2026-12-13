import pytest
from langgraph.types import Command

from product import main
from product.graph import workflow
from product.schemas import Alert, Analysis

THREAD = {"configurable": {"thread_id": "test"}}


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


@pytest.fixture
def graph(monkeypatch):
    """Un graphe neuf pour chaque test, sans Ollama ni PostgreSQL."""
    monkeypatch.setattr(workflow, "investigate", fake_investigate)
    return workflow.build_graph()


def test_graph_stops_before_decision(graph):
    state = graph.invoke({"alert": make_alert()}, THREAD)
    assert "__interrupt__" in state
    assert "decision" not in state


def test_ip_comes_from_alert_not_llm(graph):
    state = graph.invoke({"alert": make_alert()}, THREAD)
    assert state["proposed_action"].ip == "192.168.56.20"


def test_approval(graph):
    graph.invoke({"alert": make_alert()}, THREAD)
    state = graph.invoke(Command(resume=True), THREAD)
    assert state["decision"] == "approved"


@pytest.mark.parametrize("answer", [False, "non", "oui", 1])
def test_anything_but_true_is_rejected(graph, answer):
    graph.invoke({"alert": make_alert()}, THREAD)
    state = graph.invoke(Command(resume=answer), THREAD)
    assert state["decision"] == "rejected"


@pytest.mark.parametrize("typed, expected", [("oui", True), (" OUI ", True), ("non", False), ("", False), ("o", False)])
def test_ask_human_accepts_only_oui(monkeypatch, typed, expected):
    monkeypatch.setattr("builtins.input", lambda prompt: typed)
    assert main.ask_human() is expected


def test_handle_alert_end_to_end(graph, monkeypatch):
    monkeypatch.setattr(main, "ask_human", lambda: True)
    assert main.handle_alert(graph, make_alert()) == "approved"
