"""Graphe LangGraph d'un incident : investigation -> proposition -> validation humaine."""

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from datetime import datetime, timezone
from product import config
from product.agents.investigation import investigate
from product.graph.state import IncidentState
from product.agents.response import execute_action
from product.schemas import Alert, Analysis, ProposedAction,Incident
from product.report import save_report

def investigation_node(state: IncidentState) -> dict:
    """Fait analyser l'alerte par l'agent d'investigation (RAG + LLM)."""
    return {"analysis": investigate(state["alert"])}


def propose_action_node(state: IncidentState) -> dict:
    """Prépare l'action à valider.

    Sécurité : l'IP vient de l'alerte (notre règle de détection), jamais du texte du LLM.
    """
    alert = state["alert"]
    action = ProposedAction(
        ip=alert.source_ip,
        host_name=alert.host_name,
        reason=f"{alert.failure_count} échecs de connexion SSH (gravité {alert.severity})",
    )
    return {"proposed_action": action}


def human_review_node(state: IncidentState) -> dict:
    """Met le graphe en pause jusqu'à la réponse de l'analyste.

    À la reprise, LangGraph relance ce nœud depuis le début et interrupt() renvoie la réponse.
    On ne fait donc rien d'autre ici, pour ne pas exécuter deux fois le même travail.
    """
    answer = interrupt(state["proposed_action"].model_dump())

    # Seul True vaut accord : toute autre réponse est un refus
    if answer is True:
        return {"decision": "approved"}
    return {"decision": "rejected"}

def route_after_review(state:IncidentState)->str:
    """choisit le nouveau suivant"""
    if state["decision"]=="approved":
        return "response"
    return "report" 

def response_node(state:IncidentState)->dict:
    """Envoie l'ordre de blocage au host agent"""
    result=execute_action(state["proposed_action"],state["incident_id"])
    return {"action_result":result}

def report_node(state: IncidentState) -> dict:
    """Rassemble tout l'incident et écrit le rapport (aussi quand le blocage est refusé)."""
    incident = Incident(
        incident_id=state["incident_id"],
        created_at=datetime.now(timezone.utc),
        alert=state["alert"],
        analysis=state["analysis"],
        proposed_action=state["proposed_action"],
        decision=state["decision"],
        action_result=state.get("action_result"),
    )
    path = save_report(incident, config.REPORTS_DIR)
    return {"report_path": path}


def build_graph():
    """Assemble les nœuds et renvoie le graphe prêt à l'emploi."""
    graph = StateGraph(IncidentState)
    graph.add_node("investigation", investigation_node)
    graph.add_node("propose_action", propose_action_node)
    graph.add_node("human_review", human_review_node)
    graph.add_node("response", response_node)
    graph.add_node("report", report_node)

    graph.add_edge(START, "investigation")
    graph.add_edge("investigation", "propose_action")
    graph.add_edge("propose_action", "human_review")
    graph.add_conditional_edges("human_review", route_after_review, ["response", "report"])
    graph.add_edge("response", "report")
    graph.add_edge("report", END)

    # Le checkpointer sauvegarde l'état pendant la pause : sans lui, interrupt() ne marche pas.
    # On lui déclare nos modèles Pydantic pour qu'il accepte de les relire.
    serializer = JsonPlusSerializer(allowed_msgpack_modules=[Alert, Analysis, ProposedAction])
    return graph.compile(checkpointer=InMemorySaver(serde=serializer))
