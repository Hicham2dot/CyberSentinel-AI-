"""Graphe LangGraph d'un incident : investigation -> proposition -> validation humaine."""

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from product.agents.investigation import investigate
from product.graph.state import IncidentState
from product.schemas import Alert, Analysis, ProposedAction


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


def build_graph():
    """Assemble les nœuds et renvoie le graphe prêt à l'emploi."""
    graph = StateGraph(IncidentState)
    graph.add_node("investigation", investigation_node)
    graph.add_node("propose_action", propose_action_node)
    graph.add_node("human_review", human_review_node)

    graph.add_edge(START, "investigation")
    graph.add_edge("investigation", "propose_action")
    graph.add_edge("propose_action", "human_review")
    graph.add_edge("human_review", END)

    # Le checkpointer sauvegarde l'état pendant la pause : sans lui, interrupt() ne marche pas.
    # On lui déclare nos modèles Pydantic pour qu'il accepte de les relire.
    serializer = JsonPlusSerializer(allowed_msgpack_modules=[Alert, Analysis, ProposedAction])
    return graph.compile(checkpointer=InMemorySaver(serde=serializer))
