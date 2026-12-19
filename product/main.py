"""Point d'entrée : détecte les attaques, puis traite chaque incident avec le graphe."""

from datetime import datetime, timezone

from langgraph.types import Command

from product.agents.detection import run_detection
from product.graph.workflow import build_graph
from product.schemas import Alert


def ask_human() -> bool:
    """Demande l'accord de l'analyste. Seul « oui » vaut accord."""
    answer = input("Valider ce blocage ? (oui/non) : ")
    return answer.strip().lower() == "oui"


def make_incident_id(number: int) -> str:
    """Identifiant unique : date et heure UTC + numéro de l'alerte, ex. INC-20261219-191307-1."""
    now = datetime.now(timezone.utc)
    return f"INC-{now.strftime('%Y%m%d-%H%M%S')}-{number}"


def show_incident(state: dict) -> None:
    """Affiche ce dont l'analyste a besoin pour décider."""
    analysis = state["analysis"]
    action = state["proposed_action"]

    print(f"\nRésumé     : {analysis.summary}")
    print(f"Technique  : {analysis.attack_technique_id} {analysis.attack_technique_name}")
    print(f"Vérifiée   : {analysis.technique_verified} (confiance {analysis.confidence})")
    print(f"Compromis  : {analysis.compromise_likely}")
    print("Recommandations du LLM :")
    for recommendation in analysis.recommended_actions:
        print(f"  - {recommendation}")
    print(f"\nACTION PROPOSÉE : bloquer {action.ip} sur {action.host_name}")
    print(f"Raison          : {action.reason}")


def handle_alert(graph, alert: Alert, incident_id: str) -> dict:
    """Fait passer une alerte dans le graphe et renvoie l'état final."""
    # thread_id identifie l'incident : il permet de reprendre le bon graphe après la pause
    thread = {"configurable": {"thread_id": incident_id}}

    # 1er appel : le graphe avance jusqu'à interrupt()
    state = graph.invoke({"alert": alert, "incident_id": incident_id}, thread)
    show_incident(state)

    # 2e appel : le graphe reprend avec la réponse de l'analyste, puis réponse et rapport
    return graph.invoke(Command(resume=ask_human()), thread)


def main() -> None:
    alerts = run_detection()
    if not alerts:
        print("Aucune alerte.")
        return

    graph = build_graph()
    number = 1
    for alert in alerts:
        incident_id = make_incident_id(number)
        print(f"=== {incident_id} : alerte {alert.source_ip} ({alert.severity}), analyse en cours (1 à 3 min)...")
        final_state = handle_alert(graph, alert, incident_id)

        if final_state["decision"] == "approved":
            print(f"Décision : blocage APPROUVÉ → host agent : {final_state['action_result']}")
        else:
            print("Décision : blocage REFUSÉ, aucune action")
        print(f"Rapport  : {final_state['report_path']}")
        number = number + 1


if __name__ == "__main__":
    main()
