"""Point d'entrée : détecte les attaques, puis traite chaque incident avec le graphe."""

from langgraph.types import Command

from product.agents.detection import run_detection
from product.graph.workflow import build_graph
from product.schemas import Alert

def ask_human() -> bool:
    """Demande l'accord de l'analyste"""
    answer=input("Valider ce blocage ? (oui/non):")
    return answer.strip().lower() == "oui"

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

def handle_alert(graph, alert: Alert) -> str:
    """Fait passer une alerte dans le graphe et renvoie la décision."""
    # thread_id identifie l'incident : il permet de reprendre le bon graphe après la pause
    thread = {"configurable": {"thread_id": alert.alert_id}}
    #1 er appel :le graphe avance jusqu a interrupt()
    state=graph.invoke({"alert": alert}, thread)
    show_incident(state)

    #2eme appel : le graphe reprend avec la reponse de l'analyste
    final_state=graph.invoke(Command(resume=ask_human()),thread)
    return final_state["decision"]


def main() -> None:
    alerts = run_detection()
    if not alerts:
        print("Aucune alerte.")
        return

    graph = build_graph()
    for alert in alerts:
        print(f"=== Alerte {alert.source_ip} ({alert.severity}) : analyse en cours (1 à 3 min)...")
        decision = handle_alert(graph, alert)
        if decision == "approved":
            print("Décision : blocage APPROUVÉ (l'exécution arrive en J6-J7, rien n'est bloqué pour l'instant)")
        else:
            print("Décision : blocage REFUSÉ, aucune action")


if __name__ == "__main__":
    main()     
