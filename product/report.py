"""Rapport d'incident : un fichier Markdown (pour l'humain) et un fichier JSON (pour les machines)."""

from pathlib import Path

from product.schemas import Incident


def clean(text: str) -> str:
    """Les noms d'utilisateurs viennent de l'attaquant : on retire les ` pour ne pas casser le Markdown."""
    return text.replace("`", "")


def build_report(incident: Incident) -> str:
    """Construit le texte Markdown du rapport."""
    alert = incident.alert
    analysis = incident.analysis
    action = incident.proposed_action

    lines = []
    lines.append(f"# Rapport d'incident {incident.incident_id}")
    lines.append("")
    lines.append(f"- Date : {incident.created_at.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append(f"- Gravité : {alert.severity}")
    lines.append("")
    lines.append("## Alerte")
    lines.append(f"- IP source : {alert.source_ip}")
    lines.append(f"- Machine : {alert.host_name}")
    lines.append(f"- Échecs SSH : {alert.failure_count}")
    lines.append(f"- Connexion réussie après les échecs : {alert.success_after_failures}")
    usernames = []
    for name in alert.usernames:
        usernames.append(f"`{clean(name)}`")
    lines.append(f"- Utilisateurs essayés : {', '.join(usernames)}")
    lines.append(f"- Période : {alert.first_seen} → {alert.last_seen}")
    lines.append("")
    lines.append("## Analyse (LLM + RAG)")
    lines.append(f"- Technique : {analysis.attack_technique_id} {analysis.attack_technique_name}")
    lines.append(f"- Technique vérifiée dans le RAG : {analysis.technique_verified}")
    lines.append(f"- Confiance : {analysis.confidence}")
    lines.append(f"- Compromission probable : {analysis.compromise_likely}")
    lines.append("")
    lines.append(analysis.summary)
    lines.append("")
    lines.append("## Décision")
    lines.append(f"- Action proposée : bloquer {action.ip} sur {action.host_name}")
    lines.append(f"- Raison : {action.reason}")
    lines.append(f"- Décision de l'analyste : {incident.decision}")
    if incident.action_result is None:
        lines.append("- Exécution : aucune (blocage refusé)")
    else:
        lines.append(f"- Réponse du host agent : {incident.action_result}")
    lines.append("")
    return "\n".join(lines)


def save_report(incident: Incident, reports_dir: str) -> str:
    """Écrit INC-xxx.md et INC-xxx.json dans reports_dir et renvoie le chemin du .md."""
    folder = Path(reports_dir)
    folder.mkdir(exist_ok=True)
    markdown_path = folder / f"{incident.incident_id}.md"
    json_path = folder / f"{incident.incident_id}.json"
    markdown_path.write_text(build_report(incident), encoding="utf-8")
    json_path.write_text(incident.model_dump_json(indent=2), encoding="utf-8")
    return str(markdown_path)