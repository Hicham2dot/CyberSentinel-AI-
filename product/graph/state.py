"""État partagé du graphe : les données qui passent d'un nœud à l'autre."""

from typing import Literal, TypedDict

from product.schemas import Alert, Analysis, ProposedAction


class IncidentState(TypedDict, total=False):
    """Un état = un incident. total=False : les champs se remplissent au fil des nœuds."""

    incident_id: str
    alert: Alert
    analysis: Analysis
    proposed_action: ProposedAction
    decision: Literal["approved", "rejected"]
    action_result: dict
    report_path: str