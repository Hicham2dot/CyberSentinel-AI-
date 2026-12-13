"""État partagé du graphe : les données qui passent d'un nœud à l'autre."""

from typing import Literal,TypedDict
from product.schemas import Alert,ProposedAction,Analysis

class IncidentState(TypedDict,total=False):
    """un état = un incident.total=False:les champs se remplissent au fil des noeuds"""


    alert:Alert
    analysis:Analysis
    proposed_action: ProposedAction
    decision:Literal["approved","rejected"]


