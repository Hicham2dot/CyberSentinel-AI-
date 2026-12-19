"""Agent de réponse : exécute l'action validée par l'analyste via le host agent."""

import urllib.error

from product import config
from product.schemas import ProposedAction
from product.tools.host_client import build_order, find_responder_url, send_order


def execute_action(action: ProposedAction, incident_id: str) -> dict:
    """Envoie l'ordre block_ip signé au host agent de la machine et renvoie sa réponse.

    N'est appelée qu'après un « oui » de l'analyste (voir workflow.py).
    """
    responder_url = find_responder_url(action.host_name)
    order = build_order(action.ip, incident_id, config.HOST_AGENT_SECRET)
    try:
        return send_order(responder_url, order)
    except urllib.error.URLError as error:
        # Host agent éteint ou injoignable : on le note dans le rapport au lieu de planter
        return {"status": "error", "detail": f"host agent injoignable : {error.reason}"}