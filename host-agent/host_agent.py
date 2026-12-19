"""Host agent : petit serveur installé sur la machine surveillée.

Il n'exécute qu'une action, block_ip, et seulement si toutes les vérifications passent.
Pour J6 : mode simulation uniquement, la commande est journalisée mais pas exécutée.
Lancement : make agent
"""

import logging
import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

import order_checks

load_dotenv()

SECRET = os.getenv("HOST_AGENT_SECRET", "")
# Liste séparée par des virgules, ex. "192.168.56.1,192.168.56.10"
PROTECTED_IPS = [ip.strip() for ip in os.getenv("HOST_AGENT_PROTECTED_IPS", "").split(",") if ip.strip()]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("host_agent")

app = FastAPI(title="CyberSentinel host agent")

# Nonces déjà reçus (en mémoire : remis à zéro au redémarrage, suffisant avec la limite de 60 s)
seen_nonces = set()


class Order(BaseModel):
    """Format exact de l'ordre (contrat n°2) : un champ manquant donne une erreur 422."""
    action: str
    ip: str
    incident_id: str
    timestamp: str
    nonce: str
    signature: str


def refuse(reason: str):
    logger.warning("ordre refusé : %s", reason)
    raise HTTPException(status_code=403, detail=reason)


@app.post("/actions")
def receive_action(order: Order) -> dict:
    data = order.model_dump()

    if data["action"] != "block_ip":
        refuse("action non autorisée")

    # Signature d'abord : on n'écoute pas un message non authentifié
    error = order_checks.check_signature(SECRET, data)
    if error:
        refuse(error)

    error = order_checks.check_timestamp(data["timestamp"], order_checks.now_utc())
    if error:
        refuse(error)

    error = order_checks.check_nonce(data["nonce"], seen_nonces)
    if error:
        refuse(error)

    error = order_checks.check_ip(data["ip"], PROTECTED_IPS)
    if error:
        refuse(error)

    # Commande sous forme de liste : jamais de chaîne libre ni de shell=True
    command = ["iptables", "-I", "INPUT", "-s", data["ip"], "-j", "DROP"]
    logger.info("SIMULATION (%s) : %s", data["incident_id"], " ".join(command))
    return {"status": "applied", "mode": "simulation", "command": " ".join(command)}
