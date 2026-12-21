"""Host agent : petit serveur installé sur la machine surveillée.

Il n'exécute qu'une action, block_ip, et seulement si toutes les vérifications passent.
Deux modes (HOST_AGENT_MODE) :
- simulation (par défaut) : la commande est journalisée, pas exécutée (portable, make agent) ;
- real : la commande iptables est vraiment exécutée (VM victime, service systemd en root).
"""

import logging
import os
import subprocess

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

import order_checks

load_dotenv()

SECRET = os.getenv("HOST_AGENT_SECRET", "")
# Liste séparée par des virgules, ex. "192.168.56.1,192.168.56.10"
PROTECTED_IPS = [ip.strip() for ip in os.getenv("HOST_AGENT_PROTECTED_IPS", "").split(",") if ip.strip()]
# Seule la valeur exacte "real" exécute vraiment : toute autre valeur reste en simulation
MODE = os.getenv("HOST_AGENT_MODE", "simulation")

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

def apply_block(ip: str) -> str:
    """Bloque l'IP (mode real) ou fait seulement semblant (simulation). Renvoie la commande.

    La commande est une liste : l'IP, déjà vérifiée par check_ip, est un seul argument.
    Jamais de chaîne construite ni de shell=True.
    """
    command = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if MODE != "real":
        logger.info("SIMULATION : %s", " ".join(command))
        return " ".join(command)

    check = ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]
    try:
        # Si la règle existe déjà (iptables -C renvoie 0), on ne l'ajoute pas une deuxième fois
        if subprocess.run(check, capture_output=True, timeout=10).returncode == 0:
            logger.info("RÉEL : %s déjà bloquée", ip)
            return " ".join(command)
        subprocess.run(command, check=True, capture_output=True, timeout=10)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        logger.error("RÉEL : échec de iptables : %s", error)
        raise HTTPException(status_code=500, detail="échec de iptables")
    logger.info("RÉEL : %s", " ".join(command))
    return " ".join(command)
    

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

    logger.info("ordre accepté pour l'incident %s", data["incident_id"])
    command = apply_block(data["ip"])
    mode = "real" if MODE == "real" else "simulation"
    return {"status": "applied", "mode": mode, "command": command}