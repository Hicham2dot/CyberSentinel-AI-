"""Côté produit : prépare, signe et envoie un ordre block_ip au host agent (contrat n°2)."""

import hashlib
import hmac
import json
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timezone

import yaml

from product import config


def sign_order(secret: str, action: str, ip: str, incident_id: str, timestamp: str, nonce: str) -> str:
    """Calcule la signature HMAC-SHA256 du message action|ip|incident_id|timestamp|nonce."""
    message = f"{action}|{ip}|{incident_id}|{timestamp}|{nonce}"
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def build_order(ip: str, incident_id: str, secret: str) -> dict:
    """Construit un ordre block_ip signé, avec l'heure actuelle (UTC) et un nonce aléatoire."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = secrets.token_hex(8)  # 16 caractères, jamais deux fois le même
    signature = sign_order(secret, "block_ip", ip, incident_id, timestamp, nonce)
    return {
        "action": "block_ip",
        "ip": ip,
        "incident_id": incident_id,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
    }


def find_responder_url(host_name: str, hosts_file: str = config.HOSTS_FILE) -> str:
    """Renvoie l'URL du host agent de la machine host_name, lue dans hosts.yml."""
    with open(hosts_file, encoding="utf-8") as file:
        data = yaml.safe_load(file)
    for host in data["hosts"]:
        if host["name"] == host_name:
            return host["responder_url"]
    raise ValueError(f"machine inconnue dans {hosts_file} : {host_name}")


def send_order(responder_url: str, order: dict) -> dict:
    """Envoie l'ordre (POST /actions) et renvoie la réponse JSON du host agent.

    Un refus (code 4xx) est renvoyé comme un dictionnaire, pas comme une exception.
    """
    request = urllib.request.Request(
        responder_url + "/actions",
        data=json.dumps(order).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        return json.loads(error.read())
