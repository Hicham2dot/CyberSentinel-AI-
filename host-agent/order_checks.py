"""Vérifications de sécurité d'un ordre reçu par le host agent (contrat n°2).

Chaque fonction renvoie un message d'erreur, ou None si la vérification passe.
"""

import hashlib
import hmac
import ipaddress
from datetime import datetime, timezone

MAX_AGE_SECONDS = 60
ALWAYS_PROTECTED = "127.0.0.0/8"  # la machine elle-même


def compute_signature(secret: str, order: dict) -> str:
    """Recalcule la signature attendue à partir des champs de l'ordre."""
    message = f"{order['action']}|{order['ip']}|{order['incident_id']}|{order['timestamp']}|{order['nonce']}"
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def check_signature(secret: str, order: dict) -> str | None:
    """Refuse si le secret n'est pas configuré ou si la signature est fausse."""
    if secret == "":
        return "secret non configuré"
    expected = compute_signature(secret, order)
    # compare_digest : comparaison en temps constant (ne révèle pas où ça diffère).
    # On compare des octets pour qu'une signature avec des caractères bizarres soit refusée, pas plantée.
    if not hmac.compare_digest(expected.encode(), order["signature"].encode()):
        return "signature invalide"
    return None


def check_timestamp(timestamp: str, now: datetime) -> str | None:
    """Refuse un ordre trop vieux (ou trop dans le futur) : protection contre le rejeu."""
    try:
        sent_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return "horodatage invalide"
    if sent_at.tzinfo is None:
        return "horodatage sans fuseau"
    age = abs((now - sent_at).total_seconds())
    if age > MAX_AGE_SECONDS:
        return "ordre expiré"
    return None


def check_nonce(nonce: str, seen_nonces: set) -> str | None:
    """Refuse un nonce déjà utilisé, sinon le mémorise."""
    if nonce in seen_nonces:
        return "nonce déjà utilisé"
    seen_nonces.add(nonce)
    return None


def check_ip(ip: str, protected_networks: list[str]) -> str | None:
    """Refuse une IP qui n'est pas une IPv4 valide ou qui est protégée."""
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return "IPv4 invalide"
    for network in protected_networks + [ALWAYS_PROTECTED]:
        if address in ipaddress.IPv4Network(network):
            return "IP protégée"
    return None


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
