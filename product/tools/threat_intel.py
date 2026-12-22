"""Accès extérieur pour la Threat Intelligence : API VirusTotal, OTX et cache PostgreSQL.

Ce module ne décide rien : il récupère et stocke des données.
"""

import json
import urllib.error
import urllib.request
from datetime import datetime,timedelta,timezone

from product import config
from product.rag.db import connect_db
from product.schemas import ThreatReport

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"

def get_json(url: str, headers: dict) -> dict | None:
    """Fait un GET et renvoie le JSON, ou None si l'API ne répond pas.

    Une API en panne ou un quota dépassé ne doit pas bloquer l'incident.
    """
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=config.INTEL_TIMEOUT_SECONDS) as response:
            return json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        print(f"[threat_intel] API indisponible ({url.split('/')[2]}) : {error}")
        return None


def fetch_virustotal(ip: str) -> dict | None:
    """Réputation de l'IP sur VirusTotal (None sans clé ou en cas d'erreur)."""
    if not config.VT_API_KEY:
        return None
    return get_json(VT_URL.format(ip=ip), {"x-apikey": config.VT_API_KEY})


def fetch_otx(ip: str) -> dict | None:
    """Informations OTX AlienVault sur l'IP (None sans clé ou en cas d'erreur)."""
    if not config.OTX_API_KEY:
        return None
    return get_json(OTX_URL.format(ip=ip),{"X-OTX-API-KEY": config.OTX_API_KEY})

def create_cache_table() -> None:
    """Crée la table du cache si elle n'existe pas."""
    with connect_db() as conn:
        conn.execute(
                """CREATE TABLE IF NOT EXISTS ip_reputation (
                   ip TEXT PRIMARY KEY,
                   report JSONB NOT NULL,
                   checked_at TIMESTAMPTZ NOT NULL
                )"""
            )


def read_cache(ip: str, max_age_hours: int) -> ThreatReport | None:
    """Renvoie le rapport en cache s'il est assez récent, sinon None."""
    oldest_allowed = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    with connect_db() as conn:
        row = conn.execute(
            "SELECT report FROM ip_reputation WHERE ip = %s AND checked_at >= %s",
            (ip, oldest_allowed),
        ).fetchone()
    if row is None:
        return None
    report = ThreatReport.model_validate(row[0])
    report.from_cache = True
    return report


def write_cache(report: ThreatReport) -> None:
    """Enregistre (ou remplace) le rapport d'une IP."""
    with connect_db() as conn:
        conn.execute(
            """INSERT INTO ip_reputation (ip, report, checked_at)
               VALUES (%s, %s, %s)
               ON CONFLICT (ip) DO UPDATE
               SET report = EXCLUDED.report, checked_at = EXCLUDED.checked_at""",
            (report.ip, report.model_dump_json(), report.checked_at),
        )