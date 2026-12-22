"""Threat Intelligence Agent : donne la réputation de l'IP qui attaque.

Pas de LLM : le verdict se calcule par règles, ce qui économise du temps CPU.
"""

import ipaddress
import json
from datetime import datetime, timezone

from product import config
from product.schemas import ThreatReport
from product.tools import threat_intel


def is_private_ip(ip: str) -> bool:
    """Vrai pour les IP internes (ex. 192.168.56.103 du labo) : inutile d'interroger Internet."""
    return ipaddress.ip_address(ip).is_private


def read_virustotal(vt_data: dict) -> tuple[int, str | None]:
    """Extrait (nombre de moteurs qui signalent l'IP, pays) de la réponse VirusTotal."""
    attributes = vt_data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    return stats.get("malicious", 0), attributes.get("country")


def read_otx(otx_data: dict) -> tuple[int, str | None]:
    """Extrait (nombre de pulses, pays) de la réponse OTX."""
    pulses = otx_data.get("pulse_info", {}).get("count", 0)
    return pulses, otx_data.get("country_code")


def compute_verdict(ip: str, vt_data: dict | None, otx_data: dict | None) -> ThreatReport:
    """Fonction pure : construit le rapport à partir des réponses des API."""
    malicious_engines = 0
    otx_pulses = 0
    country = None
    sources = []

    if vt_data is not None:
        malicious_engines, country = read_virustotal(vt_data)
        sources.append("virustotal")
    if otx_data is not None:
        otx_pulses, otx_country = read_otx(otx_data)
        sources.append("otx")
        if country is None:
            country = otx_country

    # Règles simples, explicables en soutenance
    if not sources:
        verdict = "unknown"          # aucune API n'a répondu
    elif malicious_engines >= config.MALICIOUS_MIN_ENGINES:
        verdict = "malicious"
    elif malicious_engines > 0 or otx_pulses > 0:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return ThreatReport(
        ip=ip,
        verdict=verdict,
        malicious_engines=malicious_engines,
        otx_pulses=otx_pulses,
        country=country,
        sources=sources,
        checked_at=datetime.now(timezone.utc),
    )


def check_ip(ip: str) -> ThreatReport:
    """IP interne ? cache ? sinon API, verdict, puis mise en cache."""
    if is_private_ip(ip):
        return ThreatReport(ip=ip, verdict="internal", checked_at=datetime.now(timezone.utc))

    cached = threat_intel.read_cache(ip, config.REPUTATION_CACHE_HOURS)
    if cached is not None:
        return cached

    vt_data = threat_intel.fetch_virustotal(ip)
    otx_data = threat_intel.fetch_otx(ip)
    report = compute_verdict(ip, vt_data, otx_data)

    # On ne met pas en cache un échec des API : on réessaiera la prochaine fois
    if report.verdict != "unknown":
        threat_intel.write_cache(report)
    return report


if __name__ == "__main__":
    from product.agents.detection import run_detection

    threat_intel.create_cache_table()
    for alert in run_detection():
        report = check_ip(alert.source_ip)
        print(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False))