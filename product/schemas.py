"""Model de données échanges entre les agents"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

class Alert(BaseModel):
    """Alerte brute force détectée par l'agent"""

    alert_id:str
    rule:str="bruteforce"
    source_ip:str
    host_name:str
    failure_count:int
    success_after_failures: bool

    #noms d'utilisateurs essayés:écrits par l'attquant,ce sont des données
    usernames:list[str]
    first_seen:datetime
    last_seen:datetime
    severity:Literal["high","critical"]
    

class LLMAnalysis(BaseModel):
    """Ce que le LLM doit remplir (sortie structurée)."""

    # Résumé en 2-3 phrases, compréhensible par un analyste
    summary: str
    # Technique MITRE ATT&CK principale, par exemple "T1110"
    attack_technique_id: str
    attack_technique_name: str
    # Faits tirés de l'alerte qui justifient l'analyse
    evidence: list[str]
    # Actions proposées à l'analyste (elles ne sont PAS exécutées ici)
    recommended_actions: list[str]
    confidence: Literal["low", "medium", "high"]


class Analysis(LLMAnalysis):
    """Analyse finale : la réponse du LLM + des champs calculés par notre code."""

    # Recopié depuis l'alerte (règle de détection), jamais décidé par le LLM
    compromise_likely: bool
    # True si la technique choisie par le LLM fait partie des passages du RAG
    technique_verified: bool


class ProposedAction(BaseModel):
    """Action proposée à l'analyste. Elle n'est jamais exécutée sans son accord."""

    action: Literal["block_ip"] = "block_ip"
    ip: str
    host_name: str
    reason: str

class Incident(BaseModel):
    """Dossier complet d'un incident"""

    incident_id:str
    created_at:datetime
    alert:Alert
    analysis:Analysis
    proposed_action:ProposedAction
    decision: Literal["approved", "rejected"]
    # Réponse du host agent ; None si l'analyste a refusé (aucun ordre envoyé)
    action_result: dict | None = None

class ThreatReport(BaseModel):
    """Réputation d'une IP, calculée par règles (sans LLM)."""
    ip: str
    verdict: Literal["internal", "malicious", "suspicious", "clean", "unknown"]
    malicious_engines: int = 0      # moteurs VirusTotal qui signalent l'IP
    otx_pulses: int = 0             # nombre de rapports OTX qui citent l'IP
    country: str | None = None
    sources: list[str] = []         # sources qui ont répondu
    from_cache: bool = False
    checked_at: datetime