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
    