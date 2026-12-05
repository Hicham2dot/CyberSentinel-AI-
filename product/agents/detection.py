"""Agent de détection : repère les brute force SSH dans les logs.

Règle : une IP qui fait au moins `threshold` échecs dans la fenêtre déclenche une alerte.
- gravité "high"     : seulement des échecs ;
- gravité "critical" : au moins un succès de la même IP dans la fenêtre
  (l'attaquant a peut-être trouvé le mot de passe).
On ne vérifie pas finement que le succès vient *après* les échecs : la règle reste simple.
"""

import json 

from product import config
from product.schemas import Alert
from product.tools.logs import get_client, get_auth_stats_by_ip

def detect_bruteforce(stats:list[dict], threshold:int)->list[Alert]:
    """Transforme les stats par IP en alertes"""
    alerts=[]
    for ip_stats in stats:
        if ip_stats["failures"] < threshold:
            continue

        has_success = ip_stats["successes"] > 0
        if has_success:
            severity="critical"
        else:
            severity="high"

        alert=Alert(
            alert_id=f"ALERT-{ip_stats['ip']}-{ip_stats['last_seen']}",
            source_ip=ip_stats["ip"],
            host_name=ip_stats["host"],
            failure_count=ip_stats["failures"],
            success_after_failures=has_success,
            usernames=ip_stats["users"],
            first_seen=ip_stats["first_seen"],
            last_seen=ip_stats["last_seen"],
            severity=severity,
        )
        alerts.append(alert)
    return alerts

def run_detection()->list[Alert]:
    """ Interroge Elasticsearch puis apllique la règle de détection """
    es=get_client()
    stats=get_auth_stats_by_ip(es,config.BRUTEFORCE_WINDOW_MINUTES)
    return detect_bruteforce(stats,config.BRUTEFORCE_THRESHOLD)

if __name__ == "__main__":
    alerts = run_detection()
    if not alerts:
        print("Aucune alerte.")
    for alert in alerts:
        print(json.dumps(alert.model_dump(mode="json"), indent=2, ensure_ascii=False))