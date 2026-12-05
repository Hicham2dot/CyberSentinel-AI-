"""Charge un fichier auth.log d'exemple dans Elasticsearch.

Les horodatages sont décalés pour que la dernière ligne tombe "maintenant" :
la règle de détection (N échecs dans les X dernières minutes) voit donc
les événements comme s'ils venaient d'arriver.

Usage :
    python scripts/seed_logs.py samples/logs/auth_bruteforce.log
    python scripts/seed_logs.py samples/logs/auth_normal.log --reset
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from elasticsearch import Elasticsearch, helpers

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from product.tools.log_parser import parse_line  # noqa: E402

INDEX = "cybersentinel-auth"


def shift_to_now(events: list[dict]) -> list[dict]:
    """Garde les écarts entre événements, mais aligne le dernier sur l'heure actuelle."""
    # Elasticsearch stocke les dates en UTC : on recale sur l'heure UTC et on l'indique ("Z"),
    # sinon une requête "now-5m" serait décalée d'une heure en France.
    times = [datetime.fromisoformat(e["@timestamp"]) for e in events]
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    delta = now_utc - max(times)
    for event, t in zip(events, times):
        event["@timestamp"] = (t + delta).isoformat(timespec="seconds") + "Z"
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path)
    parser.add_argument("--reset", action="store_true", help="vide l'index avant le chargement")
    args = parser.parse_args()

    load_dotenv()
    es = Elasticsearch(os.getenv("ELASTIC_URL", "http://localhost:9200"))

    if args.reset and es.indices.exists(index=INDEX):
        es.indices.delete(index=INDEX)
    if not es.indices.exists(index=INDEX):
        es.indices.create(
            index=INDEX,
            mappings={"properties": {"@timestamp": {"type": "date"}, "source": {"properties": {"ip": {"type": "ip"}}}}},
        )

    lines = args.logfile.read_text(encoding="utf-8").splitlines()
    events = [e for line in lines if (e := parse_line(line))]
    if not events:
        sys.exit("Aucune ligne sshd reconnue dans ce fichier.")

    events = shift_to_now(events)
    ok, _ = helpers.bulk(es, ({"_index": INDEX, "_source": e} for e in events), refresh=True)
    print(f"{ok} événements chargés dans l'index {INDEX} ({len(lines) - len(events)} lignes ignorées)")


if __name__ == "__main__":
    main()
