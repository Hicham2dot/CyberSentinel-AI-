"""Prépare Elasticsearch pour les vrais logs (J8) : pipeline d'ingestion + modèle d'index.

Lancement : make pipeline (à refaire après make clean).
"""

import json
from pathlib import Path

from product import config
from product.tools.logs import get_client

PIPELINE_FILE = Path(__file__).parent.parent / "lab" / "elasticsearch" / "auth_pipeline.json"


def main() -> None:
    es = get_client()

    # 1. Le pipeline que Filebeat utilise pour transformer chaque ligne sshd
    pipeline = json.loads(PIPELINE_FILE.read_text(encoding="utf-8"))
    es.ingest.put_pipeline(id=config.AUTH_INDEX, **pipeline)
    print(f"Pipeline {config.AUTH_INDEX} installé")

    # 2. Le modèle d'index : source.ip doit être de type "ip" pour l'agrégation de la détection.
    # Il s'applique à chaque création de l'index, même après un seed --reset.
    es.indices.put_index_template(
        name=config.AUTH_INDEX,
        index_patterns=[config.AUTH_INDEX],
        template={
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "source": {"properties": {"ip": {"type": "ip"}}},
                }
            }
        },
    )
    print(f"Modèle d'index {config.AUTH_INDEX} installé")


if __name__ == "__main__":
    main()
