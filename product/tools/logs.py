"""Requêtes Elasticsearch sur les événements d'authentification.

C'est le seul module qui parle à Elasticsearch : les agents appellent ces fonctions.
"""
from elasticsearch import Elasticsearch

from product import config

def get_client()-> Elasticsearch:
    """Crée un client Elasticsearch à partir de la configuration"""
    return Elasticsearch(config.ELASTIC_URL)


def get_auth_stats_by_ip(es,minutes:int)->list[dict]:
    """Résumé,IP par IP,les tentatives de connexion 
    Renvoie une liste de dictionnaires """

    {"ip", "host", "failures", "successes", "users", "first_seen", "last_seen"}

    response = es.search(
        index=config.AUTH_INDEX,
        size=0,  # on ne veut pas les documents, seulement les agrégations
        query={"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        aggs={
            "by_ip": {
                "terms": {"field": "source.ip", "size": 100},
                "aggs": {
                    "failures": {"filter": {"term": {"event.outcome.keyword": "failure"}}},
                    "successes": {"filter": {"term": {"event.outcome.keyword": "success"}}},
                    "users": {"terms": {"field": "user.name.keyword", "size": 20}},
                    "hosts": {"terms": {"field": "host.name.keyword", "size": 1}},
                    "first_seen": {"min": {"field": "@timestamp"}},
                    "last_seen": {"max": {"field": "@timestamp"}},
                },
            }
        },
    )

    stats=[]
    for bucket in response["aggregations"]["by_ip"]["buckets"]:
        users=[users_bucket["key"] for users_bucket in bucket["users"]["buckets"]]

        host_bucket=bucket["hosts"]["buckets"]
        host=host_bucket[0]["key"] if host_bucket else None

        stats.append(
            {
                "ip": bucket["key"],
                "host": host,
                "failures": bucket["failures"]["doc_count"],
                "successes": bucket["successes"]["doc_count"],
                "users": users,
                "first_seen": bucket["first_seen"]["value_as_string"],
                "last_seen": bucket["last_seen"]["value_as_string"],
            }
        )
    return stats