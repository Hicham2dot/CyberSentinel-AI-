"""Recherche dans la base de connaissances les morceaux utiles pour une alerte."""

from product import config
from product.rag import db
from product.rag.embeddings import embed_text
from product.schemas import Alert

def build_query(alert: Alert) -> str:
    """Construit le texte de recherche à partir de l'alerte.

    Sécurité : les noms d'utilisateurs (écrits par l'attaquant) ne sont pas mis dans la requête,
    on n'utilise que des champs calculés par notre code.
    """
    query = (
        f"SSH brute force: {alert.failure_count} failed password attempts "
        f"from one source IP address against host {alert.host_name}."
    )
    if alert.success_after_failures:
        query += " A successful login followed the failed attempts: the account may be compromised."
    return query


def search(query: str, limit: int)-> list[dict]:
    """Renvoie les `limit` morceaux les plus proches du texte de recherche."""
    embedding = embed_text(query)
    with db.connect_db() as conn:
        return db.search_similar(conn, embedding, limit)


if __name__ == "__main__":
    demo_query = "SSH brute force: 48 failed password attempts from one source IP address."
    print(f"Requête : {demo_query}\n")
    for result in search(demo_query, config.RAG_TOP_K):
        print(f"[distance {result['distance']:.3f}] {result['source']} — {result['title']}")