"""Accès à PostgreSQL + pgvector : stockage et recherche des morceaux de connaissance."""

import psycopg
from product import config

EMBEDDING_SIZE = 768

def connect_db():
    """Se connecter à la base de données PostgreSQL."""
    return psycopg.connect(config.POSTGRES_URL)


def to_pgvector(vector:list[float])-> str:
    """Ecrire un vecteur au format text de pgvector"""
    numbers=[str(x) for x in vector]
    return "[" + ",".join(numbers) + "]"

def create_table(conn) -> None:
    """Active l'extension vector et crée la table si elle n'existe pas."""
    conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS knowledge_chunks (
            id SERIAL PRIMARY KEY,
            source TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            embedding vector({EMBEDDING_SIZE}) NOT NULL
        )
        """
    )
    conn.commit()

def clear_table(conn) -> None:
    """Supprime tous les enregistrements de la table knowledge_chunks."""
    conn.execute("DELETE FROM knowledge_chunks")
    conn.commit()


def insert_chunk(conn, source: str, title: str, content: str, embedding: list[float]) -> None:
    """Ajoute un morceau et son vecteur (les %s évitent toute injection SQL)."""
    conn.execute(
        "INSERT INTO knowledge_chunks (source, title, content, embedding) VALUES (%s, %s, %s, %s::vector)",
        (source, title, content, to_pgvector(embedding)),
    )


def search_similar(conn, embedding: list[float], limit: int) -> list[dict]:
    """Renvoie les `limit` morceaux les plus proches du vecteur donné.

    `<=>` est la distance cosinus de pgvector : 0 = même sens, plus c'est grand, plus c'est éloigné.
    """
    rows = conn.execute(
        """
        SELECT source, title, content, embedding <=> %s::vector AS distance
        FROM knowledge_chunks
        ORDER BY distance
        LIMIT %s
        """,
        (to_pgvector(embedding), limit),
    ).fetchall()

    results = []
    for source, title, content, distance in rows:
        results.append({"source": source, "title": title, "content": content, "distance": float(distance)})
    return results