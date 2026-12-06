"""Ingestion : découpe les documents de knowledge/ en morceaux et les range dans pgvector.

Un morceau = une technique ATT&CK, ou une section "## " d'un playbook.
"""


import json
from pathlib import Path

from product.rag import db
from product.rag.embeddings import embed_text

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"

def load_attack_chunks(path: Path) -> list[dict]:
    """Un morceau par technique ATT&CK."""
    techniques = json.loads(path.read_text(encoding="utf-8"))
    chunks = []
    for technique in techniques:
        title = f"{technique['id']} {technique['name']}"
        content = (
            f"{title}\n"
            f"Tactic: {technique['tactic']}\n"
            f"{technique['description']}\n"
            f"Detection: {technique['detection']}\n"
            f"Mitigation: {technique['mitigation']}"
        )
        chunks.append({"source": "mitre-attack", "title": title, "content": content})
    return chunks

def load_playbook_chunks(path: Path) -> list[dict]:
    """Un morceau par section "## " du playbook (le titre "# " du document est ignoré)."""
    source = f"playbook:{path.stem}"
    chunks = []
    title = None
    lines = []

    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            # Nouvelle section : on range la précédente avant de commencer celle-ci
            if title is not None:
                chunks.append({"source": source, "title": title, "content": title + "\n" + "\n".join(lines).strip()})
            title = line[3:].strip()
            lines = []
        elif title is not None:
            lines.append(line)

    # Ne pas oublier la dernière section
    if title is not None:
        chunks.append({"source": source, "title": title, "content": title + "\n" + "\n".join(lines).strip()})
    return chunks


def ingest() -> int:
    """Remplit la base de connaissances et renvoie le nombre de morceaux chargés."""
    chunks = load_attack_chunks(KNOWLEDGE_DIR / "attack_techniques.json")
    for playbook_path in sorted((KNOWLEDGE_DIR / "playbooks").glob("*.md")):
        chunks.extend(load_playbook_chunks(playbook_path))

    with db.connect_db() as conn:
        db.create_table(conn)
        db.clear_table(conn)
        for chunk in chunks:
            # nomic-embed-text attend ce préfixe devant les documents à indexer
            embedding = embed_text("search_document: " + chunk["content"])
            db.insert_chunk(conn, chunk["source"], chunk["title"], chunk["content"], embedding)
        conn.commit()

    return len(chunks)


if __name__ == "__main__":
    count = ingest()
    print(f"{count} morceaux chargés dans la base de connaissances")