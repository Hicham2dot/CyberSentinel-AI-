import json
import urllib.request

from product import config 

def embed_text(text: str) -> list[float]:
    """Renvoie le vecteur(768 nombres) qui représente le sens de texte"""
    body=json.dumps({"model": config.EMBED_MODEL, "input": text}).encode("utf-8")
    request = urllib.request.Request(
        f"{config.OLLAMA_URL}/api/embed",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request,timeout=60) as response:
        result = json.loads(response.read())

    return result["embeddings"][0]