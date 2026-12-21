"""Accès au LLM local (Ollama). C'est le seul module qui appelle le LLM.
"""

import json
import urllib.request

from pydantic import BaseModel
from product import config

def ask_structured(system_prompt: str, user_prompt: str, output_model: type[BaseModel]) -> BaseModel:
    """Envoie les prompts au LLM et renvoie sa réponse sous forme d'objet `output_model`."""
    body = json.dumps(
        {
            "model": config.LLM_MODEL,
            "stream": False,
            # qwen3 "réfléchit" à voix haute avant de répondre : on coupe, c'est beaucoup plus rapide
            "think": False,
            # Ollama force la réponse à respecter le schéma JSON du modèle Pydantic
            "format": output_model.model_json_schema(),
            # Garde le modèle en mémoire 10 min : les appels suivants évitent le chargement
            "keep_alive": "10m",
            "options": {
                "num_predict": config.LLM_MAX_TOKENS,
                # 0 = réponses les plus stables possible d'un lancement à l'autre
                "temperature": 0,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")

    request=urllib.request.Request(
        f"{config.OLLAMA_URL}/api/chat",
        data=body,
        headers={"Content_type":"application/json"},

    )
    with urllib.request.urlopen(request,timeout=config.LLM_TIMEOUT_SECONDS)as response:
        result=json.loads(response.read())

    # Réponse coupée faute de tokens : le JSON serait incomplet, on donne une erreur claire
    if result.get("done_reason") == "length":
        raise RuntimeError(
            f"Réponse du LLM coupée après {config.LLM_MAX_TOKENS} tokens (LLM_MAX_TOKENS) : analyse incomplète"
        )

    return output_model.model_validate_json(result["message"]["content"])