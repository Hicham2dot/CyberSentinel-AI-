import json

import pytest

from product import llm
from product.schemas import LLMAnalysis

LLM_JSON = {
    "summary": "SSH brute force.",
    "attack_technique_id": "T1110",
    "attack_technique_name": "Brute Force",
    "evidence": ["48 failed attempts"],
    "recommended_actions": ["Block the IP"],
    "confidence": "high",
}


class FakeResponse:
    """Imite la réponse HTTP d'Ollama (utilisable avec 'with')."""

    def __init__(self, data: dict):
        self.data = json.dumps(data).encode("utf-8")

    def read(self):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_ask_structured_returns_pydantic_object(monkeypatch):
    sent = {}

    def fake_urlopen(request, timeout):
        sent["body"] = json.loads(request.data)
        return FakeResponse({"message": {"content": json.dumps(LLM_JSON)}})

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)

    result = llm.ask_structured("system", "user", LLMAnalysis)

    assert isinstance(result, LLMAnalysis)
    assert result.attack_technique_id == "T1110"
    # Le schéma Pydantic est bien envoyé à Ollama, et la réflexion est coupée
    assert "attack_technique_id" in sent["body"]["format"]["properties"]
    assert sent["body"]["think"] is False
    # Le LLM ne voit pas les champs calculés par notre code
    assert "compromise_likely" not in sent["body"]["format"]["properties"]

def test_ask_structured_cut_answer_gives_clear_error(monkeypatch):
    """Si le LLM atteint LLM_MAX_TOKENS, on refuse la réponse incomplète avec un message clair."""

    def fake_urlopen(request, timeout):
        return FakeResponse({"message": {"content": '{"summary": "Brute'}, "done_reason": "length"})

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="coupée"):
        llm.ask_structured("system", "user", LLMAnalysis)
