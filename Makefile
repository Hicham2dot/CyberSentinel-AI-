# Raccourcis CyberSentinel AI
PY := .venv/bin/python

.PHONY: help install up down status seed seed-normal seed-success detect test clean ingest retrieve investigate run agent demo-agent


help:
	@echo "make install       Crée l'environnement Python et installe les dépendances"
	@echo "make up            Démarre Elasticsearch, PostgreSQL + pgvector et Ollama"
	@echo "make status        Vérifie que les services répondent"
	@echo "make seed          Charge le brute force d'exemple dans Elasticsearch (vide l'index avant)"
	@echo "make seed-normal   Charge le trafic normal d'exemple (vide l'index avant)"
	@echo "make seed-success  Charge le brute force suivi d'un login réussi (vide l'index avant)"
	@echo "make test          Lance les tests"
	@echo "make down          Arrête les services"

install:
	python3 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"

up:
	docker compose up -d
	@echo "Elasticsearch peut mettre 30 à 60 s à démarrer : lancez ensuite 'make status'."

status:
	@curl -s http://localhost:9200/_cluster/health | grep -o '"status":"[a-z]*"' || echo "Elasticsearch : pas encore prêt"
	@docker exec cs-postgres pg_isready -U cybersentinel || true
	@curl -s http://localhost:11434/api/version || echo "Ollama : pas encore prêt"
	@echo

seed:
	$(PY) scripts/seed_logs.py samples/logs/auth_bruteforce.log --reset

seed-normal:
	$(PY) scripts/seed_logs.py samples/logs/auth_normal.log --reset

seed-success:
	$(PY) scripts/seed_logs.py samples/logs/auth_bruteforce_success.log --reset

detect:
	$(PY) -m product.agents.detection

ingest:
	$(PY) -m product.rag.ingest

retrieve:
	$(PY) -m product.rag.retriever

investigate:
	$(PY) -m product.agents.investigation

run:
	$(PY) -m product.main

agent:
	.venv/bin/uvicorn host_agent:app --app-dir host-agent --host 127.0.0.1 --port 8700

demo-agent:
	$(PY) -m scripts.demo_host_agent

test:
	$(PY) -m pytest -q

down:
	docker compose down

clean:
	docker compose down -v
