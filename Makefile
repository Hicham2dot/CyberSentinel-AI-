# Raccourcis CyberSentinel AI
PY := .venv/bin/python

.PHONY: help install up down status seed seed-normal seed-success detect test clean ingest retrieve investigate run agent demo-agent demo pipeline seed-public intel


help:
	@echo "== Installation et services =="
	@echo "make install       Crée le venv .venv et installe les dépendances (une fois, puis après chaque nouvelle dépendance)"
	@echo "make up            Démarre les conteneurs Elasticsearch et PostgreSQL + pgvector (début de session)"
	@echo "make status        Vérifie qu'Elasticsearch, PostgreSQL et Ollama répondent"
	@echo "make down          Arrête les conteneurs (les données sont gardées)"
	@echo "make clean         Arrête les conteneurs ET supprime leurs données (refaire seed + ingest ensuite)"
	@echo ""
	@echo "== Logs d'exemple (l'index est vidé avant chaque chargement) =="
	@echo "make seed          Brute force SSH            -> make detect : 1 alerte high"
	@echo "make seed-normal   Trafic normal              -> make detect : aucune alerte"
	@echo "make seed-success  Brute force + login réussi -> make detect : 1 alerte critical"
	@echo "make seed-public   Brute force depuis une IP publique (J11)"
	@echo "make intel         J11 : réputation de l'IP de chaque alerte (VirusTotal, OTX, cache)"
	@echo ""
	@echo "== Étapes du produit =="
	@echo "make detect        J2 : agent de détection, affiche les alertes (sans LLM)"
	@echo "make ingest        J3 : remplit la base RAG (ATT&CK + playbook), une fois ou après make clean"
	@echo "make retrieve      J3 : recherche de démonstration dans le RAG"
	@echo "make investigate   J4 : détection + analyse LLM de chaque alerte (1 à 3 min, sans validation)"
	@echo "make run           J5-J7 : produit complet sur les logs chargés (analyse, oui/non, blocage, rapport)"
	@echo ""
	@echo "== Host agent (J6) =="
	@echo "make agent         Lance le host agent en simulation sur 127.0.0.1:8700 (terminal séparé, reste ouvert)"
	@echo "make demo-agent    Envoie 1 ordre valide + 3 ordres piégés au host agent (make agent d'abord)"
	@echo ""
	@echo "== Démo et tests =="
	@echo "make demo          J7 : make seed puis make run (make up et make agent d'abord)"
	@echo "make pipeline      J8 : installe le pipeline Elasticsearch pour les vrais logs (Filebeat)"
	@echo "make test          Lance tous les tests (sans Docker, sans LLM, sans réseau)"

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

# Démo complète J7 : lancer d'abord « make agent » dans un autre terminal
demo:
	$(PY) scripts/seed_logs.py samples/logs/auth_bruteforce.log --reset
	$(PY) -m product.main

# J8 : pipeline Elasticsearch + modèle d'index pour les vrais logs (Filebeat)
pipeline:
	$(PY) -m scripts.install_pipeline

test:
	$(PY) -m pytest -q

down:
	docker compose down

clean:
	docker compose down -v

seed-public:
	$(PY) scripts/seed_logs.py samples/logs/auth_bruteforce_public.log --reset

intel:
	$(PY) -m product.agents.threat_intel
