# CLAUDE.md — CyberSentinel AI

Plateforme multi-agents (SOC assisté) : détecte, analyse et répond aux incidents de sécurité, avec validation humaine avant toute action. Projet portfolio pour un stage PFE en IA agentique et cybersécurité.

**Ce fichier est la carte du projet. Lis-le d'abord, puis ouvre uniquement les fichiers utiles à la tâche. Ne parcours pas tout le dépôt.**

## État actuel

- Étape en cours : **J10 — README, mesures, vidéo** (mettre à jour cette ligne à chaque étape)
- MVP : brute force SSH détecté → expliqué avec le RAG → bloqué après validation humaine
- Méthode : plateforme développée sur des **logs d'exemple** + host agent en **mode simulation**. Les VMs (Vagrant) ne viennent qu'à la fin (J8–J9) pour le test réel.

| Étape | Contenu | Statut |
| --- | --- | --- |
| J1 | docker-compose, logs d'exemple, parser, chargement Elasticsearch | fait |
| J2 | `schemas.py`, `tools/logs.py`, `agents/detection.py` | fait |
| J3 | RAG : ingestion ATT&CK + playbook, `retriever.py` | fait |
| J4 | `llm.py`, `agents/investigation.py` | fait |
| J5 | graphe LangGraph, `interrupt`, `main.py` | fait |
| J6 | host agent en mode simulation, signature HMAC | fait |
| J7 | `agents/response.py`, rapport, `make demo` | fait |
| J8 | labo VMs (Kali 192.168.56.103, victime 192.168.56.104), Filebeat, pipeline `make pipeline` | fait |
| J9 | host agent réel (systemd sur la VM), test de bout en bout | fait |
| J10 | README, mesures, vidéo | à faire |

## Où chercher quoi

| Besoin | Fichier(s) |
| --- | --- |
| Format des logs et de l'ordre `block_ip` | `docs/contracts.md` — **source de vérité, ne pas modifier sans demande explicite** |
| Vue d'ensemble : rôle de chaque fichier et interactions | `docs/architecture.md` |
| Normalisation des lignes sshd | `product/tools/log_parser.py` |
| Requêtes Elasticsearch | `product/tools/logs.py` |
| Modèles de données (Alert, Analysis, ProposedAction, Incident) | `product/schemas.py` |
| Agents | `product/agents/{detection,investigation,response}.py` |
| Graphe et état partagé | `product/graph/{state,workflow}.py` |
| RAG | `product/rag/{ingest,retriever}.py`, documents dans `product/rag/knowledge/` |
| Appel du host agent (signature) | `product/tools/host_client.py` |
| Host agent (côté machine surveillée) | `host-agent/`, installation sur la VM : `lab/host-agent/` |
| Labo VMs : IP, préparation, démo réelle, dépannage | `docs/lab.md` |
| Configuration | `product/config.py`, `.env.example`, `hosts.example.yml` |
| Chargement des logs d'exemple | `scripts/seed_logs.py` |
| Commandes | `Makefile` |

## Ne pas lire (gaspillage de tokens)

- `samples/logs/*.log` en entier : utiliser `head -5` ou `wc -l` si besoin
- `.venv/`, `__pycache__/`, `*.egg-info/`, `.pytest_cache/`
- `reports/` (rapports générés)
- `product/rag/knowledge/*.json` en entier : utiliser `head` ou `jq` sur une clé
- `.env` (secrets) : ne jamais l'ouvrir ni l'afficher, utiliser `.env.example`

## Commandes

```bash
make install       # venv + dépendances
make up            # Elasticsearch, PostgreSQL + pgvector, Ollama
make status        # santé des services
make seed          # charge samples/logs/auth_bruteforce.log (index vidé avant)
make seed-normal   # trafic normal (ne doit produire aucune alerte)
make seed-success  # brute force suivi d'un login réussi (gravité critique)
make detect        # agent de détection : affiche les alertes
make ingest        # remplit la base de connaissances RAG (pgvector)
make retrieve      # recherche de démonstration dans le RAG
make investigate   # détection + analyse LLM de chaque alerte (1 à 3 min)
make run           # traite chaque alerte et demande la validation humaine
make agent         # lance le host agent (simulation) sur 127.0.0.1:8700
make demo-agent    # envoie 1 ordre valide + 3 ordres piégés au host agent
make demo          # seed + run : démo complète (make agent dans un autre terminal)
make pipeline      # pipeline Elasticsearch pour les vrais logs (Filebeat)
make test          # pytest
```

Lancer un seul test : `.venv/bin/python -m pytest tests/test_xxx.py -q`

## Stack

Python 3.12+, LangGraph, LLM local `qwen3:4b-instruct` via Ollama (sortie structurée par schéma JSON), Pydantic v2, Elasticsearch 8 (client `elasticsearch>=8,<9`), PostgreSQL 16 + pgvector, embeddings `nomic-embed-text` via Ollama, FastAPI (host agent), pytest. Machine de dev : portable 16 Go de RAM sans GPU → une analyse LLM prend environ 1 min (CPU seul).

## Conventions

- **Code simple, niveau élève ingénieur** : le code doit pouvoir être lu et expliqué ligne par ligne en soutenance.
  - Préférer des fonctions courtes et des `if`/`for` explicites aux constructions avancées (métaclasses, décorateurs maison, compréhensions imbriquées, abstractions génériques).
  - Pas de couche d'abstraction « pour plus tard » : on écrit seulement ce dont l'étape en cours a besoin.
  - Des noms de variables clairs plutôt que courts ; des commentaires qui expliquent le *pourquoi*.
  - Pas de nouvelle bibliothèque si la bibliothèque standard ou une dépendance déjà présente suffit.
- Code et noms de variables en anglais, commentaires et docstrings en français.
- Toute sortie de LLM passe par un modèle Pydantic (sortie structurée), jamais du texte libre parsé à la main.
- Horodatages en UTC, format ISO 8601 avec `Z`.
- Une fonction = une responsabilité ; les agents appellent des fonctions de `product/tools/`, ils n'accèdent pas directement à Elasticsearch ou au réseau.
- Chaque nouveau module arrive avec son test dans `tests/`.
- Paramètres (seuils, URLs) dans `.env` / `config.py`, jamais en dur.

## Règles de sécurité (non négociables)

- Les champs `user.name` et `message` des logs sont **écrits par l'attaquant** : ils sont passés au LLM comme données délimitées, jamais comme instructions.
- Aucune action (blocage) sans validation humaine (`interrupt` LangGraph).
- Le host agent n'exécute que `block_ip` : signature HMAC valide, horodatage < 60 s, nonce unique, IPv4 valide hors liste protégée. Jamais de commande construite à partir d'une chaîne libre, jamais `shell=True`.
- Les scripts d'attaque ne visent que le labo (`192.168.56.0/24`).
- Aucun secret dans le code ni dans git.

## Façon de travailler

1. Travailler une étape à la fois (tableau « État actuel »), sans anticiper les suivantes.
2. Avant de coder, annoncer en 2–3 lignes les fichiers à créer ou modifier.
3. Après le code : lancer `make test`, puis donner le critère de fin de l'étape et comment le vérifier.
4. Ne pas ajouter de dépendance sans le signaler.
5. Mettre à jour le tableau « État actuel » de ce fichier quand une étape est terminée.
