# Architecture de CyberSentinel AI

Notes pour comprendre la structure du projet : rôle de chaque fichier et interactions entre eux.

## 1. Le principe en une phrase

Le projet lit des **logs SSH**, y **détecte** une attaque (brute force), l'**explique** avec un LLM aidé d'une base de connaissances (RAG), puis **propose un blocage** de l'IP. Ce blocage n'est exécuté qu'**après la validation d'un humain**, par un petit agent installé sur la machine attaquée.

```
logs sshd ──► parser ──► Elasticsearch ──► Detection ──► Investigation (LLM + RAG)
                                                              │
                                                              ▼
                     host-agent ◄── HMAC ◄── Response ◄── validation humaine
                    (block_ip)                            (interrupt LangGraph)
```

## 2. Fichiers à la racine : configuration et outils

| Fichier | Rôle | Interactions |
|---|---|---|
| `CLAUDE.md` | La carte du projet pour Claude Code : étapes, conventions, règles de sécurité | Lu automatiquement par Claude Code |
| `README.md` | Présentation du projet pour un humain | À compléter en J10 |
| `pyproject.toml` | Déclare le paquet Python et ses dépendances | Utilisé par `make install` (`pip install -e .`) |
| `Makefile` | Raccourcis pour les commandes courantes | Appelle `docker compose`, `scripts/seed_logs.py`, `pytest` |
| `docker-compose.yml` | Démarre 3 services en local : **Elasticsearch** (stockage des logs), **PostgreSQL + pgvector** (vecteurs du RAG), **Ollama** (embeddings) | `make up` / `make status` |
| `hosts.example.yml` | Modèle de la liste des machines surveillées (adresse du host agent, etc.) | Lu plus tard par `host_client.py` |
| `.env.example` | Modèle des variables de configuration (URLs, seuils, clés) | Copié en `.env`, puis lu par `config.py` |

## 3. `docs/` : les contrats

- **`docs/contracts.md`** : la **source de vérité**. Il fixe deux formats que tous les modules doivent respecter :
  1. **Contrat n°1** : le format commun d'un événement de log (champs inspirés d'ECS, comme `source.ip`, `user.name`, `event.outcome`, `@timestamp`…). Le parser le produit, Elasticsearch le stocke et les agents le lisent.
  2. **Contrat n°2** : le format de l'ordre `block_ip` envoyé au host agent (IP, horodatage, nonce, signature).

Grâce à ces contrats, chaque partie peut être développée séparément : le parser n'a pas besoin de connaître les agents, et l'inverse non plus.

## 4. `samples/logs/` : des données de test sans machines virtuelles

| Fichier | Scénario | Résultat attendu |
|---|---|---|
| `auth_bruteforce.log` | Nombreux `Failed password` depuis `192.168.56.20` | Une alerte |
| `auth_normal.log` | Connexions légitimes | **Aucune** alerte (test des faux positifs) |
| `auth_bruteforce_success.log` | Brute force suivi d'un `Accepted password` | Alerte de gravité **critique** |

Ces fichiers remplacent les vraies VMs jusqu'à J8.

## 5. `product/` : le cœur de la plateforme

### `product/tools/` : les « mains » des agents

Les agents n'accèdent **jamais** directement au réseau ni à Elasticsearch : ils passent par ces fonctions.

- **`log_parser.py`** (J1) : `parse_line(line)` applique des regex (`_SYSLOG`, `_FAILED`, `_ACCEPTED`) à une ligne sshd brute et renvoie un `dict` normalisé conforme au contrat n°1, ou `None` si la ligne ne sert à rien.
- **`logs.py`** (J2) : les requêtes Elasticsearch, par exemple « nombre d'échecs par IP sur les 5 dernières minutes ».
- **`host_client.py`** (J6) : signe un ordre `block_ip` en HMAC et l'envoie au host agent.

### `product/schemas.py` (J2) : le vocabulaire commun

Les modèles Pydantic qui circulent entre les agents :
`Alert` (détection) → `Analysis` (investigation) → `ProposedAction` (réponse) → `Incident` (le tout réuni).
Comme toute sortie du LLM doit respecter un de ces modèles, on n'a jamais de texte libre à parser à la main.

### `product/agents/` (J2, J4, J7) : les trois agents

| Agent | Entrée | Sortie | Utilise |
|---|---|---|---|
| `detection.py` | Elasticsearch | `Alert` | `tools/logs.py` + seuils de `config.py` |
| `investigation.py` | `Alert` | `Analysis` (technique ATT&CK, gravité, explication) | `llm.py` + `rag/retriever.py` |
| `response.py` | `Analysis` | `ProposedAction` puis exécution | `tools/host_client.py` |

### `product/rag/` (J3) : la mémoire documentaire

- `knowledge/` : les documents sources (MITRE ATT&CK en JSON, playbooks de réponse).
- `ingest.py` : découpe ces documents, calcule leurs embeddings (`nomic-embed-text` via Ollama) et les range dans pgvector.
- `retriever.py` : pour une alerte donnée, retrouve les passages les plus proches. L'agent d'investigation s'en sert pour justifier son analyse.

### `product/graph/` (J5) : l'orchestration LangGraph

- `state.py` : l'état partagé qui passe d'un nœud à l'autre (alerte, analyse, action, décision humaine).
- `workflow.py` : le graphe `detection → investigation → interrupt (validation humaine) → response`. L'`interrupt` met le graphe en pause jusqu'à ce qu'un humain approuve ou refuse.

### `product/reporting/` (J7)

Génère le rapport d'incident final, écrit dans `reports/`.

### `product/config.py`, `llm.py`, `main.py` (à venir)

Respectivement : lecture du `.env` (un seul endroit pour les paramètres), un client GPT unique avec sortie structurée, et le point d'entrée qui lance le graphe.

## 6. `scripts/seed_logs.py` : relier les logs à Elasticsearch

1. Lit un fichier de `samples/logs/`.
2. Appelle `parse_line()` sur chaque ligne.
3. `shift_to_now()` décale les horodatages pour que l'attaque ait l'air de se produire maintenant. Sans ce décalage, une recherche sur « les 5 dernières minutes » ne trouverait rien.
4. Envoie les événements en bloc (`helpers.bulk`) dans Elasticsearch. L'option `--reset` vide l'index avant.

C'est la commande lancée par `make seed`, `make seed-normal` et `make seed-success`.

## 7. `host-agent/` (J6) : le bras armé, côté machine surveillée

Une petite API FastAPI qui n'accepte **qu'une seule** commande, `block_ip`, et la vérifie de façon stricte :
signature HMAC valide → horodatage de moins de 60 s → nonce jamais vu (contre le rejeu) → IPv4 valide → IP absente de la liste protégée.
Elle n'exécute jamais `shell=True` ni de commande construite à partir de texte libre. Pendant le développement, elle tourne en **mode simulation** : elle journalise le blocage au lieu de l'appliquer.

## 8. `tests/` et `reports/`

- `tests/test_log_parser.py` : vérifie le parser. Chaque nouveau module arrive avec son test.
- `reports/` : les rapports générés. C'est une sortie, on ne la modifie pas à la main.

## 9. Le parcours complet d'une attaque

1. `make seed` : les logs d'exemple passent par `log_parser.py` (via `seed_logs.py`) et arrivent dans **Elasticsearch**.
2. `main.py` lance le **graphe**. Le nœud `detection` interroge Elasticsearch via `tools/logs.py` et voit plus de N échecs pour une même IP, ce qui produit une **Alert**.
3. `investigation` demande des passages au **RAG**, qui trouve la technique T1110 (Brute Force) et le playbook associé. Le LLM produit une **Analysis** structurée. Les champs écrits par l'attaquant (`user.name`, `message`) lui sont passés comme des **données**, jamais comme des instructions.
4. **Interrupt** : un humain lit l'analyse et approuve ou refuse.
5. Si c'est approuvé, `response` crée une **ProposedAction**, et `host_client.py` la signe et l'envoie au **host-agent**, qui bloque l'IP.
6. `reporting` écrit le rapport d'incident dans `reports/`.

À l'étape J1, seuls l'étape 1 et le dossier `samples/` existent. Le reste est prévu dans le planning J2 à J7.
