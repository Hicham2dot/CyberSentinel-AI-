# CyberSentinel AI

Plateforme multi-agents qui joue le rôle d'un SOC : elle détecte, analyse et répond aux incidents de cybersécurité, avec validation humaine avant toute action sensible.

> Statut : MVP en cours. Scénario visé : détection et blocage d'un brute force SSH.

## Architecture

| Partie | Rôle |
| --- | --- |
| `product/` | La plateforme : agents (Detection, Investigation, Response), graphe LangGraph, RAG, rapports |
| `host-agent/` | À installer sur chaque machine surveillée : exécute les ordres signés (mode simulation ou réel) |
| `samples/` | Logs d'exemple pour développer et tester sans machine réelle |
| `docs/contracts.md` | Format commun des logs et ordre `block_ip` : les deux contrats fixes du projet |

La plateforme est développée sur des logs d'exemple, puis testée sur des VMs (victime + attaquant) à la fin du MVP.

## Démarrage

Prérequis : Docker avec Compose, Python 3.12 ou plus, `make`.

```bash
cp .env.example .env
cp hosts.example.yml hosts.yml
make install     # environnement Python
make up          # Elasticsearch, PostgreSQL + pgvector, Ollama
make status      # attendre que Elasticsearch soit "green" ou "yellow"
make seed        # charge le brute force d'exemple
make test
```

Vérifier les événements chargés :

```bash
curl -s "http://localhost:9200/cybersentinel-auth/_count"
```
