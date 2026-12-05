# Contrats de CyberSentinel AI

Ces deux formats sont fixés dès le début du projet et **ne changent plus**.
Ils permettent de développer la plateforme sans VM, puis de brancher les VMs à la fin sans modifier le code.

## Contrat n°1 : format commun des logs

Tout événement d'authentification qui arrive dans Elasticsearch (index `cybersentinel-auth`) respecte ce format,
qu'il vienne d'un fichier d'exemple (`scripts/seed_logs.py`) ou de Filebeat sur une machine surveillée.
Les noms de champs suivent Elastic Common Schema (ECS).

| Champ | Type | Exemple | Obligatoire |
| --- | --- | --- | --- |
| `@timestamp` | date ISO 8601 | `2026-12-07T14:02:11` | oui |
| `host.name` | texte | `victim-linux` | oui |
| `event.category` | texte | `authentication` | oui |
| `event.dataset` | texte | `auth` | oui |
| `event.outcome` | `success` ou `failure` | `failure` | oui |
| `source.ip` | IP | `192.168.56.20` | oui |
| `source.port` | entier | `51022` | non |
| `user.name` | texte | `admin` | oui |
| `user.exists` | booléen | `false` (utilisateur inconnu du système) | non |
| `auth.method` | `password` ou `publickey` | `password` | non (succès seulement) |
| `process.name` | texte | `sshd` | oui |
| `message` | texte brut | ligne sshd d'origine | oui |

Exemple :

```json
{
  "@timestamp": "2026-12-07T14:02:11",
  "host": {"name": "victim-linux"},
  "process": {"name": "sshd", "pid": 2231},
  "event": {"category": "authentication", "dataset": "auth", "outcome": "failure"},
  "user": {"name": "admin", "exists": false},
  "source": {"ip": "192.168.56.20", "port": 51022},
  "message": "Failed password for invalid user admin from 192.168.56.20 port 51022 ssh2"
}
```

> Sécurité : `user.name` et `message` sont écrits par l'attaquant. Ils sont transmis au LLM comme données, jamais comme instructions.

## Contrat n°2 : ordre `block_ip`

Le produit envoie cet ordre au host agent de la machine visée (`POST /actions`), uniquement après validation humaine.
Le host agent accepte exactement le même message en mode simulation (il journalise la commande) et en mode réel (il l'exécute).

```json
{
  "action": "block_ip",
  "ip": "192.168.56.20",
  "incident_id": "INC-0001",
  "timestamp": "2026-12-07T14:04:02Z",
  "nonce": "8f3c2a9e1b7d4c60",
  "signature": "hex(HMAC-SHA256(secret, action|ip|incident_id|timestamp|nonce))"
}
```

Le host agent **refuse** l'ordre si :

- la signature est absente ou fausse ;
- l'horodatage a plus de 60 secondes (protection contre le rejeu) ;
- le `nonce` a déjà été vu ;
- `action` n'est pas `block_ip` ;
- `ip` n'est pas une adresse IPv4 valide, ou appartient à une liste protégée (l'IP du produit, 127.0.0.0/8).

Réponse :

```json
{"status": "applied", "mode": "simulation", "command": "iptables -I INPUT -s 192.168.56.20 -j DROP"}
```
