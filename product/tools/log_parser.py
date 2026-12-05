"""Normalisation des lignes sshd de auth.log vers un schéma commun (inspiré d'ECS).

Le produit ne travaille que sur ce format : peu importe d'où viennent les logs
(fichier d'exemple, Filebeat sur une VM, autre machine), les règles restent les mêmes.
"""

from __future__ import annotations

import re
from datetime import datetime

# Ex. : "Dec  7 14:02:11 victim-linux sshd[2231]: Failed password for invalid user admin from 192.168.56.20 port 51022 ssh2"
_SYSLOG = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<process>[\w\-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<message>.*)$"
)
_FAILED = re.compile(
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)


def parse_line(line: str, year: int | None = None) -> dict | None:
    """Transforme une ligne sshd en événement normalisé, ou None si elle n'est pas utile."""
    m = _SYSLOG.match(line.strip())
    if not m or m["process"] != "sshd":
        return None

    year = year or datetime.now().year
    timestamp = datetime.strptime(
        f"{year} {m['month']} {int(m['day'])} {m['time']}", "%Y %b %d %H:%M:%S"
    )
    message = m["message"]

    event = {
        "@timestamp": timestamp.isoformat(),
        "host": {"name": m["host"]},
        "process": {"name": "sshd", "pid": int(m["pid"]) if m["pid"] else None},
        "event": {"category": "authentication", "dataset": "auth"},
        "message": message,
    }

    if f := _FAILED.search(message):
        event["event"]["outcome"] = "failure"
        event["user"] = {"name": f["user"], "exists": f["invalid"] is None}
        event["source"] = {"ip": f["ip"], "port": int(f["port"])}
        return event

    if a := _ACCEPTED.search(message):
        event["event"]["outcome"] = "success"
        event["user"] = {"name": a["user"], "exists": True}
        event["source"] = {"ip": a["ip"], "port": int(a["port"])}
        event["auth"] = {"method": a["method"]}
        return event

    return None
