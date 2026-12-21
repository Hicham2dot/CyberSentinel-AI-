"""Tests J8 : le pipeline Elasticsearch donne le même résultat que log_parser.py.

Les tests qui ont besoin d'Elasticsearch sont sautés s'il ne tourne pas.
"""

import json

import pytest

from product.tools.log_parser import parse_line
from product.tools.logs import get_client
from scripts.install_pipeline import PIPELINE_FILE

# Même événement écrit de deux façons : format Ubuntu récent (VM) et format des logs d'exemple
LINES = [
    (
        "2026-12-21T12:28:25.123456+00:00 victim-linux sshd-session[7588]: Failed password for labuser from 192.168.56.103 port 58644 ssh2",
        "Dec 21 12:28:25 victim-linux sshd[7588]: Failed password for labuser from 192.168.56.103 port 58644 ssh2",
    ),
    (
        "2026-12-21T12:28:30.000001+00:00 victim-linux sshd[7590]: Failed password for invalid user admin from 192.168.56.103 port 58650 ssh2",
        "Dec 21 12:28:30 victim-linux sshd[7590]: Failed password for invalid user admin from 192.168.56.103 port 58650 ssh2",
    ),
    (
        "2026-12-21T12:29:00.5+00:00 victim-linux sshd-session[7600]: Accepted password for labuser from 192.168.56.103 port 58700 ssh2",
        "Dec 21 12:29:00 victim-linux sshd[7600]: Accepted password for labuser from 192.168.56.103 port 58700 ssh2",
    ),
]

# Lignes qui doivent être ignorées
IGNORED = [
    "2026-12-21T12:30:17.869184+00:00 victim-linux sudo: pam_unix(sudo:session): session opened for user root(uid=0)",
    "2026-12-21T12:28:26.678544+00:00 victim-linux sshd-session[7588]: Connection closed by authenticating user labuser 192.168.56.103 port 58644 [preauth]",
]


def es_or_skip():
    es = get_client()
    if not es.ping():
        pytest.skip("Elasticsearch ne tourne pas (make up)")
    return es


def simulate(es, line):
    """Fait passer une ligne dans le pipeline sans rien enregistrer."""
    pipeline = json.loads(PIPELINE_FILE.read_text(encoding="utf-8"))
    # Filebeat ajoute ses propres champs (host, agent...) : le pipeline doit les remplacer
    document = {"message": line, "host": {"name": "filebeat-host", "os": "linux"}, "agent": {"type": "filebeat"}}
    result = es.ingest.simulate(pipeline=pipeline, docs=[{"_source": document}])
    return result["docs"][0]["doc"]["_source"] if result["docs"][0] else None


def test_pipeline_file_accepts_both_process_names():
    text = PIPELINE_FILE.read_text(encoding="utf-8")
    json.loads(text)  # le fichier est un JSON valide
    assert "sshd|sshd-session" in text


@pytest.mark.parametrize("vm_line, sample_line", LINES)
def test_pipeline_matches_log_parser(vm_line, sample_line):
    es = es_or_skip()
    from_pipeline = simulate(es, vm_line)
    from_parser = parse_line(sample_line)

    # La date est écrite différemment (UTC avec Z côté pipeline) : on compare tout le reste
    del from_pipeline["@timestamp"]
    del from_parser["@timestamp"]
    assert from_pipeline == from_parser


def test_pipeline_converts_date_to_utc():
    es = es_or_skip()
    line = "2026-12-21T13:28:25.000000+01:00 victim-linux sshd-session[1]: Failed password for root from 192.168.56.103 port 1 ssh2"
    assert simulate(es, line)["@timestamp"].startswith("2026-12-21T12:28:25")


@pytest.mark.parametrize("line", IGNORED)
def test_pipeline_drops_other_lines(line):
    es = es_or_skip()
    assert simulate(es, line) is None
