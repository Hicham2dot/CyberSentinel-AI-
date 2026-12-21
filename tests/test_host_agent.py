"""Tests J6 : signature côté produit et vérifications côté host agent (sans réseau)."""

from datetime import datetime, timezone
import subprocess

import pytest
from fastapi.testclient import TestClient

import host_agent
import order_checks
from product.tools.host_client import build_order, find_responder_url, sign_order

SECRET = "secret-de-test"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(host_agent, "SECRET", SECRET)
    monkeypatch.setattr(host_agent, "PROTECTED_IPS", ["192.168.56.1"])
    monkeypatch.setattr(host_agent, "seen_nonces", set())
    return TestClient(host_agent.app)


# --- côté produit ---

def test_build_order_is_signed_correctly():
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    assert order["action"] == "block_ip"
    assert order["timestamp"].endswith("Z")
    assert order_checks.check_signature(SECRET, order) is None


def test_sign_order_matches_host_agent():
    order = {"action": "block_ip", "ip": "1.2.3.4", "incident_id": "I", "timestamp": "T", "nonce": "N"}
    assert sign_order(SECRET, "block_ip", "1.2.3.4", "I", "T", "N") == order_checks.compute_signature(SECRET, order)


def test_find_responder_url(tmp_path):
    hosts_file = tmp_path / "hosts.yml"
    hosts_file.write_text("hosts:\n  - name: victim-linux\n    responder_url: http://127.0.0.1:8700\n")
    assert find_responder_url("victim-linux", str(hosts_file)) == "http://127.0.0.1:8700"
    with pytest.raises(ValueError):
        find_responder_url("inconnue", str(hosts_file))


# --- vérifications une par une ---

def test_wrong_secret_is_refused():
    order = build_order("192.168.56.20", "INC-0001", "autre-secret")
    assert order_checks.check_signature(SECRET, order) == "signature invalide"


def test_empty_secret_is_refused():
    order = build_order("192.168.56.20", "INC-0001", "")
    assert order_checks.check_signature("", order) == "secret non configuré"


def test_strange_signature_is_refused():
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    order["signature"] = "é" * 64
    assert order_checks.check_signature(SECRET, order) == "signature invalide"


def test_timestamp_checks():
    now = datetime(2026, 12, 7, 14, 4, 0, tzinfo=timezone.utc)
    assert order_checks.check_timestamp("2026-12-07T14:03:30Z", now) is None
    assert order_checks.check_timestamp("2026-12-07T14:02:00Z", now) == "ordre expiré"
    assert order_checks.check_timestamp("2026-12-07T14:06:00Z", now) == "ordre expiré"
    assert order_checks.check_timestamp("pas une date", now) == "horodatage invalide"
    assert order_checks.check_timestamp("2026-12-07T14:04:00", now) == "horodatage sans fuseau"


def test_nonce_is_used_only_once():
    seen = set()
    assert order_checks.check_nonce("abc", seen) is None
    assert order_checks.check_nonce("abc", seen) == "nonce déjà utilisé"


@pytest.mark.parametrize("ip, expected", [
    ("192.168.56.20", None),
    ("127.0.0.1", "IP protégée"),
    ("192.168.56.1", "IP protégée"),
    ("999.1.1.1", "IPv4 invalide"),
    ("1.2.3.4; rm -rf /", "IPv4 invalide"),
    ("::1", "IPv4 invalide"),
])
def test_check_ip(ip, expected):
    assert order_checks.check_ip(ip, ["192.168.56.1"]) == expected


# --- serveur complet ---

def test_valid_order_is_applied(client):
    response = client.post("/actions", json=build_order("192.168.56.20", "INC-0001", SECRET))
    assert response.status_code == 200
    assert response.json() == {
        "status": "applied",
        "mode": "simulation",
        "command": "iptables -I INPUT -s 192.168.56.20 -j DROP",
    }


def test_replayed_order_is_refused(client):
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    client.post("/actions", json=order)
    response = client.post("/actions", json=order)
    assert response.status_code == 403
    assert response.json()["detail"] == "nonce déjà utilisé"


def test_modified_ip_is_refused(client):
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    order["ip"] = "192.168.56.30"
    response = client.post("/actions", json=order)
    assert response.status_code == 403
    assert response.json()["detail"] == "signature invalide"


def test_other_action_is_refused(client):
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    order["action"] = "delete_files"
    response = client.post("/actions", json=order)
    assert response.json()["detail"] == "action non autorisée"


def test_old_order_is_refused(client):
    order = {"action": "block_ip", "ip": "192.168.56.20", "incident_id": "INC-0001",
             "timestamp": "2020-01-01T00:00:00Z", "nonce": "n1"}
    order["signature"] = order_checks.compute_signature(SECRET, order)
    response = client.post("/actions", json=order)
    assert response.json()["detail"] == "ordre expiré"


def test_protected_ip_is_refused(client):
    response = client.post("/actions", json=build_order("127.0.0.1", "INC-0001", SECRET))
    assert response.status_code == 403
    assert response.json()["detail"] == "IP protégée"


def test_missing_field_is_refused(client):
    order = build_order("192.168.56.20", "INC-0001", SECRET)
    del order["signature"]
    response = client.post("/actions", json=order)
    assert response.status_code == 422



# --- J9 : mode real (subprocess.run est remplacé : aucun iptables n'est lancé pendant les tests) ---

class FakeRun:
    """Enregistre les commandes au lieu de les exécuter."""

    def __init__(self, check_returncode=1, fail=False):
        self.calls = []
        self.check_returncode = check_returncode  # 1 = règle absente, 0 = déjà présente
        self.fail = fail

    def __call__(self, command, **options):
        assert "shell" not in options  # jamais shell=True
        self.calls.append(command)
        if command[1] == "-C":
            return subprocess.CompletedProcess(command, self.check_returncode)
        if self.fail:
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0)


@pytest.fixture
def real_client(client, monkeypatch):
    fake_run = FakeRun()
    monkeypatch.setattr(host_agent, "MODE", "real")
    monkeypatch.setattr(host_agent.subprocess, "run", fake_run)
    return client, fake_run


def test_real_mode_runs_exact_iptables_command(real_client):
    client, fake_run = real_client
    response = client.post("/actions", json=build_order("192.168.56.103", "INC-0001", SECRET))
    assert response.status_code == 200
    assert response.json()["mode"] == "real"
    assert fake_run.calls == [
        ["iptables", "-C", "INPUT", "-s", "192.168.56.103", "-j", "DROP"],
        ["iptables", "-I", "INPUT", "-s", "192.168.56.103", "-j", "DROP"],
    ]


def test_real_mode_does_not_add_rule_twice(real_client):
    client, fake_run = real_client
    fake_run.check_returncode = 0  # la règle existe déjà
    response = client.post("/actions", json=build_order("192.168.56.103", "INC-0001", SECRET))
    assert response.status_code == 200
    assert len(fake_run.calls) == 1  # seulement la vérification -C


def test_real_mode_iptables_failure(real_client):
    client, fake_run = real_client
    fake_run.fail = True
    response = client.post("/actions", json=build_order("192.168.56.103", "INC-0001", SECRET))
    assert response.status_code == 500
    assert response.json()["detail"] == "échec de iptables"


def test_real_mode_refused_order_runs_nothing(real_client):
    client, fake_run = real_client
    order = build_order("192.168.56.103", "INC-0001", SECRET)
    order["ip"] = "192.168.56.1"
    client.post("/actions", json=order)
    assert fake_run.calls == []


@pytest.mark.parametrize("mode", ["simulation", "REAL", ""])
def test_only_exact_real_executes(client, monkeypatch, mode):
    fake_run = FakeRun()
    monkeypatch.setattr(host_agent, "MODE", mode)
    monkeypatch.setattr(host_agent.subprocess, "run", fake_run)
    response = client.post("/actions", json=build_order("192.168.56.103", "INC-0001", SECRET))
    assert response.json()["mode"] == "simulation"
    assert fake_run.calls == []