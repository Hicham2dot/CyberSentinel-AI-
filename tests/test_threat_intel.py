"""Tests du Threat Intelligence Agent, sans réseau ni PostgreSQL."""

import json
from datetime import datetime, timezone
from pathlib import Path

from product.agents import threat_intel as agent
from product.schemas import ThreatReport
from product.tools import threat_intel as tools

FIXTURES = Path(__file__).parent / "fixtures"
PUBLIC_IP = "185.220.101.1"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def must_not_be_called(*args, **kwargs):
    raise AssertionError("cette fonction ne devait pas être appelée")


def test_malicious_ip():
    report = agent.compute_verdict(PUBLIC_IP, load("vt_malicious.json"), load("otx_malicious.json"))
    assert report.verdict == "malicious"
    assert report.malicious_engines == 12
    assert report.country == "DE"
    assert report.sources == ["virustotal", "otx"]


def test_clean_ip():
    report = agent.compute_verdict(PUBLIC_IP, load("vt_clean.json"), None)
    assert report.verdict == "clean"


def test_no_source_gives_unknown():
    assert agent.compute_verdict(PUBLIC_IP, None, None).verdict == "unknown"


def test_only_otx_gives_suspicious():
    report = agent.compute_verdict(PUBLIC_IP, None, load("otx_malicious.json"))
    assert report.verdict == "suspicious"


def test_lab_ip_is_internal_without_any_call(monkeypatch):
    monkeypatch.setattr(tools, "read_cache", must_not_be_called)
    monkeypatch.setattr(tools, "fetch_virustotal", must_not_be_called)
    monkeypatch.setattr(tools, "fetch_otx", must_not_be_called)
    assert agent.check_ip("192.168.56.103").verdict == "internal"


def test_cache_hit_skips_api(monkeypatch):
    cached = ThreatReport(ip=PUBLIC_IP, verdict="malicious", from_cache=True,
                          checked_at=datetime.now(timezone.utc))
    monkeypatch.setattr(tools, "read_cache", lambda ip, hours: cached)
    monkeypatch.setattr(tools, "fetch_virustotal", must_not_be_called)
    report = agent.check_ip(PUBLIC_IP)
    assert report.from_cache is True
    assert report.verdict == "malicious"


def test_cache_miss_calls_api_and_writes_cache(monkeypatch):
    written = []
    monkeypatch.setattr(tools, "read_cache", lambda ip, hours: None)
    monkeypatch.setattr(tools, "fetch_virustotal", lambda ip: load("vt_malicious.json"))
    monkeypatch.setattr(tools, "fetch_otx", lambda ip: None)
    monkeypatch.setattr(tools, "write_cache", lambda report: written.append(report))
    report = agent.check_ip(PUBLIC_IP)
    assert report.verdict == "malicious"
    assert len(written) == 1


def test_unknown_is_not_cached(monkeypatch):
    monkeypatch.setattr(tools, "read_cache", lambda ip, hours: None)
    monkeypatch.setattr(tools, "fetch_virustotal", lambda ip: None)
    monkeypatch.setattr(tools, "fetch_otx", lambda ip: None)
    monkeypatch.setattr(tools, "write_cache", must_not_be_called)
    assert agent.check_ip(PUBLIC_IP).verdict == "unknown"
