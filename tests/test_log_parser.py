from pathlib import Path

from product.tools.log_parser import parse_line

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "logs"


def test_failed_password_invalid_user():
    e = parse_line(
        "Dec  7 14:02:11 victim-linux sshd[2231]: Failed password for invalid user admin "
        "from 192.168.56.20 port 51022 ssh2",
        year=2026,
    )
    assert e["@timestamp"] == "2026-12-07T14:02:11"
    assert e["host"]["name"] == "victim-linux"
    assert e["event"]["outcome"] == "failure"
    assert e["user"] == {"name": "admin", "exists": False}
    assert e["source"] == {"ip": "192.168.56.20", "port": 51022}


def test_failed_password_existing_user():
    e = parse_line(
        "Dec  7 14:02:13 victim-linux sshd[2233]: Failed password for root from 192.168.56.20 port 51024 ssh2",
        year=2026,
    )
    assert e["user"] == {"name": "root", "exists": True}


def test_accepted_password():
    e = parse_line(
        "Dec  7 14:03:11 victim-linux sshd[2400]: Accepted password for labuser from 192.168.56.20 port 51200 ssh2",
        year=2026,
    )
    assert e["event"]["outcome"] == "success"
    assert e["auth"]["method"] == "password"


def test_ignores_other_lines():
    assert parse_line("Dec  7 09:00:05 victim-linux CRON[1101]: pam_unix(cron:session): session opened") is None
    assert parse_line("not a syslog line") is None


def test_samples_counts():
    def failures(name):
        events = [parse_line(l) for l in (SAMPLES / name).read_text().splitlines()]
        return sum(1 for e in events if e and e["event"]["outcome"] == "failure")

    assert failures("auth_bruteforce.log") == 48
    assert failures("auth_normal.log") == 3
