from product.agents.detection import detect_bruteforce

def make_stats(failures,successes):
    return {
        "ip": "192.168.56.20",
        "host": "victim-linux",
        "failures": failures,
        "successes": successes,
        "users": ["admin", "root"],
        "first_seen": "2026-12-07T14:02:11.000Z",
        "last_seen": "2026-12-07T14:03:40.000Z",
    }


def test_detect_bruteforce_gives_high_alert():
    alerts=detect_bruteforce([make_stats(failures=48, successes=0)], threshold=5)
    assert len(alerts)==1
    assert alerts[0].severity=="high"
    assert alerts[0].failure_count==48
    assert alerts[0].source_ip=="192.168.56.20"

def test_below_threshold_does_not_trigger_alert():
    alerts=detect_bruteforce([make_stats(failures=3, successes=1)], threshold=5)
    assert len(alerts)==0


def test_success_after_failures_is_critical():
    alerts = detect_bruteforce([make_stats(failures=30, successes=1)], threshold=5)
    assert alerts[0].severity == "critical"
    assert alerts[0].success_after_failures is True