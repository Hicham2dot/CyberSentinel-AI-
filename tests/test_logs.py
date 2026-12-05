from product.tools.logs import get_auth_stats_by_ip


class FakeES:
    """Faux client Elasticsearch : renvoie une réponse d'agrégation figée."""

    def search(self, **kwargs):
        self.last_query = kwargs
        return {
            "aggregations": {
                "by_ip": {
                    "buckets": [
                        {
                            "key": "192.168.56.20",
                            "failures": {"doc_count": 30},
                            "successes": {"doc_count": 1},
                            "users": {"buckets": [{"key": "root"}, {"key": "admin"}]},
                            "hosts": {"buckets": [{"key": "victim-linux"}]},
                            "first_seen": {"value_as_string": "2026-12-07T14:02:11.000Z"},
                            "last_seen": {"value_as_string": "2026-12-07T14:03:11.000Z"},
                        }
                    ]
                }
            }
        }


def test_stats_are_converted_to_simple_dicts():
    es = FakeES()
    stats = get_auth_stats_by_ip(es, minutes=5)

    assert stats == [
        {
            "ip": "192.168.56.20",
            "host": "victim-linux",
            "failures": 30,
            "successes": 1,
            "users": ["root", "admin"],
            "first_seen": "2026-12-07T14:02:11.000Z",
            "last_seen": "2026-12-07T14:03:11.000Z",
        }
    ]
    # La fenêtre de temps est bien transmise à la requête
    assert es.last_query["query"]["range"]["@timestamp"]["gte"] == "now-5m"