"""Unit tests for Burp project-config scope parsing (moved out of apps/)."""

from pwnproxy.services.session.burp_import import parse_burp_scope


class TestParseBurpScope:
    def test_target_scope_prefix_url_and_pattern_rules(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"prefix": "https://api.example.com/*"},
                        {"url": "https://static.example.com/app.js"},
                        {"pattern": "https://cdn.example.com/*"},
                    ],
                    "exclude": [{"prefix": "https://api.example.com/admin/*"}],
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": [
                "https://api.example.com/*",
                "https://static.example.com/app.js",
                "https://cdn.example.com/*",
            ],
            "exclude": ["https://api.example.com/admin/*"],
        }

    def test_protocol_host_port_file_rule_is_reconstructed(self):
        data = {
            "scope": {
                "in_scope": [
                    {
                        "protocol": "https",
                        "host": r"^api\.example\.com$",
                        "port": "8443",
                        "file": r"^/v1/.*$",
                    }
                ],
                "out_of_scope": [],
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com:8443/v1/.*"],
            "exclude": [],
        }

    def test_default_port_and_missing_file_get_plain_suffix(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"protocol": "https", "host": "api.example.com", "port": "443"}
                    ]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com/*"],
            "exclude": [],
        }

    def test_file_without_leading_slash_falls_back_to_wildcard(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {
                            "protocol": "http",
                            "host": "api.example.com",
                            "file": "v1/$",
                        }
                    ]
                }
            }
        }
        assert parse_burp_scope(data)["include"] == ["http://api.example.com/*"]

    def test_rule_without_host_is_dropped_but_others_survive(self):
        data = {
            "target": {
                "scope": {
                    "include": [
                        {"protocol": "https"},
                        {"prefix": "https://api.example.com/*"},
                    ]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://api.example.com/*"],
            "exclude": [],
        }

    def test_no_scope_returns_none(self):
        assert parse_burp_scope({}) is None
        assert parse_burp_scope({"target": {"scope": {}}}) is None
        assert parse_burp_scope({"target": {"scope": {"include": [], "exclude": []}}}) is None

    def test_non_dict_rules_are_ignored(self):
        data = {
            "target": {
                "scope": {
                    "include": ["https://api.example.com/*", {"prefix": "https://ok.example.com/*"}]
                }
            }
        }
        assert parse_burp_scope(data) == {
            "include": ["https://ok.example.com/*"],
            "exclude": [],
        }
