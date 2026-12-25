"""Tests for get_risk: known services and the UNKNOWN fallback."""

from netaudit.rules import get_risk


def test_known_service_returns_its_value():
    assert get_risk("telnet")["risk"] == "HIGH"


def test_unknown_service_returns_its_value():
    rule = get_risk("madeup")
    assert rule["risk"] == "UNKNOWN"
    assert "madeup" in rule["reason"]
    