"""Tests for diff_scans: opened, closed and unchanged ports."""

from netaudit.diff import diff_scans

OLD = [{"address": "10.0.0.5", "ports": [{"port": 22, "service": "ssh"}]}]
NEW = [{"address": "10.0.0.5", "ports": [{"port": 22, "service": "ssh"},
                                         {"port": 8080, "service": "http"}]}]


def test_new_port_shows_as_opened():
    changes = diff_scans(OLD, NEW)
    assert changes["opened"] == [("10.0.0.5", 8080, "http")]
    assert changes["closed"] == []


def test_removed_port_shows_as_closed():
    changes = diff_scans(NEW, OLD)
    assert changes["closed"] == [("10.0.0.5", 8080, "http")]


def test_same_scan_has_no_changes():
    changes = diff_scans(OLD, OLD)
    assert changes == {"opened": [], "closed": []}