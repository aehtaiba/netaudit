"""Tests for collecting, grouping and building the audit report."""

from netaudit.report import collect_findings, group_by_risk, build_report

HOSTS = [{"address": "10.0.0.5", "ports": [{"port": 23, "service": "telnet"},
                                           {"port": 22, "service": "ssh"}]}]


def test_one_finding_per_port():
    assert len(collect_findings(HOSTS)) == 2


def test_findings_grouped_by_risk():
    groups = group_by_risk(collect_findings(HOSTS))
    assert len(groups["HIGH"]) == 1
    assert len(groups["LOW"]) == 1
    assert groups["MEDIUM"] == []


def test_report_lists_findings_and_empty_levels():
    report = build_report(group_by_risk(collect_findings(HOSTS)), "test.xml")
    assert "# Network Audit Report" in report
    assert "10.0.0.5 port 23 (telnet)" in report
    assert "- None found" in report