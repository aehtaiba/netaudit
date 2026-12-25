"""Tests for parse_nmap_xml: skipping down hosts and non-open ports."""

from netaudit.parser import parse_nmap_xml

SAMPLE = "tests/sample_scan.xml"


def test_skips_down_hosts():
    hosts = parse_nmap_xml(SAMPLE)
    assert len(hosts) == 1
    assert hosts [0]["address"] == "10.0.0.5"


def test_keeps_only_open_ports():
    ports = parse_nmap_xml(SAMPLE)[0]["ports"]
    assert ports == [{"port": 23, "service": "telnet"}, {"port": 22, "service": "ssh"}]