"""Builds netaudit's audit report from parsed scan results."""

from netaudit.rules import get_risk


def collect_findings(hosts):
    """Flatten hosts into a list of findings, one per open port.
    
        Args:
            hosts (list): Hosts from parse_nmap_xml, each with an "address" and a list of "ports".
    
        Returns:
            list: One finding per open port, each a dict with address, port, service, risk, reason and fix.
        """
    findings = []  # holds one finding per open port

    for host in hosts:

        for port in host["ports"]:

            rule = get_risk(port['service'])

            findings.append({
                "address": host['address'],
                "port":    port['port'],
                "service": port['service'],
                "risk":    rule['risk'],
                "reason":  rule['reason'],
                "fix":     rule['fix'],
            })

    return findings
