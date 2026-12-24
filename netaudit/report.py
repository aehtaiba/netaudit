"""Builds netaudit's audit report from parsed scan results."""

from netaudit.rules import get_risk


def collect_findings(hosts):
    """Flatten hosts into a list of findings, one per open port.
    
        Args:
            hosts (list): Hosts from parse_nmap_xml, each with an "address" and a list of "ports".
    
        Returns:
            list: One finding per open port, each a dict with address, port, service, risk, reason and fix.
        """
    findings = []  # Holds one finding per open port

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


def group_by_risk(findings):
    """Group every ports finding by risk level
        
            Args:
                findings (list): Findings from collect_findings, each a dict with address, port, service, risk, reason and fix.
        
            Returns:
                dict: Maps each risk level (HIGH, MEDIUM, LOW, UNKNOWN) to a list of its findings.
            """

    by_risk = {"HIGH": [], "MEDIUM": [], "LOW": [], "UNKNOWN": []}  # Holds open ports and groups them by risk level
    
    for finding in findings:

        by_risk[finding["risk"]].append(finding)

    return by_risk


def build_report(groups, source):
    """Build a Markdown audit report from grouped findings.

    Args:
        groups (dict): Findings grouped by risk level, from group_by_risk.
        source (str): Path of the scanned nmap XML file, shown at the top of the report.

    Returns:
        str: The full report as Markdown text, with a summary of counts
            and one section per risk level.
    """

    lines = []

    lines.append("# Network Audit Report")
    lines.append(source)
    lines.append("")
    lines.append("## Summary")
    lines.append("")

    # Summary: how many findings each risk level has
    for risk, findings_list in groups.items():

        lines.append(f"- {risk}: {len(findings_list)}")

    # One section per risk level, listing each finding with its reason and fix
    for risk, items in groups.items():
        lines.append("")
        lines.append(f"## {risk} risk")

        if not items:  # Empty risk level
            lines.append("- None found")

        for finding in items:
            lines.append(f"- {finding['address']} port {finding['port']} ({finding['service']}): {finding['reason']}. Fix: {finding['fix']}")

    return "\n".join(lines)