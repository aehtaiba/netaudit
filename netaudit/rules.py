"""Risk rules for netaudit: maps services to a risk level, reason and fix."""

# Every key is a service name as nmap reports it
# To add a new rule, start a new line and follow the format
RULES = {

    "telnet":        {"risk": "HIGH", "reason": "Sends logins in plaintext", "fix": "Disable it or use SSH"},
    "ftp":           {"risk": "HIGH", "reason": "Sends logins in plaintext", "fix": "Disable it or use SFTP"},
    "microsoft-ds":  {"risk": "HIGH", "reason": "SMB file sharing, common ransomeware target", "fix": "turn off file sharing if unused, or firewall it"},
    "ms-wbt-server": {"risk": "HIGH", "reason": "Remote desktop, can be bruteforced", "fix": "Disable or limit to trusted devices"},
    "vnc":           {"risk": "HIGH", "reason": "Remote control, often weakly protected", "fix": "Disable or require strong password"},
    "netbios-ssn":   {"risk": "MEDIUM", "reason": "Old windows file sharing, leaks device info", "fix": "Disable netBIOS if unused"},
    "msrpc":         {"risk": "MEDIUM", "reason": "Windows remote management, can be exploited", "fix": "Firewall it from other devices"},
    "upnp":          {"risk": "MEDIUM", "reason": "Can open router ports without permission", "fix": "Disable uPnP on the router"},
    "http":          {"risk": "MEDIUM", "reason": "Unencrypted webpage", "fix": "Use HTTPS and change default passwords"},
    "ssh":           {"risk": "LOW", "reason": "Secure remote login, but can be targeted for password guessing", "fix": "Use key based login, and disable root login"},
}


def get_risk(service):
    """Return the risk rule for a service.

    Args:
        service (str): The service name reported by nmap, e.g. "telnet".

    Returns:
        dict: A rule with "risk", "reason" and "fix" keys. Unknown rules get a rule with risk "UNKNOWN".
    """

    # Rule for unknown services, flagged for a person to inspect manually
    UNKNOWN_RULE =  {"risk": "UNKNOWN", "reason": f"{service} is not in the rule list, further human inspection is needed", "fix": "Find out what this service is and close it if unused"}

    return RULES.get(service, UNKNOWN_RULE)

