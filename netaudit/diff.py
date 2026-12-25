"""Compares two parsed scans to find ports that opened or closed."""



def ports_as_set(hosts):
    """Turn parsed hosts into a set of open ports.

    Args:
        hosts (list): Hosts from parse_nmap_xml, each with an "address" and a list of "ports".

    Returns:
        set: One (address, port, service) tuple per open port.
    """
    open_ports = set()
    for host in hosts:
        for port in host["ports"]:
            open_ports.add((host["address"], port["port"], port["service"]))
    return open_ports


def diff_scans(old_hosts, new_hosts):
    """Compare two scans and find what changed.

    Args:
        old_hosts (list): Hosts from the earlier scan.
        new_hosts (list): Hosts from the later scan.

    Returns:
        dict: "opened" holds ports only in the new scan, "closed" holds ports only in the old scan.
    """
    old = ports_as_set(old_hosts)
    new = ports_as_set(new_hosts)
    return {"opened": sorted(new - old), "closed": sorted(old - new)}

    