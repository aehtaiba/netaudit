import xml.etree.ElementTree as ET

def parse_nmap_xml(path):
    """
    Parses an Nmap XML file and returns a list of dictionaries containing host information.

    Args:
        path (str): The path to the Nmap XML file.
    """

    tree = ET.parse(path)
    root = tree.getroot()
    hosts = root.findall("host")

    info = []  # holds final info extracted from hosts and ports               

    for host in hosts:

        state = host.find("status").get("state")

        # Skip hosts that didn't respond. They don't have active ports.
        if state != "up": 

            continue

        ip = host.find("address").get("addr")

        ports = []  # open ports for this host only, reset for each host

        for port in  host.findall("ports/port"):

            port_state = port.find("state").get("state")
            
            # skip ports that aren't open because they're not active
            if port_state != "open":

                continue 

            port_id = int(port.get("portid"))  # convert port id into an int for sorting/comparing
            port_service_name = port.find("service").get("name")
            ports.append({"port": port_id, "service": port_service_name})

        info.append({"address": ip, "ports": ports})

    return info

print(parse_nmap_xml("scans/scan1.xml"))


