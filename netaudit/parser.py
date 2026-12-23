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
    len(hosts)

    # list to hold hosts

    info = []

    for host in hosts:

        state = host.find("status").get("state")

        if state != "up":

            continue

        ip = host.find("address").get("addr")
        info.append({"address": ip})

    return info



        








print(parse_nmap_xml("scans/scan1.xml"))


