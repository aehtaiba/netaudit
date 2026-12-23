from netaudit.parser import parse_nmap_xml

result = parse_nmap_xml("scans/scan1.xml")

for host in result:

    print(f"IP: {host['address']}")

    for port in host["ports"]:
 
        print(f"    {port['port']}    {port['service']}")

        


