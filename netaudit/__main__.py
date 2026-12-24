from netaudit.parser import parse_nmap_xml
from netaudit.rules import get_risk
import argparse

# setting up command line: 'netaudit parse <xml_file>'.
parser = argparse.ArgumentParser(prog="netaudit")
sub = parser.add_subparsers(dest="command", required =True)

parse_cmd = sub.add_parser("parse", help="Read a saved nmap XML file")
parse_cmd.add_argument("xml_file")

args = parser.parse_args()

# Runs when user uses the parse command
if args.command == "parse":

    result = parse_nmap_xml(args.xml_file)

    # Prints every host's IP, ports, service and risk
    for host in result:
    
        print(f"IP: {host['address']}")

        for port in host["ports"]:
            service_rules = get_risk(port['service'])
            
            print(f"    Port: {port['port']:<8}    Service: {port['service']:<12}    Risk: {service_rules['risk']:<10}")
            print(f"    Reason:    {service_rules['reason']}\n    Fix:       {service_rules['fix']}\n")
