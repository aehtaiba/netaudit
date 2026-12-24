import argparse

from netaudit.parser import parse_nmap_xml

# setting up command line: 'netaudit parse <xml_file>'.
parser = argparse.ArgumentParser(prog="netaudit")
sub = parser.add_subparsers(dest="command", required =True)

parse_cmd = sub.add_parser("parse", help="Read a saved nmap XML file")
parse_cmd.add_argument("xml_file")

args = parser.parse_args()

# Runs when user uses the parse command
if args.command == "parse":

    result = parse_nmap_xml(args.xml_file)

    # Prints every host's IP and ports
    for host in result:

        print(f"IP: {host['address']}")

        for port in host["ports"]:
    
            print(f"    {port['port']}    {port['service']}")
