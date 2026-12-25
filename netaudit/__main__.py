from netaudit.parser import parse_nmap_xml
from netaudit.rules import get_risk
from netaudit.report import collect_findings, group_by_risk, build_report
from netaudit.diff import diff_scans
import argparse


# setting up command line: 'netaudit parse <xml_file>'.
parser = argparse.ArgumentParser(prog="netaudit")
sub = parser.add_subparsers(dest="command", required =True)

parse_cmd = sub.add_parser("parse", help="Read a saved nmap XML file")
parse_cmd.add_argument("xml_file")
parse_cmd.add_argument("--output", help="Save the report to a Markdown file instead of printing it")
diff_cmd = sub.add_parser("diff", help="Compare two nmap XML scans")
diff_cmd.add_argument("old_file")
diff_cmd.add_argument("new_file")

args = parser.parse_args()

# Runs when user uses the parse command
if args.command == "parse":

    result = parse_nmap_xml(args.xml_file)
    report = build_report(group_by_risk(collect_findings(result)), args.xml_file)

    # Save to a file if --output was given, otherwise print to the screen
    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"Report saved to {args.output}")

    else:
        # Prints every host's IP, ports, service and risk
        for host in result:
            print(f"IP: {host['address']}")

            for port in host["ports"]:
                service_rules = get_risk(port['service'])

                print(f"    Port: {port['port']:<8}    Service: {port['service']:<12}    Risk: {service_rules['risk']:<10}")
                print(f"    Reason:    {service_rules['reason']}\n    Fix:       {service_rules['fix']}\n")

# Runs when user uses the diff command
elif args.command == "diff":

    changes = diff_scans(parse_nmap_xml(args.old_file), parse_nmap_xml(args.new_file))

    print("Newly opened ports:")
    if not changes["opened"]:
        print("    None")
    for address, port, service in changes["opened"]:
        risk = get_risk(service)["risk"]
        print(f"    {address} port {port} ({service}) - Risk: {risk}")

    print(f"\nClosed ports:")
    if not changes["closed"]:
        print("    None")
    for address, port, service in changes["closed"]:
        print(f"    {address} port {port} ({service})")

    