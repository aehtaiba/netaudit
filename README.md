# netaudit

A command-line tool that turns nmap scans into a security audit: it flags risky open ports, explains why they're risky, suggests a fix, and tracks what changed between scans.

## Why I built this

nmap shows which ports are open, but not which ones matter. While doing a home network security audit for a university course, I found myself manually looking up every service to judge its risks. netaudit automates that step: it reads nmap's XML output, rates each open port against a set of risk rules, and produces a report sorted by severity.

## Features

- **Parse** nmap XML scans, skipping hosts that are down and ports that aren't open
- **Rate risk** for each open service (HIGH / MEDIUM / LOW), with a reason and a suggested fix
- **Flag unknown services** as UNKNOWN for manual inspection instead of treating them as safe
- **Generate a Markdown report** grouped by severity, with a summary of counts
- **Diff two scans** to show newly opened and closed ports, with the risk of anything new

## Installation

Requires Python 3.10+ and [nmap](https://nmap.org/download.html).

```bash
git clone https://github.com/aehtaiba/netaudit.git
cd netaudit
python -m venv .venv
```

Activate the virtual environment (`.venv\Scripts\activate` on Windows, `source .venv/bin/activate` on macOS/Linux).

## Usage

First, scan a network you own with service detection, saving XML output:

```bash
nmap -sV -oX scans/scan1.xml 192.168.1.0/24
```

**Print findings to the terminal:**

```bash
python -m netaudit parse scans/scan1.xml
```

**Save a Markdown report:**

```bash
python -m netaudit parse scans/scan1.xml --output scans/report.md
```

**Compare two scans:**

```bash
python -m netaudit diff scans/scan1.xml scans/scan2.xml
```

## Example output

Report:

```
## Summary

- HIGH: 0
- MEDIUM: 1
- LOW: 0
- UNKNOWN: 3

## MEDIUM risk
- 127.0.0.1 port 135 (msrpc): Windows remote management, can be exploited. Fix: Firewall it from other devices
```

Diff:

```
Newly opened ports:
    127.0.0.1 port 445 (microsoft-ds) - Risk: HIGH
    127.0.0.1 port 8080 (http) - Risk: MEDIUM

Closed ports:
    127.0.0.1 port 1001 (tcpwrapped)
```

## Risk rules

Rules live in `netaudit/rules.py` as a dictionary, so adding a service is one line.

| Risk | Services |
|---|---|
| HIGH | telnet, ftp, microsoft-ds (SMB), ms-wbt-server (RDP), vnc |
| MEDIUM | netbios-ssn, msrpc, upnp, http |
| LOW | ssh |
| UNKNOWN | anything not in the rules, flagged for manual review |

## Running tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

## Project structure

```
netaudit/
    __main__.py  # command-line interface (parse, diff)
    parser.py    # reads nmap XML into hosts and open ports
    rules.py     # risk rules and lookup
    report.py    # builds the severity-grouped Markdown report
    diff.py      # compares two scans
tests/           # pytest tests with sample scan data
```

## Limitations and future ideas

- Risk is based on service name only, not software version. A next step would be matching versions against known vulnerabilities (CVE lookups).
- Services nmap reports as `tcpwrapped` can't be identified, so they're marked UNKNOWN.

## Responsible use

Only scan networks you own or have permission to test.

## License

MIT