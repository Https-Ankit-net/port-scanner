# Port Scanner

A small TCP port scanner written with plain Python sockets. Point it at your own machine or a lab VM. It lists the open ports, names the service that usually runs on each, reads the banner the service sends, and flags the risky ones (Telnet, RDP, SMB, VNC, open databases) with the reason and the fix.

It refuses public internet targets, and private-network targets need `--lab` to confirm the machine is yours. One host per run, so it can't be used for mass scanning.

![Terminal output](docs/screenshots/terminal.png)

## What it shows

| Idea | Where you see it |
|---|---|
| The TCP three-way handshake | Each port ends up **open** (SYN-ACK came back), **closed** (RST came back) or **filtered** (no answer: a firewall dropped it). See `portscan/scanner.py:probe`. |
| Ports and services | Port number → usual service (our table, then `/etc/services`), plus the banner the service sends (`SSH-2.0-OpenSSH...`). |
| Attack surface | Every open port is a door. The report counts them and puts the risky ones first. |
| Firewalls | "Filtered" means a firewall is silently dropping packets; "closed" means the host answered but nothing listens. |
| Risky services | Telnet 23/2323, SMB 445, NetBIOS 139, RDP 3389, VNC 5900, Redis 6379, MongoDB 27017, Elasticsearch 9200 are high risk; FTP, MS RPC, Memcached and databases are medium. |
| Ethics and law | Public targets are refused; private ones need `--lab`; no subnets. |
| XSS, again | Banners come from the scanned machine, so the HTML report escapes them and carries a CSP that allows no scripts. |

## Run it

Python 3.10 or newer. No packages needed for the scanner.

```bash
python3 -m portscan                         # your own machine, the ~30 well-known ports
python3 -m portscan 127.0.0.1 -p 1-1024     # a range
python3 -m portscan -p all --no-banners     # all 65,535 ports (about 3 s on localhost)
python3 -m portscan 192.168.56.101 --lab --html report.html   # your lab VM, plus an HTML report
```

Options: `-p/--ports` (`top`, `all`, or `22,80,8000-8100`), `--lab`, `--timeout` (seconds per port, default 0.5), `--workers` (ports probed at once, default 100, capped at 500), `--no-banners`, `--show-closed`, `--json FILE`, `--html FILE`.

Exit code 0 means the scan ran. Exit code 2 means it was refused (bad target or bad port list).

## The demo

```bash
python3 scripts/lab_services.py &           # fake Telnet, RDP, VNC, Redis, MongoDB, SSH, HTTP on 127.0.0.1
python3 -m portscan 127.0.0.1 -p 22,23,80,443,445,2222,2323,3389,5900,6379,8080,27017 --html report.html
python3 -m portscan 8.8.8.8                 # refused: public address
kill %1
```

The fake services only greet and hang up; nothing real is installed or exposed. The HTML report looks like this ([sample](docs/sample-report.html)):

![HTML report](docs/screenshots/html-report.png)

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

18 tests: open/closed/filtered detection, banner reading, port parsing, risk flags, every target rule (loopback, `--lab`, public, subnets, a hostname hiding a public IP), CLI exit codes, JSON and HTML output, and HTML escaping of a malicious banner.

## Limits

- **Connect scan only.** The operating system does the full handshake, so no root is needed, but every probe shows up in the target's logs. nmap's SYN scan (`-sS`) is quieter and needs root.
- **TCP only.** UDP services (DNS 53, SNMP 161) need a different, slower method.
- **The port number is a guess.** Anything can run on any port. The banner helps; nmap's `-sV` goes much deeper.
- **Scanning from the same machine** also shows services bound only to 127.0.0.1, which the network can't reach. Scan from a second machine to see the real exposure.
- **No OS detection, no vulnerability checks.** It tells you what's open and why that matters, not whether it's exploitable.

## More

- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): how it works, file by file, and likely interview questions
- [docs/DECISIONS.md](docs/DECISIONS.md): choices made while building
