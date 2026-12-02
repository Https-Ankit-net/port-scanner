# SafeScan

A Python TCP port scanner that finds open ports on machines you're allowed to scan, identifies the service behind each one from its banner, and explains which open ports are risky, why, and how to fix them.

Standard library only: `socket`, `concurrent.futures`, `ipaddress`, `argparse`, `json`. No nmap, no raw sockets, no root.

![Terminal output](docs/screenshots/terminal.png)

## Safety rules and the law

Scanning systems you don't own or have written permission to test is illegal in India (IT Act 2000, sections 43 and 66) and in most countries. SafeScan builds the rules in:

- By default it scans only `127.0.0.1` / `localhost`.
- Private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) need `--authorized`, which prints a reminder that you must own the target or have written permission.
- Public IP addresses, and hostnames that resolve to one, are always refused. There is no override.
- One host per run: no `10.0.0.0/24` ranges.
- Gentle by default: at most 100 connections at once (hard cap) and a 0.5 s timeout (capped at 5 s).

## Features

| Feature | What it does |
|---|---|
| TCP connect scan | Each port is **open** (SYN-ACK), **closed** (RST) or **filtered** (no answer), using a thread pool |
| Service identification | A table of well-known ports, then a **banner grab** (read 256 bytes for 1 s, or one `HEAD / HTTP/1.0` on web ports) that names the real service on any port |
| Risk rating | Every open port gets high / medium / low / info with a plain reason and a fix: Telnet, FTP, SMB, RDP, VNC, Redis and databases high; plain HTTP medium; SSH low |
| Reports | Coloured terminal table, JSON, and a self-contained HTML report (no CDN, no scripts) |
| Diff | `python -m safescan diff old.json new.json` shows ports newly opened or closed: what changed in the attack surface |
| Demo lab | Fake FTP, SSH, Telnet, HTTP and Redis services on localhost high ports |

## Usage

```bash
python3 -m safescan                                   # localhost, top 100 ports
python3 -m safescan 127.0.0.1 --ports 1-1024
python3 -m safescan 127.0.0.1 --ports 22,80,443 --timeout 1
python3 -m safescan 192.168.56.10 --authorized --top 100 --html report.html --json scan.json
python3 -m safescan diff last-week.json today.json
```

Exit code 0 = scan ran; 2 = refused (target or port list).

## Demo

```bash
python3 scripts/demo_lab.py &                          # fake FTP 2121, SSH 2222, Telnet 2323, Redis 6380, HTTP 8081
python3 -m safescan 127.0.0.1 --ports 2000-9000 --html report.html --json before.json
kill %1                                                # stop the lab (never leave it running)
python3 -m safescan 127.0.0.1 --ports 2000-9000 --json after.json
python3 -m safescan diff before.json after.json        # five ports closed: the attack surface shrank
python3 -m safescan 8.8.8.8                            # refused
```

None of the five fake services is on its usual port, and SafeScan still names every one: it reads the banner instead of trusting the number.

![HTML report](docs/screenshots/html-report.png)

Sample files: [report](docs/sample-report.html), [JSON](docs/sample-scan.json), [terminal](docs/sample-terminal.txt).

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q      # 34 tests, localhost only
```

## SafeScan vs nmap

nmap is the professional tool; SafeScan is the readable version of its first step.

| | SafeScan | nmap |
|---|---|---|
| Scan type | TCP connect (no root) | SYN "half-open" scan by default (root), plus connect, FIN, Xmas, ACK and more |
| UDP | No | Yes (`-sU`) |
| Service detection | Banner grab + a small fingerprint list | Thousands of probes and signatures (`-sV`) |
| OS detection | No | Yes, from TCP/IP quirks (`-O`) |
| Scripts | No | NSE: hundreds of scripts for vulnerabilities, brute force, discovery |
| Many hosts | One per run, on purpose | Whole networks, host discovery, timing templates |

## Limits

- Every probe completes the handshake, so the target's logs see it. A SYN scan is quieter.
- TCP only. UDP services (DNS, SNMP) need a different, slower method.
- The banner fingerprints are a short list; unknown banners fall back to the port number.
- Scanning your own machine also shows services bound only to 127.0.0.1, which the network can't reach.

## Docs

- [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md): the handshake, the three states, banners, firewalls, attack surface management
- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): every file explained
- [docs/DECISIONS.md](docs/DECISIONS.md): choices made while building
