# Walkthrough

**`safescan/__main__.py`** is the command line. `python -m safescan <target>` parses the options (`--ports`, `--top`, `--timeout`, `--workers`, `--authorized`, `--json`, `--html`), checks the target, runs the scan and prints the report. `python -m safescan diff old new` compares two scans. `parse_ports` turns `"22,8000-8100"` into a list; `top_ports` takes the first N of the most-common list. Refusals exit with code 2.

**`safescan/targets.py`** decides who may be scanned. `resolve` finds every IPv4 address a name points to. `check_target` lets loopback through, wants `--authorized` for the three private ranges, and refuses everything else, including a hostname that hides a public address among private ones. A `/24` range is refused: one host per run.

**`safescan/scanner.py`** does the scan. `probe` tries one handshake and returns open, closed or filtered (see HOW-IT-WORKS). `scan_port` adds the banner, the service and the risk for an open port. `scan` runs `scan_port` for every port on a thread pool, clamping workers to 100 and the timeout to 5 s so nobody can turn it into a flood. `PortResult` and `ScanResult` hold the answers.

**`safescan/services.py`** knows about services. `PORT_SERVICES` is the guess from the number. `grab_banner` reads what the service says (or sends one HEAD on web ports). `BANNER_RULES` are regular expressions that turn a banner into a service name; `identify` prefers the banner and falls back to the port. `TOP_PORTS` is the most-common-ports list behind `--top`.

**`safescan/risk.py`** maps a service to (level, reason, fix). One dictionary, easy to read and change.

**`safescan/report.py`** writes the output. `terminal` builds the table and the "why and fix" list, with ANSI colours only when printing to a real terminal (and never when `NO_COLOR` is set). `to_json` saves open ports plus a summary. `html` builds one self-contained page with `report.css` inlined; every value goes through `html.escape`, and a Content-Security-Policy forbids scripts.

**`safescan/report.css`** is the report's look (the same dark "Console" theme as the other portfolio projects).

**`safescan/diff.py`** loads two JSON scans and lists ports newly open, now closed, and ports whose service changed.

**`scripts/demo_lab.py`** starts five fake services on 127.0.0.1: FTP 2121, SSH 2222, Telnet 2323, Redis 6380, HTTP 8081. Each greets like the real thing and hangs up.

**`tests/`** has a tiny real server on a random port (the `listener` fixture) for open ports and banners, a released port for closed, and a fake `connect` that times out for filtered. Other tests cover the safety rules, risk rules, port parsing, reports, diff, and the worker and timeout caps.

## One port, start to finish

1. `scan` hands port 2323 to a worker thread.
2. `probe` creates a socket with a 0.5 s timeout and calls `connect(("127.0.0.1", 2323))`. The demo lab is listening, so the handshake completes: open.
3. `grab_banner` waits up to 1 s and reads `"\r\nDemo lab router\r\nlogin: "`, cleaned to `Demo lab router login:`.
4. `identify` tries the fingerprints: `login:\s*$` matches, so the service is Telnet, identified by the banner (2323 isn't in the port table at all).
5. `rate("Telnet")` gives high, "sends everything, passwords included, as plain text", "Turn Telnet off and use SSH".
6. The socket is closed. The report lists port 2323 as HIGH.
