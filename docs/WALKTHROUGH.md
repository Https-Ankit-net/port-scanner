# Walkthrough

## The files

**`portscan/__main__.py`** is the command line. It reads the options, checks the target and the port list, runs the scan, prints the table and writes the JSON or HTML report if asked. Refusals exit with code 2.

**`portscan/targets.py`** decides who may be scanned. `resolve` turns a name into every IP it points to. `check_target` looks at each one with Python's `ipaddress` module: loopback is fine, private lab ranges need `--lab`, anything public is refused with a reason. A `/24` range is refused too: one host per run.

**`portscan/ports.py`** knows about ports. `parse_ports` turns `"22,80,8000-8100"`, `"top"` or `"all"` into a list. `SERVICES` names the usual service per port; `service_name` falls back to the system's `/etc/services`. `RISKY` holds, for each worrying port, a level, the reason and the fix.

**`portscan/scanner.py`** does the work. `probe` tries one TCP connection. `grab_banner` reads what the service says. `scan_one` combines them for one port. `scan` runs `scan_one` for every port on 100 threads at once and returns a `ScanReport`.

**`portscan/report.py`** turns a `ScanReport` into a terminal table, JSON, or a one-page HTML report. Every value in the HTML goes through `html.escape`.

**`scripts/lab_services.py`** starts fake Telnet, RDP, VNC, Redis, MongoDB, SSH and HTTP listeners on 127.0.0.1 for the demo.

**`tests/`** has a tiny real TCP server (`listener` fixture) to scan, a guaranteed-closed port, and a fake `connect` that times out to stand in for a firewall.

## What happens for one port

TCP connections start with a three-way handshake:

```
scanner                     target
   | ---- SYN -------------> |     "can we talk on port 3389?"
   | <--- SYN-ACK ---------- |     "yes"            -> OPEN
   | ---- ACK -------------> |     handshake done; we read the banner, then close
```

If nothing listens, the target's operating system answers the SYN with **RST** ("no"), and Python raises `ConnectionRefusedError`: **closed**.

If a firewall drops the SYN, nothing comes back. After `--timeout` seconds Python raises `TimeoutError`: **filtered**. A firewall that *rejects* instead of dropping sends RST, which looks closed.

`probe` is these three cases written as `try / except`:

```python
sock.connect((ip, port))          # success: open
except ConnectionRefusedError:    # RST: closed
except (TimeoutError, OSError):   # silence: filtered
```

Then, for an open port, `grab_banner` waits briefly for the service to speak. SSH says `SSH-2.0-OpenSSH_9.6`, VNC says `RFB 003.008`, a Telnet login prompt says `login:`. Web servers wait for the client, so on web ports we send `HEAD / HTTP/1.0` and keep the status line and the `Server:` header.

## Why it's fast

One probe is mostly waiting: for the SYN-ACK, the RST or the timeout. With 100 threads, 100 waits overlap. All 65,535 ports on localhost take about 3 seconds, because localhost answers RST instantly. Against a firewalled VM, filtered ports each cost the full timeout, so `all` with a 0.5 s timeout takes about 65,535 × 0.5 / 100 ≈ 5.5 minutes.

## Interview questions this project answers

**What's the difference between open, closed and filtered?** Open: SYN-ACK came back, something is listening. Closed: RST came back, the host is up but nothing listens. Filtered: no answer, a firewall dropped the packet.

**Connect scan vs SYN scan?** Mine does the full handshake through the operating system, so it needs no root but the target's application logs the connection. A SYN scan (nmap `-sS`) sends a raw SYN, reads the reply and sends RST instead of ACK, so the connection never completes. Quieter, faster, needs root.

**Why is 23 risky? 3389? 445?** Telnet sends passwords in plain text. RDP is brute-forced constantly and had BlueKeep. SMB was how WannaCry spread (EternalBlue). None should face the internet.

**What's an attack surface?** Everything an attacker can reach and talk to. Each open port is part of it. Closing unused services and firewalling the rest shrinks it.

**How does a firewall show up in a scan?** As filtered ports (packets dropped) or as closed ports (packets rejected with RST).

**Is port scanning legal?** Only on systems you own or have written permission to test. That's why the tool refuses public targets and needs `--lab` for private ones. In India, unauthorised access and damage fall under the IT Act 2000, sections 43 and 66.

**How would you detect someone scanning you?** One source IP touching many ports in a short time: the same sliding-window idea as the brute-force rule in my SecureLogin Monitor, but counting distinct ports instead of failed logins. Tools: firewall logs, IDS like Snort or Suricata, a SIEM rule.

**Why is the port number only a guess?** Any program can listen on any port. SSH on 2222 or a web server on 3389 is easy to set up, so the banner (and deeper probing, like nmap `-sV`) matters more than the number.
