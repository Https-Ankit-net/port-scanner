# Decisions

1. **No build prompt existed for this project**, so the scope comes from the project table: scan your own machine or a lab VM, list open ports, name the service, flag 23/3389/445 and other risky ones; 1 evening. Same conventions as project 1: small commented code, tests for every claim, docs for a fresher, local git only.
2. **Folder** `~/whitenoise/projects/Cyber/port-scanner`, next to `secure-login-attack-monitor`.
3. **Standard library only** for the scanner (`socket`, `concurrent.futures`, `ipaddress`). Nothing to install, and every line is ours to explain. pytest and Playwright are only for tests and screenshots.
4. **Connect scan, not SYN scan.** A SYN scan needs raw sockets and root (or Scapy). A connect scan works for any user and is enough to explain the handshake. The difference is written up as an interview answer.
5. **Three states.** `ConnectionRefusedError` = closed (RST), timeout or other `OSError` = filtered, success = open. "Host unreachable" is counted as filtered to keep the model to three states.
6. **Threads, 100 by default, capped at 500.** Each probe mostly waits on the network, so threads give real speed-up without asyncio's extra concepts. The cap stops anyone hammering a lab VM.
7. **Target rules enforced in code**: loopback always; RFC 1918, link-local and IPv6 unique-local only with `--lab`; public, multicast, reserved and 0.0.0.0 refused; no `/24` style ranges. Every address a hostname resolves to must pass, so a name can't hide a public IP.
8. **Risk levels**: high for services attackers actively hunt (Telnet, SMB, NetBIOS, RDP, VNC, Redis, MongoDB, Elasticsearch); medium for those that just shouldn't face a network (FTP, MS RPC, Memcached, databases). SSH, HTTP and HTTPS are not flagged: they're normal to expose when kept patched.
9. **Banners**: read what the service sends first; on web ports send one `HEAD /` and keep the status line and `Server:` header. Cut to one printable line of 120 characters.
10. **HTML report** is one self-contained file (inline CSS, no JavaScript, CSP `default-src 'none'`) so it opens offline and is safe even if a banner is hostile. Every value is escaped.
11. **Design**: the same Hallmark "Console" theme as project 1, so the portfolio looks like one person made it. Hallmark's lint passes with one waived reflex (no `:active` state, because the page has no buttons).
12. **Sample report from fake lab services**, not from this laptop's real ports, so the repo doesn't publish what runs on this machine. Real scan output (`reports/`, `*.report.html`) is gitignored.
13. **Lab services bind 127.0.0.1 on ports above 1024** (2222, 2323, 3389, 5900, 6379, 8080, 27017), so they need no root and are never reachable from the network. Real Telnet (23) and SMB (445) would need root.
14. **No PM2 entry.** The scanner is a command, not a server. The lab services run only during a demo and are stopped afterwards.
15. **Exit code 2 for refusals and bad input**, 0 for a completed scan, so it can be scripted.
