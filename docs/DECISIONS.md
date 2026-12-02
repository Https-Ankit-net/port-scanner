# Decisions

1. **Rebuilt to the SafeScan brief.** A first version ("portscan") was built from the project table before this brief existed. It was reworked to match: package `safescan`, `--authorized` instead of `--lab`, `--top N`, banner-based identification, the risk levels in the brief, `diff`, the demo lab ports, and HOW-IT-WORKS. The git history keeps both.
2. **Folder** `~/whitenoise/projects/Cyber/port-scanner`, not `~/whitenoise/projects/safescan`: the owner keeps every cyber portfolio project in its own folder under `Cyber/`, named after the project table.
3. **IPv4 only.** The safety rules in the brief are IPv4 ranges, and the demo is IPv4. Keeps `targets.py` short.
4. **Only the three RFC 1918 ranges count as private.** Carrier-grade NAT (100.64.0.0/10), link-local and other special ranges are refused, so the rule stays exactly as the brief states and is easy to explain.
5. **Hard caps**: 100 workers and a 5 s timeout, even if larger values are passed. "Rate-limited by default" then holds no matter what flags are given.
6. **Banner first, port second.** Fingerprints are checked before the port table, so a service on a non-standard port is named correctly. The source is shown ("from the banner" / "from the port").
7. **Fake Redis greets with `-NOAUTH` on connect**, as the brief describes. A real password-protected Redis says `-NOAUTH` only after a command; a production scanner would send a `PING` probe. Kept simple on purpose.
8. **HEAD only on known web ports** (80, 8000, 8008, 8080, 8081, 8888). Sending data to unknown services could upset them; reading is always safe.
9. **Risk levels**: SMB, RDP, VNC, Redis, MongoDB, Elasticsearch, Memcached, every database and MS-RPC are high when exposed, as the brief groups them. SMTP/POP3/IMAP are medium (plain text possible); SSH, HTTPS and DNS low; unknown services "info".
10. **Sample scan range.** The brief's demo range is 2000-9000, but this laptop runs about 80 real services between 3000 and 8437 (other projects), and the brief forbids committing results of real ports. The committed sample therefore scans `2000-2999,6300-6400,8000-8100`, which on this machine holds only the five demo services. On a clean machine `--ports 2000-9000` finds the same five.
11. **JSON keeps only open ports** plus a summary count. A 65,535-port scan would otherwise write 65,535 mostly-closed rows; diff only needs the open ones.
12. **`--top N`** uses roughly nmap's frequency-ordered top-100 list, then a few risky ports (Redis, MongoDB, Elasticsearch, Memcached, Oracle, 2222, 2323) appended, so `--top 107` covers them all.
13. **Terminal colours** only on a real terminal and never when `NO_COLOR` is set, so saved output and pipes stay clean.
14. **HTML styling** in `safescan/report.css`, inlined at write time: the report stays one self-contained file, and the CSS doesn't count against the 600-line Python budget. Same Hallmark "Console" theme as SecureLogin Monitor; lint clean except one waived reflex (no `:active` state: the page has no buttons).
15. **No PM2**: a command-line tool with no listening port. The demo lab runs only during a demo and is stopped right after.
16. **Exit codes**: 0 scan done, 2 refused. (The brief asks for none; 2 lets scripts tell a refusal apart.)
