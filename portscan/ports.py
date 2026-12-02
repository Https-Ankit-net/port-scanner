"""Which ports to scan, what usually runs on them, and which ones are risky."""

# Well-known services. The port number only tells us what *usually* listens
# there; the banner (if any) tells us more. Anyone can run anything on any port.
SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPC portmapper", 135: "Microsoft RPC", 139: "NetBIOS session",
    143: "IMAP", 443: "HTTPS", 445: "SMB (Windows file sharing)", 631: "IPP printing (CUPS)",
    993: "IMAPS", 995: "POP3S", 1433: "Microsoft SQL Server", 1521: "Oracle database",
    2222: "SSH (alternate port)", 2323: "Telnet (alternate port)", 3306: "MySQL",
    3389: "RDP (Windows Remote Desktop)", 5432: "PostgreSQL", 5900: "VNC remote desktop",
    6379: "Redis", 8080: "HTTP (alternate port)", 8443: "HTTPS (alternate port)",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

# Ports that should worry you when they are open, with the reason and the fix.
# level: high = attackers actively hunt for it; medium = shouldn't face a network.
RISKY = {
    23: ("high", "Telnet sends everything, passwords included, as plain text. Anyone on the path can read it.",
         "Turn Telnet off and use SSH."),
    2323: ("high", "Telnet on another port: same plain-text problem. IoT botnets like Mirai scan for it.",
           "Turn it off and use SSH."),
    445: ("high", "SMB was the door for the WannaCry worm in 2017 (EternalBlue, MS17-010).",
          "Patch Windows, block 445 at the firewall, never expose it to the internet."),
    139: ("high", "NetBIOS/old SMB leaks machine and share names and carries old SMB attacks.",
          "Disable NetBIOS over TCP/IP and block it at the firewall."),
    3389: ("high", "RDP is brute-forced all day on the internet and had the BlueKeep bug (CVE-2019-0708).",
           "Put RDP behind a VPN, require Network Level Authentication and MFA."),
    5900: ("high", "VNC often has a weak password or none, and many versions don't encrypt.",
           "Reach it only through SSH or a VPN, with a strong password."),
    6379: ("high", "Redis has no password by default; an open one can be taken over.",
           "Bind it to 127.0.0.1, set requirepass/ACLs, firewall the port."),
    27017: ("high", "Open MongoDB servers have been wiped and held for ransom by the thousand.",
            "Bind to localhost, turn on authentication, firewall the port."),
    9200: ("high", "Open Elasticsearch has leaked billions of records with no login at all.",
           "Bind to localhost, enable security (login + TLS)."),
    21: ("medium", "FTP sends the login in plain text.", "Use SFTP or FTPS instead."),
    135: ("medium", "Microsoft RPC exposes a lot of Windows internals to whoever can reach it.",
          "Block it at the firewall for anything outside the local network."),
    11211: ("medium", "Memcached has no login; exposed ones were used for huge DDoS amplification.",
            "Bind to localhost and firewall the port."),
    1433: ("medium", "Databases shouldn't face the network directly; they get brute-forced.",
           "Keep databases on a private network, reachable only by the app."),
    1521: ("medium", "Databases shouldn't face the network directly.", "Keep it on a private network."),
    3306: ("medium", "Databases shouldn't face the network directly; they get brute-forced.",
           "Bind to localhost or a private network; strong passwords."),
    5432: ("medium", "Databases shouldn't face the network directly; they get brute-forced.",
           "Bind to localhost or a private network; strong passwords."),
}

# The "top" preset: every port we have a name for. Quick, and covers the risky ones.
TOP = sorted(SERVICES)
MAX_PORT = 65535


def parse_ports(spec):
    """Turn a port spec into a sorted list of port numbers.

    "top"  -> the well-known list above      "all" -> 1 to 65535
    "22,80,443" -> those three               "1-1024" -> a range
    Mixed works too: "22,80,8000-8100".
    """
    spec = spec.strip().lower()
    if spec == "top":
        return list(TOP)
    if spec == "all":
        return list(range(1, MAX_PORT + 1))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            low, high = (int(x) for x in part.split("-", 1))
            if low > high:
                raise ValueError(f"range {part!r} goes backwards")
        else:
            low = high = int(part)
        if low < 1 or high > MAX_PORT:
            raise ValueError(f"ports must be between 1 and {MAX_PORT}, got {part!r}")
        ports.update(range(low, high + 1))
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def service_name(port):
    """Our own table first, then the operating system's list (/etc/services)."""
    if port in SERVICES:
        return SERVICES[port]
    import socket
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def risk(port):
    """(level, why, fix) for a risky port, or None."""
    return RISKY.get(port)
