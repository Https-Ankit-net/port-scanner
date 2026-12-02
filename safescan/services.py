"""What runs on a port: first a guess from the port number, then the truth
from the banner. Services can run on ANY port (SSH on 2222, a web server on
8081, Redis on 6380), so a scanner that trusts the number alone gets fooled,
and so do defenders who think "we don't use port 22, so we have no SSH".
"""
import re

# Well-known TCP ports. The number only says what *usually* listens there.
PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    111: "RPC", 135: "MS-RPC", 139: "SMB", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 631: "IPP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP", 8008: "HTTP", 8080: "HTTP", 8081: "HTTP", 8443: "HTTPS",
    8888: "HTTP", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

# Ports where the client speaks first: we send one polite HEAD request.
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888}

# Banner fingerprints: if the banner matches, that's the real service.
BANNER_RULES = [
    (r"^SSH-\d", "SSH"),
    (r"^220[ -].*(ftp|filezilla|vsftpd|proftpd)", "FTP"),
    (r"^220[ -].*(smtp|esmtp|postfix|exim|mail)", "SMTP"),
    (r"^HTTP/\d", "HTTP"),
    (r"^-NOAUTH|^-ERR|^\+PONG|redis", "Redis"),
    (r"^RFB \d", "VNC"),
    (r"login:\s*$|^telnet", "Telnet"),
    (r"mysql|mariadb", "MySQL"),
    (r"^\* OK.*IMAP", "IMAP"),
    (r"^\+OK", "POP3"),
    (r"^220[ -]", "FTP"),  # a bare 220 greeting is most often FTP
]


def service_from_port(port):
    return PORT_SERVICES.get(port, "unknown")


def service_from_banner(banner):
    """Return the service a banner reveals, or None if it doesn't match anything."""
    for pattern, name in BANNER_RULES:
        if re.search(pattern, banner, re.IGNORECASE):
            return name
    return None


def clean(data):
    """Bytes from the network -> one printable line, at most 120 characters."""
    text = data.decode("utf-8", errors="replace")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())[:120]


def grab_banner(sock, port, wait=1.0):
    """Read up to 256 bytes for `wait` seconds (SSH, FTP, SMTP, Telnet greet first).
    On web ports, send a single 'HEAD / HTTP/1.0' and keep the status and Server line."""
    sock.settimeout(wait)
    try:
        data = sock.recv(256)
        if data:
            return clean(data)
    except OSError:  # includes timeout: the service waits for us to speak
        pass
    if port not in HTTP_PORTS:
        return ""
    try:
        sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        lines = sock.recv(512).decode("latin-1").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    server = [ln for ln in lines if ln.lower().startswith("server:")]
    return clean((lines[0] + (" | " + server[0] if server else "")).encode())


def identify(port, banner):
    """(service, how) where how is 'banner' or 'port'."""
    by_banner = service_from_banner(banner) if banner else None
    if by_banner:
        return by_banner, "banner"
    return service_from_port(port), "port"


# Roughly nmap's list of the most common TCP ports, most common first.
TOP_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993,
    5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000,
    8443, 8000, 32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631,
    631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427,
    49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432,
    1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
    # the risky ones we always want covered, even if they're not in the top 100
    6379, 27017, 9200, 11211, 1521, 2222, 2323,
]
