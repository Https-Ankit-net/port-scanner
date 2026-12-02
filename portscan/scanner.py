"""The scan itself: a TCP connect() to each port, many ports at once.

What one probe sees (the TCP three-way handshake):
  we send SYN  ->  SYN-ACK back  -> port OPEN     (something is listening; we finish
                                                   the handshake with ACK, then close)
               ->  RST back      -> port CLOSED   (host is up, nothing listening)
               ->  no answer     -> port FILTERED (a firewall dropped our packet)
This is a "connect scan": the operating system does the handshake for us, so no
root rights are needed. nmap's default "SYN scan" (-sS) sends raw packets and never
finishes the handshake, which is quieter but needs root.
"""
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .ports import risk, service_name

HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}


@dataclass
class PortResult:
    port: int
    state: str                    # "open", "closed" or "filtered"
    service: str = ""
    banner: str = ""
    risk: tuple | None = None     # (level, why, fix) when open and risky


@dataclass
class ScanReport:
    target: str
    ip: str
    started: str
    seconds: float
    ports_scanned: int
    results: list = field(default_factory=list)  # every port's PortResult

    @property
    def open(self):
        return [r for r in self.results if r.state == "open"]

    def count(self, state):
        return sum(1 for r in self.results if r.state == state)


def probe(ip, port, timeout):
    """Try one TCP handshake. Returns (state, open socket or None)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return "open", sock              # caller reads the banner, then closes
    except ConnectionRefusedError:
        state = "closed"                 # the host answered with RST
    except (TimeoutError, OSError):
        state = "filtered"               # silence, or "host unreachable"
    sock.close()
    return state, None


def grab_banner(sock, port, timeout):
    """Many services introduce themselves first (SSH, FTP, SMTP say hello).
    For web ports we ask politely with a HEAD request and keep the Server line."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(256)
    except (TimeoutError, OSError):
        if port not in HTTP_PORTS:
            return ""
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(512)
        except OSError:
            return ""
        lines = data.decode("latin-1").splitlines()
        server = [ln for ln in lines if ln.lower().startswith("server:")]
        data = (lines[0] + (" | " + server[0] if server else "")).encode() if lines else b""
    text = data.decode("utf-8", errors="replace")
    # Keep it to one tidy line of printable characters.
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())[:120]


def scan_one(ip, port, timeout, banners):
    state, sock = probe(ip, port, timeout)
    result = PortResult(port, state, service_name(port))
    if sock is not None:
        try:
            if banners:
                result.banner = grab_banner(sock, port, timeout)
        finally:
            sock.close()
        result.risk = risk(port)
    return result


def scan(target, ip, ports, timeout=0.5, workers=100, banners=True):
    """Scan the ports with a pool of threads (each probe mostly waits on the
    network, so threads let ~100 waits happen at the same time)."""
    started = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_one(ip, p, timeout, banners), ports))
    return ScanReport(target, ip, started, round(time.perf_counter() - t0, 2), len(ports), results)
