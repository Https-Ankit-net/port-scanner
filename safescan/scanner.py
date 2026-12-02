"""The scan itself: a TCP connect() to each port, a limited number at once.

What one probe sees (the TCP three-way handshake):
  we send SYN -> SYN-ACK comes back -> OPEN     something listens; the OS finishes
                                                the handshake with ACK; we read the
                                                banner, then close
              -> RST comes back     -> CLOSED   host is up, nothing listens there
              -> nothing comes back -> FILTERED a firewall silently dropped the SYN
This is a "connect scan": the operating system does the handshake, so no root
is needed. nmap's default SYN ("half-open") scan crafts raw packets and never
sends the final ACK, which needs raw sockets and root.
"""
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .risk import rate
from .services import grab_banner, identify, service_from_port

MAX_WORKERS = 100   # never more than 100 connections at once
MAX_TIMEOUT = 5.0   # seconds; keeps a scan short and gentle


@dataclass
class PortResult:
    port: int
    state: str                 # "open", "closed" or "filtered"
    service: str = ""
    identified_by: str = ""    # "banner" or "port"
    banner: str = ""
    risk: str = ""             # high / medium / low / info (open ports only)
    reason: str = ""
    fix: str = ""


@dataclass
class ScanResult:
    target: str
    ip: str
    started: str
    seconds: float
    ports_scanned: int
    results: list = field(default_factory=list)

    @property
    def open(self):
        return [r for r in self.results if r.state == "open"]

    def count(self, state):
        return sum(1 for r in self.results if r.state == state)

    def count_risk(self, level):
        return sum(1 for r in self.open if r.risk == level)


def probe(ip, port, timeout):
    """Try one TCP handshake. Returns (state, connected socket or None)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return "open", sock              # the caller reads the banner and closes it
    except ConnectionRefusedError:
        state = "closed"                 # RST: "nobody here"
    except (TimeoutError, OSError):
        state = "filtered"               # silence (or "unreachable"): something in the way
    sock.close()
    return state, None


def scan_port(ip, port, timeout, banners=True):
    state, sock = probe(ip, port, timeout)
    if sock is None:
        return PortResult(port, state, service_from_port(port))
    try:
        banner = grab_banner(sock, port) if banners else ""
    finally:
        sock.close()
    service, how = identify(port, banner)
    level, reason, fix = rate(service)
    return PortResult(port, "open", service, how, banner, level, reason, fix)


def scan(target, ip, ports, timeout=0.5, workers=MAX_WORKERS, banners=True):
    """Scan the ports with a thread pool. Each probe mostly waits on the network,
    so up to `workers` waits overlap. Limits are clamped so the scan stays gentle."""
    workers = max(1, min(int(workers), MAX_WORKERS))
    timeout = max(0.05, min(float(timeout), MAX_TIMEOUT))
    started = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(ip, p, timeout, banners), ports))
    return ScanResult(target, ip, started, round(time.perf_counter() - t0, 2), len(ports), results)
