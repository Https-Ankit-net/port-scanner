"""Decide whether we are allowed to scan a target. Scanning machines you don't
own or have written permission to test is illegal (in India: IT Act 2000,
sections 43 and 66), so the tool enforces it instead of trusting the user:

  * loopback (127.0.0.0/8, ::1)      -> always allowed: it's your own machine
  * private lab ranges (10.x, 172.16-31.x, 192.168.x, fd00::/8, 169.254.x)
                                     -> only with --lab, which says "this is my VM"
  * everything else (public internet)-> always refused
One host per run: no ranges, no subnets, so it can't be used for mass scanning.
"""
import ipaddress
import socket


class TargetRefused(Exception):
    """Raised with a plain-English reason when a target may not be scanned."""


def resolve(target):
    """All IP addresses a name points to (a name can point to several)."""
    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise TargetRefused(f"Can't resolve {target!r} to an IP address.")
    return sorted({info[4][0] for info in infos}, key=lambda ip: (":" in ip, ip))  # IPv4 first


def check_target(target, lab=False):
    """Return the IP to scan, or raise TargetRefused with the reason."""
    if "/" in target:
        raise TargetRefused("Give one host, not a network range. This tool scans one machine at a time.")
    ips = resolve(target)
    for ip_text in ips:  # every address must pass, or a name could sneak in a public IP
        ip = ipaddress.ip_address(ip_text.split("%")[0])
        if ip.is_loopback:
            continue
        if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise TargetRefused(f"{ip} is not a single real host.")
        if ip.is_private or ip.is_link_local:
            if not lab:
                raise TargetRefused(
                    f"{ip} is a private-network address. Scan it only if it's your own lab VM "
                    "or you have written permission, and then add --lab to say so.")
            continue
        raise TargetRefused(
            f"{ip} is a public internet address. This tool only scans your own machine "
            "(127.0.0.1) or a lab VM on a private network. Scanning other people's systems "
            "without written permission is illegal.")
    return ips[0]
