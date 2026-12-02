"""Who may be scanned. The rules are enforced in code, not left to the user,
because scanning systems you don't own or have written permission to test is
illegal (India: IT Act 2000, sections 43 and 66; similar laws almost everywhere).

  * 127.0.0.1 / localhost        -> always allowed (your own machine)
  * 10/8, 172.16/12, 192.168/16  -> only with --authorized (your lab VM, or written permission)
  * anything public              -> always refused. There is no override.
One host per run (no 10.0.0.0/24 ranges), so the tool can't sweep a network.
"""
import ipaddress
import socket

PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
AUTHORIZED_REMINDER = ("Reminder: scan this host only if you own it or have written permission "
                       "to test it.")


class TargetRefused(Exception):
    """Raised with a plain-English reason when a target may not be scanned."""


def resolve(target):
    """Every IPv4 address a name points to (a name can point to several)."""
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        raise TargetRefused(f"Can't resolve {target!r} to an IPv4 address.")
    return sorted({info[4][0] for info in infos})


def check_target(target, authorized=False):
    """Return the IP to scan, or raise TargetRefused with the reason."""
    if "/" in target:
        raise TargetRefused("Give one host, not a network range. SafeScan scans one machine at a time.")
    ips = resolve(target)
    # Every address must pass, so a hostname can't smuggle in a public IP.
    for text in ips:
        ip = ipaddress.ip_address(text)
        if ip.is_loopback:
            continue
        if any(ip in net for net in PRIVATE_NETS):
            if not authorized:
                raise TargetRefused(
                    f"{ip} is on a private network. Scan it only if it's your own lab machine or you "
                    "have written permission, and add --authorized to say so.")
            continue
        raise TargetRefused(
            f"{target if target == text else f'{target} ({ip})'} is not localhost or a private lab address. SafeScan never scans "
            "public or unknown addresses: scanning systems without permission is illegal.")
    return ips[0]
