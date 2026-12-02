"""Command line.

  python -m safescan 127.0.0.1                     top 100 ports of your own machine
  python -m safescan 127.0.0.1 --ports 2000-9000   a range
  python -m safescan 192.168.56.10 --authorized --html report.html
  python -m safescan diff old.json new.json        what changed between two scans
"""
import argparse
import sys
from pathlib import Path

from . import diff, report
from .scanner import MAX_TIMEOUT, MAX_WORKERS, scan
from .services import TOP_PORTS
from .targets import AUTHORIZED_REMINDER, TargetRefused, check_target


def parse_ports(spec):
    """'22,80,443' or '1-1024' or a mix like '22,8000-8100' -> sorted list."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        low, _, high = part.partition("-")
        low, high = int(low), int(high or low)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"bad port or range {part!r} (ports are 1 to 65535)")
        ports.update(range(low, high + 1))
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def top_ports(n):
    if n < 1:
        raise ValueError("--top must be at least 1")
    return sorted(TOP_PORTS[:n])


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["diff"]:
        dp = argparse.ArgumentParser(prog="safescan diff", description="Compare two JSON scans.")
        dp.add_argument("old")
        dp.add_argument("new")
        a = dp.parse_args(argv[1:])
        print(diff.render(diff.compare(a.old, a.new)))
        return 0

    ap = argparse.ArgumentParser(prog="safescan", description="TCP port scanner for machines you may scan.")
    ap.add_argument("target", nargs="?", default="127.0.0.1", help="host to scan (default 127.0.0.1)")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--ports", help='list or range, e.g. "22,80,443" or "1-1024"')
    group.add_argument("--top", type=int, help="the N most common ports (default 100)")
    ap.add_argument("--timeout", type=float, default=0.5, help=f"seconds per port (default 0.5, max {MAX_TIMEOUT})")
    ap.add_argument("--workers", type=int, default=MAX_WORKERS, help=f"connections at once (max {MAX_WORKERS})")
    ap.add_argument("--authorized", action="store_true",
                    help="you own the private-network target or have written permission to scan it")
    ap.add_argument("--no-banners", action="store_true", help="don't read service banners")
    ap.add_argument("--show-closed", action="store_true", help="list closed and filtered ports too")
    ap.add_argument("--json", metavar="FILE", help="write the results as JSON")
    ap.add_argument("--html", metavar="FILE", help="write a one-page HTML report")
    args = ap.parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else top_ports(args.top or 100)
        ip = check_target(args.target, authorized=args.authorized)
    except TargetRefused as err:
        print(f"Refused: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"Bad port list: {err}", file=sys.stderr)
        return 2
    if args.authorized:
        print(AUTHORIZED_REMINDER)

    result = scan(args.target, ip, ports, args.timeout, args.workers, banners=not args.no_banners)
    print(report.terminal(result, colour=report.use_colour(), show_closed=args.show_closed))
    if args.json:
        Path(args.json).write_text(report.to_json(result))
        print(f"\nJSON written to {args.json}")
    if args.html:
        Path(args.html).write_text(report.html(result))
        print(f"HTML report written to {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
