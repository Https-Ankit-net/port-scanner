"""Command line:  python -m portscan [target] [options]

Examples
  python -m portscan                          # your own machine, well-known ports
  python -m portscan 127.0.0.1 --ports 1-1024
  python -m portscan 192.168.56.101 --lab --ports all --html report.html
"""
import argparse
import sys
from pathlib import Path

from . import report as rep
from .ports import parse_ports
from .scanner import scan
from .targets import TargetRefused, check_target


def main(argv=None):
    ap = argparse.ArgumentParser(prog="portscan", description="Scan TCP ports on your own machine or lab VM.")
    ap.add_argument("target", nargs="?", default="127.0.0.1", help="host to scan (default 127.0.0.1)")
    ap.add_argument("-p", "--ports", default="top", help='"top" (default), "all", or e.g. "22,80,8000-8100"')
    ap.add_argument("--lab", action="store_true",
                    help="confirm a private-network target is your own lab VM (needed for 10.x/172.16.x/192.168.x)")
    ap.add_argument("--timeout", type=float, default=0.5, help="seconds to wait per port (default 0.5)")
    ap.add_argument("--workers", type=int, default=100, help="ports probed at once (default 100, max 500)")
    ap.add_argument("--no-banners", action="store_true", help="don't read service banners")
    ap.add_argument("--show-closed", action="store_true", help="list closed and filtered ports too")
    ap.add_argument("--json", metavar="FILE", help="also write the results as JSON")
    ap.add_argument("--html", metavar="FILE", help="also write a one-page HTML report")
    args = ap.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        ip = check_target(args.target, lab=args.lab)
    except TargetRefused as err:
        print(f"Refused: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"Bad --ports value: {err}", file=sys.stderr)
        return 2

    workers = max(1, min(args.workers, 500))  # be gentle with the target
    result = scan(args.target, ip, ports, timeout=args.timeout, workers=workers, banners=not args.no_banners)
    print(rep.terminal(result, show_closed=args.show_closed))
    if args.json:
        Path(args.json).write_text(rep.to_json(result))
        print(f"\nJSON written to {args.json}")
    if args.html:
        Path(args.html).write_text(rep.html(result))
        print(f"HTML report written to {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
