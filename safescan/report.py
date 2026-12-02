"""Show results three ways: a coloured terminal table, JSON, and one HTML page.

Banners come from the scanned machine, so they are untrusted text. The HTML
report escapes every value with html.escape() (a banner of <script>...</script>
shows as text) and carries a Content-Security-Policy that allows no scripts.
"""
import json
import os
import sys
from dataclasses import asdict
from html import escape
from pathlib import Path

from .risk import LEVELS

COLOURS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[32m", "info": "\033[90m"}
RESET = "\033[0m"


def use_colour(stream=sys.stdout):
    return stream.isatty() and "NO_COLOR" not in os.environ


def by_risk(result):
    return sorted(result.open, key=lambda r: (LEVELS.index(r.risk), r.port))


def terminal(result, colour=False, show_closed=False):
    paint = (lambda level, text: f"{COLOURS[level]}{text}{RESET}") if colour else (lambda level, text: text)
    out = [
        f"SafeScan  {result.target} ({result.ip})",
        f"{result.ports_scanned} TCP ports in {result.seconds}s, {result.started}",
        f"open {result.count('open')}, closed {result.count('closed')}, filtered {result.count('filtered')}, "
        f"high risk {result.count_risk('high')}",
        "",
        f"{'PORT':>6}  {'STATE':<9}{'SERVICE':<14}{'FROM':<8}{'RISK':<8}BANNER",
    ]
    rows = result.results if show_closed else result.open
    for r in rows:
        risk = paint(r.risk, f"{r.risk.upper():<8}") if r.risk else " " * 8
        out.append(f"{r.port:>6}  {r.state:<9}{r.service[:13]:<14}{r.identified_by:<8}{risk}{r.banner[:60]}")
    if not result.open:
        out.append("        no open ports")
    findings = [r for r in by_risk(result) if r.risk in ("high", "medium")]
    if findings:
        out += ["", "Why it matters and how to fix it:"]
        for r in findings:
            out += [f"  {paint(r.risk, r.risk.upper())} {r.port} {r.service}: {r.reason}",
                    f"         fix: {r.fix}"]
    return "\n".join(out)


def to_json(result):
    data = asdict(result)
    data["open_ports"] = [r.port for r in result.open]
    data["results"] = [r for r in data["results"] if r["state"] == "open"]  # keep files small
    data["summary"] = {s: result.count(s) for s in ("open", "closed", "filtered")}
    data["summary"]["high_risk"] = result.count_risk("high")
    return json.dumps(data, indent=2)


def html(result):
    e = escape  # every value from the scan goes through this
    css = (Path(__file__).parent / "report.css").read_text()
    findings = [r for r in by_risk(result) if r.risk in ("high", "medium")]
    cards = "".join(
        f'<article class="panel risk"><h3><span class="mono">{r.port}</span> {e(r.service)}</h3>'
        f'<p><span class="chip chip-{e(r.risk)}">{e(r.risk)} risk</span></p>'
        f'<p>{e(r.reason)}</p><p class="fix">Fix: {e(r.fix)}</p></article>'
        for r in findings
    ) or '<p class="lede">No high or medium risk ports are open.</p>'
    rows = "".join(
        f'<tr><td class="mono">{r.port}</td><td>{e(r.service)}<br><span class="how">from the {e(r.identified_by)}</span></td>'
        f'<td><span class="chip chip-{e(r.risk)}">{e(r.risk)}</span></td>'
        f'<td class="banner mono">{e(r.banner)}</td><td>{e(r.reason)}</td></tr>'
        for r in by_risk(result)
    ) or '<tr><td colspan="5">No open ports.</td></tr>'
    high = result.count_risk("high")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="SafeScan port scan report for {e(result.target)}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>SafeScan: {e(result.target)}</title>
<style>{css}</style>
</head>
<body>
<main>
<h1>SafeScan report for {e(result.target)}</h1>
<p class="lede">TCP connect scan of <span class="mono">{e(result.ip)}</span>, {e(result.started)}, {result.seconds} s.</p>
<dl class="stats panel">
  <div><dt>Ports scanned</dt><dd>{result.ports_scanned}</dd></div>
  <div><dt>Open</dt><dd>{result.count("open")}</dd></div>
  <div><dt>High risk</dt><dd class="{"hot" if high else ""}">{high}</dd></div>
  <div><dt>Closed or filtered</dt><dd>{result.count("closed") + result.count("filtered")}</dd></div>
</dl>
<h2>What to fix</h2>
<div class="risks">{cards}</div>
<h2>Every open port</h2>
<div class="panel table-wrap"><table>
<thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th><th>Why</th></tr></thead>
<tbody>{rows}</tbody>
</table></div>
<p class="note">Scanned from {e(result.ip)}. Services that listen only on 127.0.0.1 show up when you scan
your own machine but can’t be reached from the network. Scan from a second machine to see what others see.</p>
</main>
</body>
</html>
"""
