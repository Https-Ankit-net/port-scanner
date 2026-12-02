"""Show the results: a terminal table, a JSON file, and a one-page HTML report.

Banners come from the scanned machine, so they are untrusted text: the HTML
report escapes every value with html.escape(), or a banner like
<script>...</script> would run in your browser when you open the report (XSS).
"""
import json
from dataclasses import asdict
from html import escape

LEVEL_ORDER = {"high": 0, "medium": 1}


def risky_open(report):
    hits = [r for r in report.open if r.risk]
    return sorted(hits, key=lambda r: (LEVEL_ORDER[r.risk[0]], r.port))


def terminal(report, show_closed=False):
    lines = [
        f"Target  {report.target} ({report.ip})",
        f"Scanned {report.ports_scanned} TCP ports in {report.seconds}s at {report.started}",
        f"Open {report.count('open')} · closed {report.count('closed')} · filtered {report.count('filtered')}",
        "",
        f"{'PORT':>6}  {'STATE':<9} {'SERVICE':<28} {'RISK':<7} BANNER",
    ]
    rows = report.results if show_closed else report.open
    for r in rows:
        level = r.risk[0].upper() if r.risk else ""
        lines.append(f"{r.port:>6}  {r.state:<9} {r.service[:28]:<28} {level:<7} {r.banner[:60]}")
    if not report.open:
        lines.append("        (no open ports)")
    hits = risky_open(report)
    if hits:
        lines += ["", "Risky open ports:"]
        for r in hits:
            level, why, fix = r.risk
            lines += [f"  [{level.upper()}] {r.port} {r.service}", f"      why: {why}", f"      fix: {fix}"]
    return "\n".join(lines)


def to_json(report):
    data = asdict(report)
    for r in data["results"]:
        if r["risk"]:
            r["risk"] = dict(zip(("level", "why", "fix"), r["risk"]))
    data["open"] = [r["port"] for r in data["results"] if r["state"] == "open"]
    return json.dumps(data, indent=2)


CSS = """
/* Hallmark · shape: report (one page, no controls) · genre: modern-minimal · theme: Console (same as SecureLogin Monitor) · job: read · imagery: none · signature: risky ports as cards with why and fix · console: graphite */
/* Hallmark · pre-emit critique: P4 H4 E4 S4 R4 V4 · weakest: V, system fonts (a report must open offline with no font files) */
/* Waiver 26b: the page has no buttons or inputs, so there is no :active state to style. */
:root {
  color-scheme: dark;
  --color-paper: oklch(17% 0.008 250); --color-paper-2: oklch(21% 0.009 250); --color-paper-3: oklch(13.5% 0.007 250);
  --color-ink: oklch(95% 0.005 250); --color-ink-2: oklch(83% 0.008 250); --color-muted: oklch(71% 0.01 250);
  --color-rule: oklch(31% 0.01 250); --color-rule-2: oklch(42% 0.012 250);
  --color-cool: oklch(77% 0.12 245); --color-accent: oklch(82% 0.15 80); --color-accent-soft: oklch(29% 0.05 80);
  --color-bad: oklch(70% 0.17 25); --color-bad-soft: oklch(24.5% 0.035 25); --color-ok: oklch(76% 0.15 150); --color-ok-soft: oklch(24.5% 0.03 150);
  --font-body: ui-sans-serif, system-ui, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", "DejaVu Sans Mono", Menlo, Consolas, monospace;
  --space-xs: 8px; --space-sm: 12px; --space-md: 16px; --space-lg: 24px; --space-xl: 40px;
  --radius: 10px; --container: 1100px;
}
*, *::before, *::after { box-sizing: border-box; }
html, body { overflow-x: clip; }
html { scrollbar-color: var(--color-muted) var(--color-paper); }
::selection { background: var(--color-accent-soft); }
:focus-visible { outline: 2px solid var(--color-accent); outline-offset: 2px; }
body { margin: 0; background: var(--color-paper); color: var(--color-ink); font: 16px/1.55 var(--font-body); }
main { max-width: var(--container); margin-inline: auto; padding: var(--space-xl) var(--space-lg); }
h1 { font-size: clamp(2rem, 3vw + 1rem, 3.2rem); font-weight: 500; letter-spacing: -0.03em; line-height: 1.05; margin: 0 0 var(--space-sm); overflow-wrap: break-word; min-width: 0; text-wrap: balance; }
h2 { font-size: 1.35rem; font-weight: 500; letter-spacing: -0.02em; margin: var(--space-xl) 0 var(--space-sm); text-wrap: balance; }
p { margin: 0; max-width: 70ch; }
.lede { color: var(--color-ink-2); font-size: 1.15rem; margin-bottom: var(--space-lg); }
.mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums slashed-zero; font-size: 0.875rem; }
.panel { background: var(--color-paper-2); border: 1px solid var(--color-rule); border-radius: var(--radius); color: var(--color-ink); }
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 0; }
.stats > div { padding: var(--space-md) var(--space-lg); border-left: 1px solid var(--color-rule); }
.stats > div:first-child { border-left: 0; }
.stats dt { color: var(--color-muted); font-size: 0.875rem; }
.stats dd { margin: 4px 0 0; font-size: 1.9rem; color: var(--color-cool); font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
.stats dd.hot { color: var(--color-bad); }
.risks { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 320px), 1fr)); gap: var(--space-md); }
.risk { padding: var(--space-lg); display: grid; gap: var(--space-xs); align-content: start; }
.risk h3 { margin: 0; font-size: 1.1rem; font-weight: 500; }
.risk p { color: var(--color-ink-2); font-size: 0.95rem; }
.risk .fix { color: var(--color-muted); }
.chip { display: inline-block; font-size: 0.8125rem; font-weight: 500; border: 1px solid var(--color-rule-2); border-radius: 4px; padding: 1px var(--space-xs); }
.chip-high { background: var(--color-bad-soft); color: var(--color-bad); }
.chip-medium { background: var(--color-accent-soft); color: var(--color-accent); }
.chip-open { background: var(--color-ok-soft); color: var(--color-ok); }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th { text-align: left; font-weight: 500; color: var(--color-muted); padding: var(--space-sm) var(--space-md); border-bottom: 1px solid var(--color-rule-2); }
td { padding: var(--space-xs) var(--space-md); border-top: 1px solid var(--color-rule); vertical-align: top; }
tbody tr:first-child td { border-top: 0; }
td.banner { color: var(--color-ink-2); overflow-wrap: anywhere; }
.note { color: var(--color-muted); font-size: 0.9rem; margin-top: var(--space-lg); }
@media (max-width: 40rem) { .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } .stats > div:nth-child(3) { border-left: 0; } }
"""


def html(report):
    e = escape  # every value from the scan goes through this
    hits = risky_open(report)
    high = sum(1 for r in hits if r.risk[0] == "high")
    risk_cards = "".join(
        f'<article class="panel risk"><h3><span class="mono">{r.port}</span> {e(r.service)}</h3>'
        f'<p><span class="chip chip-{e(r.risk[0])}">{e(r.risk[0])} risk</span></p>'
        f'<p>{e(r.risk[1])}</p><p class="fix">Fix: {e(r.risk[2])}</p></article>'
        for r in hits
    ) or '<p class="lede">No risky ports are open.</p>'
    rows = "".join(
        f'<tr><td class="mono">{r.port}</td><td><span class="chip chip-open">open</span></td>'
        f"<td>{e(r.service)}</td>"
        f'<td>{f"<span class=\'chip chip-{e(r.risk[0])}\'>{e(r.risk[0])}</span>" if r.risk else ""}</td>'
        f'<td class="banner mono">{e(r.banner)}</td></tr>'
        for r in report.open
    ) or '<tr><td colspan="5">No open ports.</td></tr>'
    note = ""
    if report.ip.startswith("127.") or report.ip == "::1":
        note = ('<p class="note">Scanned from this same machine, so services that listen only on '
                "127.0.0.1 show up too. Other computers can’t reach those. Scan from a second "
                "machine to see what the network really sees.</p>")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Port scan report for {e(report.target)}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Port scan: {e(report.target)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<h1>Port scan of {e(report.target)}</h1>
<p class="lede">TCP connect scan of {report.ports_scanned} ports on <span class="mono">{e(report.ip)}</span>,
{e(report.started)}, {report.seconds} s.</p>
<dl class="stats panel">
  <div><dt>Open</dt><dd>{report.count("open")}</dd></div>
  <div><dt>Risky open</dt><dd class="{"hot" if hits else ""}">{len(hits)}</dd></div>
  <div><dt>High risk</dt><dd class="{"hot" if high else ""}">{high}</dd></div>
  <div><dt>Closed or filtered</dt><dd>{report.count("closed") + report.count("filtered")}</dd></div>
</dl>
<h2>Risky open ports</h2>
<div class="risks">{risk_cards}</div>
<h2>All open ports</h2>
<div class="panel table-wrap"><table>
<thead><tr><th>Port</th><th>State</th><th>Usual service</th><th>Risk</th><th>Banner</th></tr></thead>
<tbody>{rows}</tbody>
</table></div>
{note}
</main>
</body>
</html>
"""
