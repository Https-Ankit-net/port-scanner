"""Compare two saved scans (JSON): what changed in the attack surface?

A newly opened port is a new door; a closed one is a door shut. Defenders run
the same scan every week and diff it, so nobody's "temporary" test server or
forgotten database stays open unnoticed.
"""
import json
from pathlib import Path


def load(path):
    data = json.loads(Path(path).read_text())
    return data, {r["port"]: r for r in data["results"] if r["state"] == "open"}


def compare(old_path, new_path):
    """Return dict with opened, closed and changed (same port, different service)."""
    _, old = load(old_path)
    _, new = load(new_path)
    opened = [new[p] for p in sorted(set(new) - set(old))]
    closed = [old[p] for p in sorted(set(old) - set(new))]
    changed = [(old[p], new[p]) for p in sorted(set(old) & set(new)) if old[p]["service"] != new[p]["service"]]
    return {"opened": opened, "closed": closed, "changed": changed}


def render(d):
    if not any(d.values()):
        return "No change in the attack surface: the same ports are open."
    out = []
    if d["opened"]:
        out.append("Newly OPEN (the attack surface grew):")
        out += [f"  + {r['port']:>5} {r['service']:<14} {r['risk']} risk: {r['reason']}" for r in d["opened"]]
    if d["closed"]:
        out.append("Now CLOSED (the attack surface shrank):")
        out += [f"  - {r['port']:>5} {r['service']}" for r in d["closed"]]
    if d["changed"]:
        out.append("Same port, different service (check who changed it):")
        out += [f"  ~ {o['port']:>5} {o['service']} -> {n['service']}" for o, n in d["changed"]]
    return "\n".join(out)
