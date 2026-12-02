import json
import socket
import threading
import time

import pytest

from safescan import diff, report, scanner
from safescan.__main__ import main, parse_ports, top_ports
from safescan.risk import rate
from safescan.scanner import probe, scan, scan_port
from safescan.services import identify, service_from_banner
from safescan.targets import TargetRefused, check_target


# ---------------------------------------------------------------- safety rules
def test_localhost_allowed_without_flag():
    assert check_target("127.0.0.1") == "127.0.0.1"
    assert check_target("localhost") == "127.0.0.1"


@pytest.mark.parametrize("target", ["8.8.8.8", "1.1.1.1", "100.64.0.1"])
def test_public_ip_refused_even_with_authorized(target):
    with pytest.raises(TargetRefused, match="never scans"):
        check_target(target, authorized=True)


def test_public_hostname_refused(monkeypatch):
    monkeypatch.setattr("safescan.targets.resolve", lambda t: ["93.184.215.14"])
    with pytest.raises(TargetRefused, match="never scans"):
        check_target("example.com", authorized=True)
    # a name that resolves to localhost AND a public address is still refused
    monkeypatch.setattr("safescan.targets.resolve", lambda t: ["127.0.0.1", "93.184.215.14"])
    with pytest.raises(TargetRefused):
        check_target("sneaky.example", authorized=True)


@pytest.mark.parametrize("target", ["10.0.0.5", "172.16.4.2", "192.168.56.10"])
def test_private_needs_authorized(target):
    with pytest.raises(TargetRefused, match="--authorized"):
        check_target(target)
    assert check_target(target, authorized=True) == target


def test_ranges_refused():
    with pytest.raises(TargetRefused, match="one machine"):
        check_target("192.168.1.0/24", authorized=True)


def test_cli_refuses_public_target(capsys):
    assert main(["8.8.8.8"]) == 2
    assert "Refused" in capsys.readouterr().err


def test_cli_prints_authorized_reminder(listener, capsys, monkeypatch):
    port = listener()
    monkeypatch.setattr("safescan.__main__.check_target", lambda t, authorized: "127.0.0.1")
    main(["192.168.56.10", "--authorized", "--ports", str(port)])
    assert "written permission" in capsys.readouterr().out


# ---------------------------------------------------------------- port states
def test_open_port(listener):
    assert scan_port("127.0.0.1", listener(), 1).state == "open"


def test_closed_port(closed_port):
    state, sock = probe("127.0.0.1", closed_port, 1)
    assert state == "closed" and sock is None  # the OS answered with RST


def test_filtered_port(monkeypatch):
    # A firewall that drops packets looks like silence: connect() times out.
    def silent(self, addr):
        raise TimeoutError("timed out")
    monkeypatch.setattr(socket.socket, "connect", silent)
    assert probe("127.0.0.1", 9, 0.1)[0] == "filtered"


# ---------------------------------------------------------------- banners
@pytest.mark.parametrize("greeting,service", [
    (b"SSH-2.0-OpenSSH_9.6 DemoLab\r\n", "SSH"),
    (b"220 Demo FTP ready\r\n", "FTP"),
    (b"\r\nDemo lab router\r\nlogin: ", "Telnet"),
    (b"-NOAUTH Authentication required.\r\n", "Redis"),
])
def test_banner_identifies_service_on_nonstandard_port(listener, greeting, service):
    port = listener(greeting)  # a random high port: the number tells us nothing
    r = scan_port("127.0.0.1", port, 1)
    assert (r.service, r.identified_by) == (service, "banner")


def test_demo_lab_services_identified():
    import demo_lab
    servers = demo_lab.start("127.0.0.1")
    try:
        found = {r.port: r.service for r in scan("lab", "127.0.0.1", list(demo_lab.LAB), 1).open}
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
    assert found == {port: name for port, (name, _) in demo_lab.LAB.items()}


def test_port_used_when_no_banner():
    assert identify(445, "") == ("SMB", "port")
    assert service_from_banner("nothing recognisable") is None


# ---------------------------------------------------------------- risk rules
@pytest.mark.parametrize("service,level,word", [
    ("Telnet", "high", "plain text"), ("FTP", "high", "plain text"), ("SMB", "high", "WannaCry"),
    ("RDP", "high", "brute-forced"), ("Redis", "high", "taken over"), ("HTTP", "medium", "HTTPS"),
    ("SSH", "low", "key"),
])
def test_risk_rules(service, level, word):
    got_level, reason, fix = rate(service)
    assert got_level == level and word.lower() in (reason + fix).lower()


def test_unknown_service_is_info():
    assert rate("unknown")[0] == "info"


# ---------------------------------------------------------------- ports
def test_parse_ports_and_top():
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("8000-8003,22") == [22, 8000, 8001, 8002, 8003]
    assert len(parse_ports("1-1024")) == 1024
    for bad in ["0", "70000", "100-10", "abc", ""]:
        with pytest.raises(ValueError):
            parse_ports(bad)
    top = top_ports(100)
    assert len(top) == 100 and {22, 23, 80, 443, 445, 3389} <= set(top)
    assert top_ports(5) == sorted([80, 23, 443, 21, 22])


# ---------------------------------------------------------------- reports
def sample_result():
    r = scanner.ScanResult("lab", "127.0.0.1", "now", 0.1, 3)
    r.results = [
        scanner.PortResult(2323, "open", "Telnet", "banner", "<script>alert(1)</script>", *rate("Telnet")),
        scanner.PortResult(443, "open", "HTTPS", "port", "", *rate("HTTPS")),
        scanner.PortResult(25, "closed", "SMTP"),
    ]
    return r


def test_html_escapes_banner_and_json_written(tmp_path, listener):
    page = report.html(sample_result())
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "default-src 'none'" in page
    port = listener(b"SSH-2.0-x\r\n")
    j, h = tmp_path / "s.json", tmp_path / "s.html"
    assert main(["127.0.0.1", "--ports", str(port), "--json", str(j), "--html", str(h)]) == 0
    assert json.loads(j.read_text())["open_ports"] == [port]
    assert "SafeScan report" in h.read_text()


def test_terminal_colour_only_when_asked():
    plain = report.terminal(sample_result())
    assert "\033[" not in plain and "HIGH" in plain and "fix: Turn Telnet off" in plain
    assert "\033[31m" in report.terminal(sample_result(), colour=True)


# ---------------------------------------------------------------- diff
def test_diff_reports_opened_and_closed(tmp_path):
    def save(name, ports):
        data = {"results": [{"port": p, "state": "open", "service": s, "risk": "high", "reason": "r"}
                            for p, s in ports]}
        path = tmp_path / name
        path.write_text(json.dumps(data))
        return path
    old = save("old.json", [(22, "SSH"), (80, "HTTP"), (8080, "HTTP")])
    new = save("new.json", [(22, "SSH"), (8080, "Redis"), (2323, "Telnet")])
    d = diff.compare(old, new)
    assert [r["port"] for r in d["opened"]] == [2323]
    assert [r["port"] for r in d["closed"]] == [80]
    assert [(o["port"], n["service"]) for o, n in d["changed"]] == [(8080, "Redis")]
    assert "Newly OPEN" in diff.render(d)
    assert diff.render(diff.compare(old, old)).startswith("No change")


# ---------------------------------------------------------------- limits
def test_concurrency_limit_respected(monkeypatch):
    live, peak, lock = 0, 0, threading.Lock()

    def slow_probe(ip, port, timeout):
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
        time.sleep(0.01)
        with lock:
            live -= 1
        return "closed", None
    monkeypatch.setattr(scanner, "probe", slow_probe)
    scan("t", "127.0.0.1", range(1, 1001), workers=5000)  # asks for far too many
    assert peak <= scanner.MAX_WORKERS
    peak = 0
    scan("t", "127.0.0.1", range(1, 101), workers=7)
    assert peak <= 7


def test_timeout_clamped_and_used(monkeypatch):
    seen = []
    monkeypatch.setattr(scanner, "probe", lambda ip, port, timeout: (seen.append(timeout), ("filtered", None))[1])
    scan("t", "127.0.0.1", [1], timeout=60)
    scan("t", "127.0.0.1", [1], timeout=0.3)
    assert seen == [scanner.MAX_TIMEOUT, 0.3]
