import json
import socket

import pytest

from portscan import report
from portscan.__main__ import main
from portscan.ports import parse_ports, risk, service_name
from portscan.scanner import PortResult, ScanReport, probe, scan
from portscan.targets import TargetRefused, check_target


# --- the three port states (the TCP handshake) --------------------------------
def test_open_port_is_found_with_banner(listener):
    port = listener(b"SSH-2.0-TestServer\r\n")
    rep = scan("127.0.0.1", "127.0.0.1", [port], timeout=1)
    r = rep.results[0]
    assert r.state == "open" and r.banner == "SSH-2.0-TestServer"


def test_closed_port_gets_refused(closed_port):
    state, sock = probe("127.0.0.1", closed_port, 1)
    assert state == "closed" and sock is None  # the OS answered with RST


def test_silent_port_is_filtered(monkeypatch):
    # A firewall that drops packets looks like silence: connect() times out.
    def fake_connect(self, addr):
        raise TimeoutError("timed out")
    monkeypatch.setattr(socket.socket, "connect", fake_connect)
    assert probe("127.0.0.1", 9, 0.1)[0] == "filtered"


def test_mixed_scan_counts(listener, closed_port):
    a, b = listener(), listener(b"hello")
    rep = scan("127.0.0.1", "127.0.0.1", [a, b, closed_port], timeout=1)
    assert rep.count("open") == 2 and rep.count("closed") == 1
    assert [r.port for r in rep.results] == [a, b, closed_port]  # same order as asked


# --- ports, services and risk -------------------------------------------------
def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert parse_ports("all")[-1] == 65535 and len(parse_ports("all")) == 65535
    assert 23 in parse_ports("top") and 445 in parse_ports("top") and 3389 in parse_ports("top")
    for bad in ["0", "70000", "100-10", "abc", ""]:
        with pytest.raises(ValueError):
            parse_ports(bad)


def test_risky_ports_flagged():
    for port in (23, 445, 3389):
        assert risk(port)[0] == "high"
    assert risk(443) is None and risk(22) is None
    assert service_name(445).startswith("SMB") and service_name(3389).startswith("RDP")


def test_risk_only_attached_when_open(closed_port, monkeypatch):
    monkeypatch.setattr("portscan.scanner.risk", lambda p: ("high", "why", "fix"))
    rep = scan("127.0.0.1", "127.0.0.1", [closed_port], timeout=1)
    assert rep.results[0].risk is None  # a closed risky port is not a finding


# --- who may be scanned -------------------------------------------------------
def test_loopback_allowed():
    assert check_target("127.0.0.1") == "127.0.0.1"
    assert check_target("localhost") in ("127.0.0.1", "::1")


@pytest.mark.parametrize("target", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_targets_refused(target):
    with pytest.raises(TargetRefused, match="public"):
        check_target(target, lab=True)  # even with --lab


def test_private_target_needs_lab_flag():
    with pytest.raises(TargetRefused, match="--lab"):
        check_target("192.168.56.101")
    assert check_target("192.168.56.101", lab=True) == "192.168.56.101"


def test_ranges_and_odd_addresses_refused():
    for target in ["192.168.1.0/24", "0.0.0.0", "224.0.0.1"]:
        with pytest.raises(TargetRefused):
            check_target(target, lab=True)


def test_hostname_with_any_public_ip_refused(monkeypatch):
    monkeypatch.setattr("portscan.targets.resolve", lambda t: ["127.0.0.1", "93.184.215.14"])
    with pytest.raises(TargetRefused):
        check_target("sneaky.example", lab=True)


def test_cli_exit_codes(capsys):
    assert main(["8.8.8.8"]) == 2
    assert "Refused" in capsys.readouterr().err
    assert main(["127.0.0.1", "--ports", "99999"]) == 2


# --- reports ------------------------------------------------------------------
def sample():
    rep = ScanReport("lab", "127.0.0.1", "now", 0.1, 3)
    rep.results = [
        PortResult(23, "open", "Telnet", "<script>alert(1)</script>", risk(23)),
        PortResult(443, "open", "HTTPS", ""),
        PortResult(25, "closed", "SMTP"),
    ]
    return rep


def test_html_report_escapes_banners():
    page = report.html(sample())
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "default-src 'none'" in page  # CSP: even if something slipped, no script runs


def test_terminal_and_json_reports():
    text = report.terminal(sample())
    assert "Risky open ports" in text and "[HIGH] 23 Telnet" in text and "SMTP" not in text
    data = json.loads(report.to_json(sample()))
    assert data["open"] == [23, 443]
    assert data["results"][0]["risk"]["level"] == "high"


def test_cli_writes_files(listener, tmp_path, capsys):
    port = listener(b"hi")
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    assert main(["127.0.0.1", "-p", str(port), "--json", str(out_json), "--html", str(out_html)]) == 0
    assert json.loads(out_json.read_text())["open"] == [port]
    assert "<h1>Port scan of 127.0.0.1</h1>" in out_html.read_text()
