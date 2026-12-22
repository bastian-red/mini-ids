"""The container entry point: gunicorn calls ``create()`` and serves what it returns."""

import time

from scapy.utils import wrpcap

from dashboard.wsgi import create
from samples.demo_run import build_demo_packets


def _alerts(app, wanted: int) -> list[dict]:
    """The replay runs in the background; poll until it has produced ``wanted`` alerts."""
    client = app.test_client()
    deadline = time.monotonic() + 10
    alerts: list[dict] = []
    while time.monotonic() < deadline:
        alerts = client.get("/api/alerts").get_json()
        if len(alerts) >= wanted:
            break
        time.sleep(0.05)
    return alerts


def test_create_replays_the_demo_traffic(monkeypatch):
    monkeypatch.delenv("MINI_IDS_PCAP", raising=False)
    kinds = {alert["kind"] for alert in _alerts(create(), 3)}
    assert {"port_scan", "brute_force"} <= kinds


def test_create_replays_a_capture_named_by_the_environment(monkeypatch, tmp_path):
    pcap = tmp_path / "scan.pcap"
    scan = [p for p in build_demo_packets() if p["IP"].src == "203.0.113.9"]
    wrpcap(str(pcap), scan)
    monkeypatch.setenv("MINI_IDS_PCAP", str(pcap))
    alerts = _alerts(create(), 1)
    assert alerts
    assert {alert["src"] for alert in alerts} == {"203.0.113.9"}
