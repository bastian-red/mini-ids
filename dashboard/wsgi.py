"""WSGI entry point for the container.

The local entry point runs Werkzeug's development server, which ``security.py``
only allows on loopback. A container has to listen on every interface of its own
network namespace, so it runs under gunicorn instead::

    gunicorn --worker-class gthread --workers 1 --threads 100 "dashboard.wsgi:create()"

One worker on purpose: the session state and the Socket.IO clients live in
this process, and a second worker would hold a different copy of both.
"""

from __future__ import annotations

import os
import tempfile

from flask import Flask

from core.config import AlertConfig, IDSConfig
from dashboard.app import DashboardApp
from engine.capture import read_pcap
from mini_ids import build_engine


def create() -> Flask:
    """Replay traffic through the full pipeline and serve what it caught.

    ``MINI_IDS_PCAP`` names a capture to replay; without it the synthetic demo
    stream runs. The store is a fresh temporary one, so restarting the container
    does not count the same traffic twice.
    """
    data = tempfile.mkdtemp(prefix="mini-ids-")
    config = IDSConfig(
        db_path=os.path.join(data, "mini_ids.db"),
        alerts=AlertConfig(log_path=os.path.join(data, "alerts.jsonl")),
    )
    engine, store, rules = build_engine(config)
    dash = DashboardApp(store=store, rules=rules)
    engine.on_alert = dash.on_alert
    pcap = os.environ.get("MINI_IDS_PCAP")

    def replay() -> None:
        if pcap:
            read_pcap(pcap, engine.process)
            return
        from samples.demo_run import build_demo_packets

        for packet in build_demo_packets():
            engine.process(packet)

    dash.socketio.start_background_task(replay)
    return dash.app
