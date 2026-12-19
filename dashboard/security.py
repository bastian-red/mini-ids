"""Secure defaults for the Flask-SocketIO dashboard.

* ``SECRET_KEY`` comes from the environment; without it a random per-process
  key is generated (never a fixed, guessable default).
* Socket.IO only accepts same-origin connections unless ``DASHBOARD_ORIGINS``
  lists extra origins (comma-separated). ``*`` is rejected.
* The dashboard binds to loopback. Binding elsewhere requires an explicit
  opt-in (``DASHBOARD_ALLOW_REMOTE=1``), and Werkzeug's dev server is only
  allowed on loopback.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import secrets
from typing import Optional

log = logging.getLogger(__name__)

_LOOPBACK_NAMES = {"localhost"}


def resolve_secret_key() -> str:
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    log.warning("SECRET_KEY not set; using a random per-process key")
    return secrets.token_hex(32)


def allowed_origins() -> Optional[list[str]]:
    """Origins accepted by Socket.IO. ``None`` means same-origin only."""
    raw = os.environ.get("DASHBOARD_ORIGINS", "")
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    if "*" in origins:
        raise ValueError("DASHBOARD_ORIGINS must list explicit origins, not '*'")
    return origins or None


def is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def remote_allowed() -> bool:
    return os.environ.get("DASHBOARD_ALLOW_REMOTE", "").lower() in {"1", "true", "yes"}


def run_kwargs(host: str, allow_remote: Optional[bool] = None) -> dict:
    """Validate the bind host and return the extra ``socketio.run`` kwargs."""
    if is_loopback(host):
        return {"allow_unsafe_werkzeug": True}
    if allow_remote is None:
        allow_remote = remote_allowed()
    if not allow_remote:
        raise ValueError(
            f"refusing to bind the dashboard to non-loopback host {host!r}; "
            "set DASHBOARD_ALLOW_REMOTE=1 and run it behind a production server"
        )
    log.warning("dashboard bound to %s: Werkzeug dev server disabled", host)
    return {}
