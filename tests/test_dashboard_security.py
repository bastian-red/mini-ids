import pytest

from dashboard.security import allowed_origins, is_loopback, resolve_secret_key, run_kwargs


def test_secret_key_random_when_unset(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    a, b = resolve_secret_key(), resolve_secret_key()
    assert a != b and len(a) == 64
    assert not a.startswith("dev-")


def test_secret_key_from_env(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "s3cret")
    assert resolve_secret_key() == "s3cret"


def test_origins_default_same_origin(monkeypatch):
    monkeypatch.delenv("DASHBOARD_ORIGINS", raising=False)
    assert allowed_origins() is None


def test_origins_from_env(monkeypatch):
    monkeypatch.setenv("DASHBOARD_ORIGINS", "http://a:1, http://b:2")
    assert allowed_origins() == ["http://a:1", "http://b:2"]


def test_origins_reject_wildcard(monkeypatch):
    monkeypatch.setenv("DASHBOARD_ORIGINS", "*")
    with pytest.raises(ValueError):
        allowed_origins()


def test_loopback_detection():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.5")


def test_run_kwargs_loopback():
    assert run_kwargs("127.0.0.1") == {"allow_unsafe_werkzeug": True}


def test_run_kwargs_remote_refused_without_opt_in(monkeypatch):
    monkeypatch.delenv("DASHBOARD_ALLOW_REMOTE", raising=False)
    with pytest.raises(ValueError):
        run_kwargs("0.0.0.0")


def test_run_kwargs_remote_opt_in(monkeypatch):
    monkeypatch.setenv("DASHBOARD_ALLOW_REMOTE", "1")
    assert run_kwargs("0.0.0.0") == {}
