"""SEC-19 — Deterministic worker configuration and explicit proxy trust tests."""

from pathlib import Path
import runpy

import pytest
from flask import jsonify, request

from evp import create_app
from evp.extensions import db
from evp.models import AuditLog


def test_gunicorn_defaults_use_independent_sync_workers(monkeypatch):
    for name in ("WEB_CONCURRENCY", "GUNICORN_TIMEOUT_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    settings = runpy.run_path(str(Path(__file__).resolve().parents[1] / "gunicorn.conf.py"))
    assert settings["bind"] == "0.0.0.0:5056"
    assert settings["workers"] == 2 and settings["worker_class"] == "sync"
    assert settings["threads"] == 1 and settings["timeout"] == 30
    assert settings["preload_app"] is False
    assert settings["forwarded_allow_ips"] == ""


@pytest.mark.parametrize("name", ["WEB_CONCURRENCY", "GUNICORN_TIMEOUT_SECONDS"])
def test_gunicorn_positive_settings_are_configurable(monkeypatch, name):
    monkeypatch.setenv(name, "3")
    settings = runpy.run_path(str(Path(__file__).resolve().parents[1] / "gunicorn.conf.py"))
    assert settings["workers" if name == "WEB_CONCURRENCY" else "timeout"] == 3


@pytest.mark.parametrize("name", ["WEB_CONCURRENCY", "GUNICORN_TIMEOUT_SECONDS"])
@pytest.mark.parametrize("value", ["0", "-1", "invalid", "1.5"])
def test_invalid_worker_configuration_fails_startup(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        runpy.run_path(str(Path(__file__).resolve().parents[1] / "gunicorn.conf.py"))


@pytest.fixture
def proxy_app(app, monkeypatch):
    from evp.security import permissions
    from evp.security.permissions import Access, RoutePolicy
    public = RoutePolicy(access=Access.PUBLIC)
    monkeypatch.setattr(permissions, "ROUTE_POLICIES", {
        **permissions.ROUTE_POLICIES,
        "origin": {"GET": public, "HEAD": public,
                   "OPTIONS": RoutePolicy(access=Access.AUTOMATIC_OPTIONS)},
    })
    instances = []
    def make(trusted):
        configured = create_app({**app.config, "TRUST_PROXY_HEADERS": trusted})
        @configured.get("/test-request-origin")
        def origin():
            return jsonify(ip=request.remote_addr, scheme=request.scheme,
                           host=request.host, path=request.path)
        instances.append(configured)
        return configured
    yield make
    for configured in instances:
        with configured.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


@pytest.mark.parametrize("trusted", [False, True])
def test_only_explicit_proxy_mode_uses_one_forwarded_address_and_scheme(proxy_app, trusted):
    response = proxy_app(trusted).test_client().get("/test-request-origin", headers={
        "Host": "localhost:5056", "X-Forwarded-For": "192.0.2.99, 203.0.113.8",
        "X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.invalid",
        "X-Forwarded-Port": "9999", "X-Forwarded-Prefix": "/evil",
    })
    assert response.get_json() == {
        "ip": "203.0.113.8" if trusted else "127.0.0.1",
        "scheme": "https" if trusted else "http",
        "host": "localhost:5056", "path": "/test-request-origin",
    }


def test_existing_audit_receives_proxy_supplied_client_address(proxy_app):
    configured = proxy_app(True)
    response = configured.test_client().post("/login", data={
        "username": "test-proxy-attribution", "password": "incorrect",
    }, headers={"X-Forwarded-For": "203.0.113.8"})
    assert response.status_code == 200
    with configured.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(
            AuditLog.action == "auth.login", AuditLog.outcome == "failure"
        ).order_by(AuditLog.sequence.desc()))
        assert entry.source_ip == "203.0.113.8"


def test_secured_transport_cannot_trust_forwarded_scheme(app):
    with pytest.raises(ValueError, match="TRUST_PROXY_HEADERS"):
        create_app({**app.config, "TRUST_PROXY_HEADERS": True,
                    "SEC10_TRANSPORT_MODE": "secured",
                    "SEC10_HTTPS_ORIGIN": "https://evp.test:5443"})
