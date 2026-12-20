"""Browser-facing first-run setup with real sign-in, permissions, and persisted settings."""

import json

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.auth import seed_auth
from app.database import SessionLocal
from app.frontend import PAGE_MEDIA_TYPE
from app.main import app
from app.models import AuditEvent, Group, PortalSetting, Role, User, UserRoleAssignment
from app.security_data import DEFAULT_SOURCES
from test_admin_config import _certificate
from test_portal import add_user, csrf, setup_function  # noqa: F401


SETUP = "/admin/initial-setup"
CONFIG = "/admin/configuration"
INITIAL = "test-password-long"
CHANGED = "replacement-test-password"


@pytest.fixture
def client():
    browser = TestClient(app, follow_redirects=False)
    yield browser
    browser.close()


def redirect(response, path):
    assert response.status_code == 303
    assert response.headers["location"] == path


def login(client, username="admin", password=CHANGED, target="/"):
    return client.post("/login", data={"username": username, "password": password, "next": target})


def change_password(client):
    return client.post("/account/password", data={
        "csrf_token": csrf(client), "current_password": INITIAL, "new_password": CHANGED, "confirmation": CHANGED,
    })


def page(client, path=SETUP):
    result = client.get(path, headers={"Accept": PAGE_MEDIA_TYPE})
    assert result.status_code == 200
    envelope = result.json()
    if path.startswith(SETUP):
        assert envelope["page"] == "initial_setup"
    return envelope["data"]


@pytest.fixture
def admin(client):
    redirect(login(client, password=INITIAL), "/account/password")
    redirect(change_password(client), SETUP)
    return client


def test_setup_follows_password_change_and_resumes_until_completed(client):
    redirect(login(client, password=INITIAL), "/account/password")
    assert client.get(SETUP).status_code == 403
    assert client.post(SETUP, data={"step": "complete", "csrf_token": csrf(client)}).status_code == 403
    redirect(change_password(client), SETUP)
    first = page(client)
    assert first["step"] == "certificates" and first["pending"] is True
    assert page(client, "/")["setup_pending"] is True
    assert page(client, CONFIG)["may_run_setup"] is True
    assert client.post(SETUP, data={"step": "complete", "csrf_token": "wrong"}).status_code == 403
    redirect(client.post(SETUP, data={"step": "registries", "csrf_token": csrf(client)}), SETUP + "?step=registries")

    seed_auth()
    client.cookies.clear()
    redirect(login(client, target=CONFIG), CONFIG)
    client.cookies.clear()
    redirect(login(client), SETUP)
    assert page(client)["step"] == "registries"
    token = csrf(client)
    redirect(client.post(SETUP, data={"step": "complete", "csrf_token": token}), "/")
    # A stale tab can still submit an earlier step after completion.
    client.post(SETUP, data={"step": "groups", "csrf_token": token})
    seed_auth()
    client.cookies.clear()
    redirect(login(client), "/")
    assert page(client)["pending"] is False
    assert page(client, "/")["setup_pending"] is False
    with SessionLocal() as db:
        completion = db.scalars(select(AuditEvent).where(AuditEvent.action == "setup.completed")).one()
        assert completion.actor_user_id == db.scalar(select(User.id).where(User.username == "admin"))


def test_upgrade_without_marker_remains_opt_in(client):
    with SessionLocal.begin() as db:
        db.execute(delete(PortalSetting).where(PortalSetting.key == "initial_setup"))
    seed_auth()
    redirect(login(client, password=INITIAL), "/account/password")
    redirect(change_password(client), "/")
    assert page(client, CONFIG)["may_run_setup"] is True
    assert page(client)["pending"] is False
    client.cookies.clear()
    redirect(login(client), "/")


def test_replica_skips_setup_even_with_pending_marker(client, monkeypatch):
    monkeypatch.setenv("CATS_MODE", "replica")
    redirect(login(client, password=INITIAL), "/account/password")
    redirect(change_password(client), "/")
    assert page(client, CONFIG)["may_run_setup"] is False
    assert client.get(SETUP).status_code == 403
    assert client.post(SETUP, data={"step": "complete", "csrf_token": csrf(client)}).status_code == 403


def test_setup_requires_both_global_permissions(client):
    with SessionLocal.begin() as db:
        db.add(Role(name="Role manager", permissions=["role.manage", "service.view"]))
    add_user("config-only", "Cybersecurity")
    add_user("roles-only", "Role manager")
    add_user("group-admin", "Administrator")
    with SessionLocal.begin() as db:
        assignment = db.scalar(select(UserRoleAssignment).join(User).where(User.username == "group-admin"))
        assignment.group = Group(name="One team")
    for username in ("config-only", "roles-only", "group-admin"):
        client.cookies.clear()
        redirect(login(client, username, INITIAL), "/")
        assert client.get(SETUP).status_code == 403
        assert client.post(SETUP, data={"step": "complete", "csrf_token": csrf(client)}).status_code == 403
        if username == "config-only":
            assert page(client, CONFIG)["may_run_setup"] is False


def test_review_uses_saved_configuration_without_returning_secrets(admin, monkeypatch):
    monkeypatch.setenv("CATS_CONFIG_ENCRYPTION_KEY", Fernet.generate_key().decode())
    token = csrf(admin)
    cert = _certificate("Setup test CA")
    origin = {"csrf_token": token, "from_setup": "true"}
    redirect(admin.post(CONFIG + "/trusted-certificates", data=origin,
                        files={"certificate": ("test.pem", cert)}), SETUP + "?step=certificates")
    redirect(admin.post(CONFIG + "/registries", data={
        **origin, "display_name": "Mirror", "endpoint": "https://registry.example.org",
        "auth_mode": "credentials", "username": "reader", "password": "secret-registry-password",
    }), SETUP + "?step=registries")
    redirect(admin.post("/admin/groups", data={**origin, "name": "Platform"}), SETUP + "?step=groups")

    review = page(admin, SETUP + "?step=review")
    assert review["step"] == "review"
    assert "Setup test CA" in review["certificates"][0]["subject"]
    assert review["registries"][0]["display_name"] == "Mirror"
    assert any(group["name"] == "Platform" for group in review["groups"])
    body = json.dumps(review)
    assert "secret-registry-password" not in body and "enc:v1:" not in body
    assert "BEGIN CERTIFICATE" not in body


def test_setup_rejects_bad_endpoints_and_hides_legacy_registry_credentials(admin):
    origin = {"csrf_token": csrf(admin), "from_setup": "true"}
    legacy = "https://user:secret-value@mirror.example.org"
    for endpoint in (legacy, "https://host:bad", "http://host", "https://host/project", "https://host?token=x"):
        response = admin.post(CONFIG + "/registries", data={**origin, "endpoint": endpoint})
        assert response.status_code == 422 and "secret-value" not in response.text
    assert not page(admin)["registries"]
    with SessionLocal.begin() as db:
        db.add(PortalSetting(key="oci_registries", value=json.dumps([{"endpoint": legacy, "display_name": legacy}])))
    assert "secret-value" not in json.dumps(page(admin))


def test_source_updates_validate_as_a_batch_and_keep_feed_defaults(admin, monkeypatch):
    sources = {
        "kev": "https://mirror.example.org/kev.json", "epss": "https://mirror.example.org/epss.csv.gz",
        "grype": "https://mirror.example.org/latest.json", "trivy": "registry.example.org/mirrors/trivy-db",
    }
    form = {"step": "groups", "save_sources": "true", "automatic": "false", "csrf_token": csrf(admin), **sources}
    redirect(admin.post(SETUP, data=form), SETUP + "?step=groups")
    saved = page(admin)
    assert saved["step"] == "groups" and saved["automatic"] is False
    for key, value in sources.items():
        assert saved["security_data_sources"][key]["source"] == value
        assert saved["security_data_sources"][key]["default_source"] == DEFAULT_SOURCES[key]

    invalid = {**form, "automatic": "true", "step": "review", "kev": "https://other.example.org/kev.json",
               "grype": "https://mirror.example.org/latest.json?token=invalid"}
    assert admin.post(SETUP, data=invalid).status_code == 422
    current = page(admin)
    assert current["step"] == "groups" and current["automatic"] is False
    assert current["security_data_sources"] == saved["security_data_sources"]

    calls = {}

    def capture(key, source, *args, **kwargs):
        calls[key] = source
        return "test"

    monkeypatch.setattr("app.main.refresh_security_data", capture)
    for key in sources:
        response = admin.post(CONFIG + "/security-data/" + key, data={"csrf_token": csrf(admin), "action": "refresh"})
        assert response.status_code == 303
    assert calls == sources
