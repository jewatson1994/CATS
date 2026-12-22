"""Guided OCI settings exercise the same role checks and transactions as the admin forms."""
import json
from types import SimpleNamespace

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import cyber_approvals as approvals, main
from app.auth import AuthContext, require_user
from app.database import Base, get_db
from app.models import AuditEvent, Group
from app.oci_models import OCIRepository, OCIUpstream
from app.operating_mode import ReplicaModeMiddleware
from app.secrets import decrypt_secret

RELEASE = '/api/approved-release-destinations'
REGISTRIES = '/admin/configuration/registries'
CSRF = {'X-CSRF-Token': 'token'}
PUBLISH = dict(name='Production', endpoint='https://harbor.example', namespace='approved',
               username='publisher-bot', password='publish-secret', group_ids=[1], is_default=True)
PULL = dict(project='public', upstream=dict(username='reader-bot', password='pull-secret',
            token_realms=['https://auth.example/token'], redirect_origins=['https://cdn.example']))
PROFILE = dict(csrf_token='token', from_registry='true', display_name='Staging',
               endpoint='harbor.example', namespace='team/patch', auth_mode='credentials',
               username='patcher', password='scan-secret', use_for_remediation='true')


@pytest.fixture
def context(monkeypatch):
    monkeypatch.setenv('CATS_CONFIG_ENCRYPTION_KEY', Fernet.generate_key().decode())
    monkeypatch.setenv('CATS_MODE', 'full')
    engine = create_engine('sqlite://', poolclass=StaticPool, connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(Group(name='Engineering'))
        db.commit()
        role = SimpleNamespace(name='Admin', permissions=['release.destination.manage', 'config.manage'])
        assignment = SimpleNamespace(role=role, group=None, group_id=None, service_id=None)
        auth = AuthContext(user=SimpleNamespace(id=None, username='admin', display_name='Admin',
                           role_assignments=[assignment]), session=SimpleNamespace(csrf_token='token'))
        app = FastAPI()
        app.add_middleware(ReplicaModeMiddleware)
        app.include_router(approvals.router)
        app.get(REGISTRIES)(main.registry_settings)
        app.post(REGISTRIES)(main.save_registry_configuration)
        app.post('/admin/configuration/registry-test')(main.test_registry_configuration)
        app.dependency_overrides[get_db] = lambda: db
        app.dependency_overrides[require_user] = lambda: auth
        with TestClient(app) as client:
            yield client, db, role
    engine.dispose()


def test_release_setup_saves_and_reuses_a_project_without_exposing_credentials(context):
    client, db, _ = context
    response = client.post(RELEASE, json={**PUBLISH, 'distribution': PULL}, headers=CSRF)
    assert response.status_code == 200, response.text
    result = response.json()
    route = result['distribution']
    assert route['pull_repository'] == 'public/<service-id>/*'
    row = db.get(approvals.ApprovedReleaseDestination, result['id'])
    upstream = db.get(OCIUpstream, route['upstream_id'])
    mapping = db.get(OCIRepository, route['repository_id'])
    assert row.is_default and row.group_ids == [1]
    assert decrypt_secret(row.password) == 'publish-secret'
    assert decrypt_secret(upstream.password) == 'pull-secret'
    assert upstream.endpoint == row.endpoint and upstream.token_realms == ['https://auth.example/token']
    assert upstream.redirect_origins == ['https://cdn.example']
    assert mapping.upstream_id == upstream.id and mapping.service_id is None
    assert (mapping.public_repository, mapping.upstream_repository) == ('public/*', 'approved/*')
    audit = [event.detail for event in db.scalars(select(AuditEvent))]
    assert len(audit) == 3
    for secret in ('publisher-bot', 'publish-secret', 'reader-bot', 'pull-secret'):
        assert secret not in response.text + client.get(RELEASE).text + str(audit)
    reuse = dict(id=row.id, name='Production updated', distribution=dict(project='public', upstream_id=upstream.id))
    assert client.post(RELEASE, json=reuse, headers=CSRF).json()['distribution'] == route
    assert row.is_default and row.name == 'Production updated'
    assert len(db.scalars(select(OCIRepository)).all()) == 1
    assert len(db.scalars(select(OCIUpstream)).all()) == 1
    mapping.suspended = True
    db.commit()
    assert client.post(RELEASE, json=reuse, headers=CSRF).status_code == 409
    assert mapping.suspended


def test_conflicting_route_rolls_back_destination_default_credentials_audit_and_upstream(context):
    client, db, _ = context
    first = client.post(RELEASE, json={**PUBLISH, 'distribution': PULL}, headers=CSRF).json()
    second = client.post(RELEASE, json={**PUBLISH, 'name': 'Other', 'is_default': False}, headers=CSRF).json()
    for changes in ({}, {'id': second['id']}):
        response = client.post(RELEASE, headers=CSRF, json={
            **PUBLISH, **changes, 'name': 'Replacement', 'password': 'rotate', 'distribution': PULL})
        assert response.status_code == 409, response.text
        assert len(db.scalars(select(OCIUpstream)).all()) == 1
        assert len(db.scalars(select(AuditEvent)).all()) == 4
        assert client.get(RELEASE).json()['items'] == [
            {key: value for key, value in first.items() if key != 'distribution'}, second]
        assert decrypt_secret(db.get(approvals.ApprovedReleaseDestination, second['id']).password) == 'publish-secret'
    for changes in ({'password': '  ', 'endpoint': 'https://different.example'},
                    {'distribution': {'upstream_id': first['distribution']['upstream_id']},
                     'endpoint': 'https://different.example', 'password': 'replace'}):
        assert client.post(RELEASE, headers=CSRF, json={'id': first['id'], **changes}).status_code == 422


@pytest.mark.parametrize('changes', [
    dict(id=10**50), dict(group_ids=[True]), dict(endpoint='https://[invalid'),
    dict(endpoint='https://@registry.example'), dict(endpoint='https://registry.example:0'),
    dict(username=''), dict(namespace='nested/project'), dict(distribution={'upstream_id': 10**50}),
    dict(distribution={'upstream_id': True}), dict(distribution={'upstream_id': 1, 'upstream': {}}),
    dict(distribution={'project': 'project/*', 'upstream': {}}),
    dict(distribution={'upstream': {'username': 'user'}}),
    dict(distribution={'upstream': {'username': ' ', 'password': ' '}}),
    dict(distribution={'upstream': {'endpoint': 'https://different.example'}}),
    dict(distribution={'upstream': {'token_realms': ['https://[invalid']}}),
    dict(distribution={'upstream': {'redirect_origins': ['https://cdn.example/path']}}),
])
def test_invalid_release_settings_never_create_partial_records(context, changes):
    client, db, _ = context
    response = client.post(RELEASE, headers=CSRF, json={**PUBLISH, 'distribution': PULL, **changes})
    assert response.status_code == 422, response.text
    for model in (approvals.ApprovedReleaseDestination, OCIRepository, OCIUpstream, AuditEvent):
        assert db.scalar(select(model)) is None


def test_profile_ids_cannot_overwrite_or_restore_removed_connections(context):
    client, _, _ = context
    data = {**PROFILE, 'action': 'create', 'registry_id': 'team-1'}
    assert client.post(REGISTRIES, data=data).json()['items'][0]['id'] == 'team-1'
    assert client.post(REGISTRIES, data={**data, 'display_name': 'Duplicate'}).status_code == 409
    assert client.post(REGISTRIES, data={**data, 'registry_id': 'invalid id'}).status_code == 422
    assert client.post(REGISTRIES, data={**data, 'action': 'update', 'registry_id': 'gone'}).status_code == 404
    assert [row['display_name'] for row in client.get(REGISTRIES).json()['items']] == ['Staging']


def test_scan_patch_profiles_move_staging_and_clear_retained_secrets(context, monkeypatch):
    client, db, _ = context
    initial = client.post(REGISTRIES, data=PROFILE)
    assert initial.status_code == 200, initial.text
    profile = initial.json()['items'][0]
    assert profile['secret_configured'] and profile['use_for_remediation']
    assert profile['resolved_path'] == 'harbor.example/team/patch'
    assert 'scan-secret' not in initial.text + client.get(REGISTRIES).text
    assert 'password' not in profile
    update = {**PROFILE, 'registry_id': profile['id'], 'password': ''}
    assert client.post(REGISTRIES, data=update).json()['items'][0]['secret_configured']
    for changes in (dict(endpoint='other.example'), dict(endpoint='http://harbor.example', password='new'),
                    dict(endpoint='harbor.example/path'), dict(namespace='image:tag')):
        assert client.post(REGISTRIES, data={**update, **changes}).status_code == 422
    monkeypatch.setattr(main.urllib.request, 'urlopen', lambda *a, **kw: pytest.fail('Unexpected network request'))
    assert client.post('/admin/configuration/registry-test', data={**update, 'registry_id': 'missing'}).status_code == 404
    moved = client.post(REGISTRIES, data={**PROFILE, 'display_name': 'New staging'}).json()['items']
    assert [item['use_for_remediation'] for item in moved] == [False, True]
    public = client.post(REGISTRIES, data={**update, 'auth_mode': 'none', 'use_for_remediation': False}).json()['items'][0]
    assert not public['secret_configured'] and not public['username']
    assert not json.loads(main.get_global_configuration(db)['oci_registries'])[0]['password']
    remaining = client.post(REGISTRIES, data={**update, 'action': 'delete'}).json()['items']
    assert remaining == [moved[1]]


def test_setup_permissions_csrf_and_replica_boundaries(context, monkeypatch):
    client, _, role = context
    assert client.post(REGISTRIES, data={**PROFILE, 'csrf_token': 'bad'}).status_code == 403
    assert client.post(RELEASE, json=PUBLISH).status_code == 403
    role.permissions = ['config.manage']
    assert client.get(RELEASE).status_code == 403
    assert client.post(RELEASE, headers=CSRF, json=PUBLISH).status_code == 403
    role.permissions = ['release.destination.manage']
    assert client.get(REGISTRIES).status_code == 403
    assert client.post(REGISTRIES, data=PROFILE).status_code == 403
    role.permissions.append('config.manage')
    monkeypatch.setenv('CATS_MODE', 'replica')
    assert client.get(REGISTRIES).status_code == 403
    assert client.post(REGISTRIES, data=PROFILE).status_code == 403
    assert client.post(RELEASE, headers=CSRF, json=PUBLISH).status_code == 403
