"""Integration tests for continuous Cyber decisions, automatic releases and enforcement."""
import asyncio
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

from fastapi import HTTPException
import pytest
from sqlalchemy import select

from app import continuous_approvals as control, continuous_policy as policy, continuous_worker as worker
from app import continuous_lease as lease, cyber_approvals as approvals, oci_lifecycle, release_validity
from app.models import Execution, Service, ServiceVersion, User, utcnow
from test_cyber_approvals import auth, create, db, request
from test_cyber_release_publication import environment, publish

SPEC = {'rules': {'critical': {'action': 'deny', 'poam': True},
                  'high': {'action': 'warn'}, 'scan_age': {'action': 'deny', 'threshold': 7,
                                                          'grace_hours': 48, 'recovery': 'manual'}}}


@pytest.fixture
def case(db, monkeypatch):
    actor = auth()
    actor.user.id = 1
    db.add(User(id=1, username='reviewer', display_name='Cyber'))
    db.commit()
    result = create(db, actor)
    failed = set()

    def evaluate(db, row, spec, clock, *, baseline=None):
        return [dict(key=key, passed=key not in failed, actual=int(key in failed), detail='finding count')
                for key, rule in spec['rules'].items() if rule['action'] != 'off']

    monkeypatch.setattr(policy, 'evaluate', evaluate)
    row = db.get(approvals.CyberApproval, result['id'])
    row.snapshot = dict(row.snapshot, evidence_scope='current-service-scan')
    row.snapshot_digest = approvals.digest(row.snapshot)
    db.commit()
    return SimpleNamespace(db=db, actor=actor, row=row, failed=failed)


def decide(c, spec=SPEC):
    return approvals.decide_snapshot(c.db, c.actor, c.row.id,
        dict(decision='approved', rationale='Cyber standing approval', continuous=spec))


def action(c, name, data, actor=None, token='csrf'):
    return asyncio.run(control.manage(c.row.id, name, request(data, token), c.db, actor or c.actor))


def test_actions_require_review_scope_and_never_approve_blocked_evidence(case):
    c = case
    c.failed.update(['critical', 'high'])
    preview = action(c, 'preview', dict(policy=SPEC))
    assert preview['blocked'] and preview['status'] == 'suspended'
    assert not c.db.get(control.Control, c.row.id)
    for actor, token in ((auth(1, ('service.view',)), 'csrf'), (c.actor, 'invalid')):
        with pytest.raises(HTTPException) as denied:
            action(c, 'preview', dict(policy=SPEC), actor, token)
        assert denied.value.status_code == 403
    with pytest.raises(HTTPException) as denied:
        decide(c)
    assert denied.value.status_code == 409
    c.db.rollback()
    assert c.row.status == 'pending'
    c.failed.remove('critical')
    result = decide(c)
    assert result['continuous']['status'] == 'warning'
    assert c.row.snapshot['approval_validity']['validity_days'] == 1
    assert result['continuous']['scope'] == 'release'
    assert control.permitted(c.db, c.row)
    original = deepcopy(c.row.snapshot)
    c.failed.add('critical')
    assert not control.permitted(c.db, c.row)
    c.db.commit()
    c.failed.clear()
    assert control.permitted(c.db, c.row)
    c.db.commit()
    suspended = action(c, 'suspend', dict(version=1, reason='Incident response'))
    assert suspended['blocked'] and suspended['version'] == 2
    assert not control.permitted(c.db, c.row)
    with pytest.raises(HTTPException) as conflict:
        action(c, 'reinstate', dict(version=1, reason='Reviewed'))
    assert conflict.value.status_code == 409
    assert not action(c, 'reinstate', dict(version=2, reason='Reviewed'))['blocked']
    updated = action(c, 'update', dict(version=3, policy={'rules': {}}, reason='New standard'))
    assert updated['version'] == 4 and updated['history'][0]['event'] == 'update'
    assert c.row.snapshot == original and approvals.digest(original) == c.row.snapshot_digest


def test_grace_latches_manual_hold_and_auto_cannot_clear_it(case):
    c = case
    decide(c)
    start = utcnow()
    c.failed.add('scan_age')
    item = c.db.get(control.Control, c.row.id)
    assert control.refresh(c.db, c.row, item, start) == 'grace'
    c.db.commit()
    assert control.permitted(c.db, c.row, start + timedelta(hours=47))
    c.db.commit()
    assert not control.permitted(c.db, c.row, start + timedelta(hours=48))
    c.db.commit()
    with pytest.raises(HTTPException):
        action(c, 'reinstate', dict(version=1, reason='Cannot override unresolved failure'))
    c.db.rollback()
    c.failed.clear()
    assert not control.permitted(c.db, c.row)
    c.db.commit()
    assert item.status == 'review_required'
    c.failed.add('critical')
    assert action(c, 'reinstate', dict(version=1, keys=['scan_age'], reason='Reviewed rescan'))['blocked']
    c.failed.clear()
    assert control.permitted(c.db, c.row)
    assert item.status == 'active'


def test_deadline_is_anchored_to_age_and_missing_result_is_denied():
    now = utcnow()
    rules = SPEC['rules']
    check = dict(key='scan_age', passed=False, deadline=(now - timedelta(hours=48)).isoformat())
    with pytest.raises(ValueError, match='incomplete'):
        control.transition(rules, [check], [], now)
    results = control.transition({'scan_age': rules['scan_age']}, [check], [], now)
    assert results[0]['state'] == 'manual'


def test_templates_are_service_scoped_and_snapshot_independent(case):
    c = case
    data = dict(service_id=1, name='Internal', policy=SPEC)
    saved = asyncio.run(control.save_template(request(data), c.db, c.actor))
    assert saved['templates']['Internal']['rules']['critical']['poam']
    assert 'Internal' not in control.templates(2, c.db, auth(2))['templates']
    for name in ('Internal', 'standard'):
        with pytest.raises(HTTPException) as conflict:
            asyncio.run(control.save_template(request(dict(data, name=name)), c.db, c.actor))
        assert conflict.value.status_code == 409
    with pytest.raises(HTTPException):
        control.templates(2, c.db, c.actor)


def test_manual_rescan_is_one_shot_and_legacy_schedule_cannot_override(case):
    c = case
    c.actor.user.role_assignments[0].role.permissions += ['scan.ingest', 'service.edit']
    pin = 'sha256:' + 'a' * 64
    service = c.db.get(Service, c.row.service_id)
    version = ServiceVersion(service_id=service.id, version=c.row.snapshot['version'])
    c.db.add(version)
    c.db.flush()
    service.current_version_id = version.id
    c.row.snapshot = dict(c.row.snapshot, source_version_id=version.id, service_id=service.id,
                          service_key=service.service_key, artifacts=[dict(kind='image', reference='registry.example/app@' + pin)])
    c.row.snapshot_digest = approvals.digest(c.row.snapshot)
    c.db.commit()
    decide(c)
    action(c, 'rescan', dict(version=1))
    oci_lifecycle.enqueue_due(c.db)
    assert not c.db.get(oci_lifecycle.OCIReassessmentSchedule, c.row.id).enabled
    assert c.db.scalar(select(oci_lifecycle.OCIReassessmentEvent)).approval_id == c.row.id
    action(c, 'rescan', dict(version=1))
    service.current_version_id = None
    c.db.commit()
    assert not control.can_scan(c.db, c.row, c.actor)
    oci_lifecycle.enqueue_due(c.db)
    assert not c.db.get(oci_lifecycle.OCIReassessmentSchedule, c.row.id).enabled
    assert len(list(c.db.scalars(select(oci_lifecycle.OCIReassessmentEvent)))) == 1
    with pytest.raises(HTTPException) as conflict:
        asyncio.run(oci_lifecycle.schedule(c.row.id, request({}), c.db, c.actor))
    assert conflict.value.status_code == 409


@pytest.mark.parametrize('failure', [None, 'new_registries', 'critical', 'destination', 'scan_age'])
def test_new_version_standing_policy_never_bypasses_review(case, monkeypatch, failure):
    c = case
    spec = deepcopy(SPEC)
    spec.update(scope='service')
    spec['rules']['new_registries'] = {'action': 'review'}
    decide(c, spec)
    c.row.publish_status = 'published'
    item = c.db.get(control.Control, c.row.id)
    service = c.db.get(Service, c.row.service_id)
    version = ServiceVersion(service_id=service.id, version='2.0')
    c.db.add(version)
    c.db.flush()
    service.current_version_id = version.id
    execution = Execution(service_id=service.id, service_version_id=version.id, execution_key='second',
                          scanned_at=utcnow() + timedelta(seconds=1), scan_scope='service', complete=True, raw_payload={})
    c.db.add(execution)
    c.db.flush()
    monkeypatch.setattr(worker, 'operator', lambda *_: c.actor)
    monkeypatch.setattr(approvals, '_readiness', lambda *_: dict(ready=True, execution=execution))
    from app import cyber_approval_evidence
    monkeypatch.setattr(cyber_approval_evidence, 'freeze', lambda *_:
                        dict(version='2.0', evidence_scope='current-service-scan', source_version_id=version.id, artifacts=[]))
    if failure == 'destination':
        dest = c.db.get(approvals.ApprovedReleaseDestination, c.row.destination_id)
        dest.namespace = 'moved'
    elif failure:
        c.failed.add(failure)
    c.db.commit()
    now = utcnow() + timedelta(minutes=2)
    worker.future_version(c.db, c.row, item, now)
    c.db.commit()
    child = c.db.scalar(select(approvals.CyberApproval).where(approvals.CyberApproval.id != c.row.id))
    pending = failure not in (None, 'scan_age')
    assert child and child.status == ('pending' if pending else 'approved')
    if pending:
        assert c.db.get(control.Control, child.id) is None
        assert 'review' in item.last_error
    else:
        child_control = c.db.get(control.Control, child.id)
        assert child_control.parent_id == c.row.id and child_control.policy['scope'] == 'release'
        if failure == 'scan_age':
            assert child_control.status == 'grace'
        assert child.publish_status == 'queued'
    worker.future_version(c.db, c.row, item, now)
    assert len(list(c.db.scalars(select(approvals.CyberApproval)))) == 2


def test_worker_signing_error_cannot_reset_grace(case, monkeypatch):
    c = case
    decide(c)
    c.failed.add('scan_age')
    now = utcnow()

    def fail(db, row, item, clock):
        item.lease = {'expires_at': 'invalid'}
        db.flush()
        raise ValueError('signer unavailable')

    monkeypatch.setattr(lease, 'renew', fail)
    worker.maintenance(c.db, now)
    item = c.db.get(control.Control, c.row.id)
    assert item.status == 'grace' and not item.lease
    assert 'authorization renewal' in item.last_error
    worker.maintenance(c.db, now + timedelta(hours=48))
    assert item.status == 'suspended'
    c.failed.clear()
    worker.maintenance(c.db, now + timedelta(hours=49))
    assert item.status == 'review_required'


def test_image_only_scan_cannot_cover_service_or_enable_rescans(case):
    c = case
    c.row.snapshot = dict(c.row.snapshot, evidence_scope='current-image-scan',
                          artifacts=[dict(kind='image', reference='repo/app@sha256:' + '1' * 64)])
    c.row.snapshot_digest = approvals.digest(c.row.snapshot)
    c.db.commit()
    assert not control.can_scan(c.db, c.row, c.actor)
    spec = dict(SPEC, scope='service')
    with pytest.raises(HTTPException, match='current-service'):
        action(c, 'preview', {'policy': spec})
    with pytest.raises(HTTPException, match='current-service'):
        decide(c, spec)
    with pytest.raises(ValueError, match='admission'):
        policy.normalize_policy(dict(scope='service', rules={'new_images': dict(action='deny', grace_hours=1)}))


def test_worker_fails_closed_without_stopping_other_work(case, monkeypatch):
    c = case
    decide(c)
    now = utcnow()
    def fail(*args, **kwargs):
        raise ValueError('sensitive failure detail')
    with monkeypatch.context() as patch:
        patch.setattr(policy, 'evaluate', fail)
        worker.maintenance(c.db, now)
        item = c.db.get(control.Control, c.row.id)
        assert item.status == 'suspended' and 'sensitive' not in item.last_error
        assert not control.permitted(c.db, c.row, now)
    worker.maintenance(c.db, now + timedelta(minutes=2))
    assert item.status == 'active' and not item.last_error


def test_lease_cannot_be_replayed_for_other_policy_or_after_expiry(environment, tmp_path, monkeypatch):
    env = environment
    row = env.approval
    now = row.decided_at
    spec = policy.normalize_policy(SPEC)
    row.snapshot.update(continuous_approval={'policy': spec, 'version': 1})
    row.snapshot_digest = approvals.digest(row.snapshot)
    receipt = publish(env, [])
    row.publish_status = 'published'
    row.publication = receipt
    item = SimpleNamespace(approval_id=row.id, version=1, policy=spec, lease=None, status='active',
                           hold=False, conditions=[])
    monkeypatch.setattr(lease, 'record', lambda *a, **k: None)
    later = now + timedelta(days=100)
    lease.renew(env.db, row, item, later)
    assert lease.valid(row, item, later)
    row.publication = dict(receipt, verification_status='failed')
    assert not lease.valid(row, item, later)
    with pytest.raises(ValueError, match='verified publication'):
        lease.renew(env.db, row, item, later)
    row.publication = receipt
    assert not lease.valid(row, item, later + timedelta(days=1))
    item.version += 1
    assert not lease.valid(row, item, later)
    item.version -= 1
    from app.cyber_release_publication import OFFLINE_SCRIPT
    namespace = {'__name__': 'test'}
    exec(OFFLINE_SCRIPT, namespace)
    manifest = receipt['manifest']
    check = namespace['approval_window']
    with pytest.raises(ValueError, match='expired'):
        check(manifest, later)
    assert check(manifest, later, item.lease['payload'])
    with pytest.raises(ValueError):
        check(manifest, later, dict(item.lease['payload'], approval_id=99))
    with pytest.raises(ValueError):
        check(manifest, later + timedelta(days=1), item.lease['payload'])
    item.lease = None
    lease.renew(env.db, row, item, now)
    monkeypatch.setattr(lease, 'require_authority', lambda *a: None)
    session = SimpleNamespace(get=lambda *_: item, commit=lambda: None)
    response = lease.download(session, row, Path(receipt['bundle_path']))
    try:
        output = tmp_path / 'verified'
        with ZipFile(response.path) as archive:
            archive.extractall(output)
        namespace['verify'](output, env.fingerprint)
        (output / 'continuous-authorization.json').write_bytes(b'{}')
        import subprocess
        with pytest.raises(subprocess.CalledProcessError):
            namespace['verify'](output, env.fingerprint)
    finally:
        asyncio.run(response.background())
    assert not Path(response.path).exists()
