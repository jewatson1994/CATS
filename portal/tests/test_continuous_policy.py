"""Digest-bound continuous checks. Exercise real database and workflow rows."""
from datetime import timedelta

import pytest

from test_oci_compliance import NOW, PIN, OTHER, REPOSITORY, finding, local, payload
from app import continuous_policy as policy, policy_data
from app.cyber_approvals import CyberApproval, digest
from app.execution_summaries import payload_digest
from app.models import (DeploymentValidationRun, ExceptionRecord, Execution, Finding,
                        FindingObservation, PoamEntry, WorkflowRequest)


def approval(scan):
    scan.payload_digest = payload_digest(scan.raw_payload)
    snapshot = dict(service_id=scan.service_id, source_execution_id=scan.id,
                    source_version_id=scan.service_version_id, source_payload_digest=payload_digest(scan.raw_payload),
                    signing_fingerprint='test-key', artifacts=[
                        dict(kind='image', reference=row['image'], digest=row['digest'])
                        for row in scan.raw_payload['service_overview']['images']])
    return CyberApproval(id=scan.id, service_id=scan.service_id, variant='current_service',
                         source_execution_id=scan.id, snapshot=snapshot, snapshot_digest=digest(snapshot))


def assess(local, row=None, *, now=NOW, baseline=None, **rules):
    spec = dict(scope='service' if baseline else 'release',
                rules={key: dict({'action': 'deny'}, **settings) for key, settings in rules.items()})
    results = policy.evaluate(local.db, row or approval(local.scan), spec, now, baseline=baseline)
    return {check['key']: check for check in results}


def rescan(local, *, pin=PIN, repository=REPOSITORY, days=1, **changes):
    stamp = NOW + timedelta(days=days)
    raw = payload(when=stamp, pin=pin)
    raw['service_overview']['images'][0]['image'] = repository + '@' + pin
    raw.update(changes)
    scan = Execution(service_id=local.service.id, execution_key='next-' + str(days), complete=raw['complete'],
                     scanned_at=stamp, scan_scope='service', raw_payload=raw, payload_digest=payload_digest(raw))
    local.db.add(scan)
    local.db.flush()
    return scan


@pytest.mark.parametrize('invalid', [
    dict(extra=True), dict(rescan_days=True), dict(scope='invalid'), dict(rules={'extra': {}}),
    dict(rules={'integrity': {'action': 'warn'}}), dict(rules={'integrity': {'grace_hours': 1}}),
    dict(rules={'epss': {'threshold': float('nan')}}), dict(rules={'critical': {'threshold': False}}),
    dict(rules={'scan_age': {'threshold': 0}}), dict(rules={'coverage': {'vex': True}}),
    dict(rules={'high': {'action': 'review'}}), dict(rules={'critical': {'poam': 'true'}}),
    dict(rules={'new_images': {'action': 'deny'}}), dict(rules={'kev': {'grace_hours': -1}}),
])
def test_validation(invalid):
    with pytest.raises(ValueError):
        policy.normalize_policy({'rules': {}, **invalid})
    for builtin in policy.BUILTINS.values():
        assert policy.normalize_policy(builtin) == builtin


def test_exact_rescan_replaces_risk_without_resetting_approval(local):
    original = approval(local.scan)
    changed = rescan(local, findings=[finding(), finding(), finding('High')])
    check = assess(local, original, now=NOW + timedelta(days=2), critical={}, high={})
    assert check['integrity']['passed'] and check['integrity']['actual'] == f'Scan #{changed.id}'
    assert check['critical']['actual'] == 1 and not check['critical']['passed']
    assert 'fixable only' in check['critical']['detail']
    assert check['high']['actual'] == 0
    rescan(local, days=2)
    assert assess(local, original, now=NOW + timedelta(days=2), critical={})['critical']['passed']
    assert original.source_execution_id == local.scan.id


@pytest.mark.parametrize('changes', [
    {'pin': OTHER}, {'complete': False}, {'skipped_images': ['other']},
    {'evidence_unavailable': [{'name': 'app'}]}, {'fixable_only': False}, {'days': 4}, {'scan_scope': 'image'},
])
def test_ineligible_rescan_cannot_hide_risk(local, changes):
    local.scan.raw_payload['findings'] = [finding()]
    local.db.flush()
    row = approval(local.scan)
    rescan(local, **changes)
    checks = assess(local, row, now=NOW + timedelta(days=2), critical={}, scan_age={'threshold': 2})
    assert checks['integrity']['actual'] == f'Scan #{local.scan.id}'
    assert checks['critical']['actual'] == 1
    assert not checks['scan_age']['passed']
    assert checks['scan_age']['deadline'] == (NOW + timedelta(days=2)).isoformat()


def test_tampered_snapshot_tag_or_payload_blocks_even_in_monitor_mode(local):
    original = approval(local.scan)
    original.snapshot['artifacts'][0]['reference'] = REPOSITORY + ':latest'
    original.snapshot_digest = digest(original.snapshot)
    assert not policy.identical_artifacts(original, original)
    assert not assess(local, original)['integrity']['passed']
    original = approval(local.scan)
    original.snapshot['extra'] = 'changed'
    assert not assess(local, original)['integrity']['passed']
    original = approval(local.scan)
    local.scan.raw_payload['findings'] = [finding()]
    local.db.flush()
    assert not assess(local, original)['integrity']['passed']


def test_live_intelligence_and_missing_coverage(local, monkeypatch):
    local.scan.raw_payload['findings'] = [dict(finding(), kev=False, epss=.1)]
    local.db.flush()
    rules = dict(kev={}, epss={'threshold': .5}, intel_age={'threshold': 10}, vex_age={}, sbom={})
    feed = dict(state='LOADED', metadata=dict(date=NOW.isoformat()))
    signals = dict(kev=True, epss=.9)
    monkeypatch.setattr(policy_data, 'review_intelligence_snapshot', lambda ids, when:
                        dict(kev=feed, epss=feed, findings={cve: signals for cve in ids}))
    checks = assess(local, **rules)
    assert checks['integrity']['passed'] and checks['intel_age']['passed']
    assert checks['kev']['actual'] == 1 and checks['epss']['actual'] == .9
    assert not any(checks[k]['passed'] for k in ('kev', 'epss', 'vex_age', 'sbom'))
    signals.update(kev=False, epss=.5)
    checks = assess(local, **rules)
    assert checks['kev']['passed'] and checks['epss']['passed']
    signals.clear()
    assert assess(local, **rules)['epss']['actual'] == 'Unknown'


def test_linked_poam_and_exception_must_be_live_and_enabled(local, monkeypatch):
    from app import main
    db, scan = local.db, local.scan
    scan.raw_payload['findings'] = [finding()]
    issue = Finding(service_id=local.service.id, cve=finding()['cve'], first_seen=NOW, episode_started=NOW,
                    last_seen=NOW, severity='Critical')
    db.add(issue)
    db.flush()
    db.add(FindingObservation(execution_id=scan.id, finding_id=issue.id, image=REPOSITORY, image_digest=PIN, evidence={}))
    end = NOW + timedelta(days=2)
    entry = PoamEntry(service_id=local.service.id, finding_id=issue.id, item_type='vulnerability', status='active',
                      approved_at=NOW, due_date=end, title='Plan', description='Repair', remediation='Patch',
                      created_by_id=1, approved_by_id=2)
    db.add(entry)
    db.flush()
    assert not assess(local, critical={'poam': True})['critical']['passed']
    db.add(WorkflowRequest(service_id=local.service.id, finding_id=issue.id, poam_id=entry.id, request_type='poam',
                           status='approved', requested_by_id=1, reviewed_by_id=2, reviewed_at=NOW, justification='Patch'))
    db.flush()
    cfg = dict(main.configuration_for_service(db, local.service), compliance_mode='raw', overdue_days='1',
               raw_due_rules='[]', approved_poams_compliant='false')
    monkeypatch.setattr(main, 'configuration_for_service', lambda db, service: cfg)
    assert assess(local, critical={'poam': True})['critical']['passed']
    assert not assess(local, critical={})['critical']['passed']
    overdue = NOW + timedelta(days=1, hours=1)
    assert not assess(local, now=overdue, compliance={'poam': True})['compliance']['passed']
    cfg['approved_poams_compliant'] = 'true'
    assert not assess(local, now=overdue, compliance={})['compliance']['passed']
    assert assess(local, now=overdue, compliance={'poam': True})['compliance']['passed']
    assert not assess(local, now=end, compliance={'poam': True})['compliance']['passed']
    assert not assess(local, now=end, critical={'poam': True})['critical']['passed']
    exception = ExceptionRecord(finding=issue, justification='Temporary', approved_by='Cyber',
                                starts_at=NOW, expires_at=end)
    db.add(exception)
    db.flush()
    assert assess(local, critical={'exception': True})['critical']['passed']
    exception.revoked_at = NOW
    db.flush()
    assert not assess(local, critical={'exception': True})['critical']['passed']


def test_configuration_deployment_and_sbom_are_bound_to_their_own_evidence(local):
    scan = local.scan
    scan.raw_payload.update(policy_findings=[dict(finding='C-1', target='app')],
                            sbom_components=[dict(image=REPOSITORY, image_digest=PIN, name='library')])
    scan.scanner_db_built_at = NOW - timedelta(days=2)
    local.db.add(DeploymentValidationRun(service_id=local.service.id, run_key='original',
        execution_id=scan.id, status='VERIFIED', completed_at=NOW))
    local.db.flush()
    row = approval(scan)
    rules = dict(configuration={}, deployment={}, db_age={'threshold': 1}, coverage={}, sbom={}, signature={})
    checks = assess(local, row, **rules)
    assert all(checks[k]['passed'] for k in ('integrity', 'deployment', 'coverage', 'sbom'))
    assert not any(checks[k]['passed'] for k in ('configuration', 'db_age', 'signature'))
    local.db.add(DeploymentValidationRun(service_id=local.service.id, run_key='later',
        execution_id=scan.id, status='COULD_NOT_VALIDATE', completed_at=NOW))
    local.db.flush()
    assert not assess(local, row, **rules)['deployment']['passed']


def test_service_change_checks_use_baseline_not_current_projection(local):
    def workload(name, privileged):
        return dict(kind='Pod', metadata={'name': name},
                    spec={'containers': [dict(name='service', securityContext={'privileged': privileged})]})

    def annotate(scan, name, privileged, package):
        image = scan.raw_payload['service_overview']['images'][0]['image']
        scan.raw_payload['service_overview']['rendered_resources'] = [workload(name, privileged)]
        scan.raw_payload['sbom_components'] = [dict(image=image, name=package)]
        return approval(scan)

    original = annotate(local.scan, 'pod', False, 'old')
    candidate = annotate(rescan(local, pin=OTHER, repository='different.example/new/app'), 'new-pod', True, 'new')
    rules = {key: {'action': 'review'} for key in policy.SERVICE_KEYS}
    checks = assess(local, candidate, now=NOW + timedelta(days=1), baseline=original, **rules)
    assert checks['integrity']['passed']
    assert all(not checks[key]['passed'] and checks[key]['actual'] == 1 for key in rules)
    assert policy.identical_artifacts(original, original)
    assert not policy.identical_artifacts(original, candidate)


def test_compliance_cannot_be_borrowed_from_a_newer_different_service_inventory(local):
    original = approval(local.scan)
    assert assess(local, original, compliance={})['compliance']['passed']
    rescan(local, pin=OTHER)
    checks = assess(local, original, now=NOW + timedelta(days=2), compliance={})
    assert checks['integrity']['passed'] and not checks['compliance']['passed']


def test_signed_receipt_requires_verified_immutable_subject_and_trusted_key(local):
    row = approval(local.scan)
    row.status = 'approved'
    row.publish_status = 'published'
    row.decided_at = NOW
    row.release_key = 'test'
    local.db.add(row)
    ref = REPOSITORY + '@' + PIN
    proof = dict(image=ref, generator='cosign', key_fingerprint='test-key', verified_at=NOW.isoformat())
    artifact = dict(kind='image', reference=ref, digest=PIN, source_reference=ref, source_digest=PIN,
        scan_identity_retained=True, verification_status='verified',
        signature=dict(signature_status='verified', signature=proof))
    row.publication = dict(status='published', approval_id=row.id, release_key='test',
        signature_status='verified', verification_status='verified', signing_fingerprint='test-key',
        manifest=dict(approval_id=row.id, snapshot_digest=row.snapshot_digest, artifacts=[artifact]),
        artifacts=[artifact])
    local.db.flush()
    assert assess(local, row, signature={})['signature']['passed']
    proof['key_fingerprint'] = 'different-key'
    assert not assess(local, row, signature={})['signature']['passed']


def test_vex_relief_requires_current_exact_non_conflicting_decision(local, monkeypatch):
    from app import container_intelligence
    local.scan.raw_payload['findings'] = [dict(finding(), evidence={'purl': 'pkg:pypi/example@1.0'})]
    expiry = NOW + timedelta(hours=3)
    cve = finding()['cve']
    statement = dict(accepted=True, identity_kind='exact_observed', status='not_affected', cve=cve, document_id=1)
    decision = dict(status='not_affected', statements=[statement], lookup_cves=[cve], valid_until=expiry.isoformat())

    def decisions(db, items, now):
        assert len(items) == 1 and items[0]['identity']['image_digest'] == PIN
        return [decision]

    monkeypatch.setattr(container_intelligence, 'evaluate_container_batch', decisions)
    assert assess(local, critical={'vex': True})['critical']['passed']
    assert not assess(local, critical={})['critical']['passed']
    assert not assess(local, now=expiry, critical={'vex': True})['critical']['passed']
    decision['reasons'] = ['conflict']
    assert not assess(local, critical={'vex': True})['critical']['passed']
    decision['reasons'] = []
    statement['identity_kind'] = 'different_product'
    assert not assess(local, critical={'vex': True})['critical']['passed']
