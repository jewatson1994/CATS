"""Live registry requests must observe the current Cyber workflow, even on a cache hit."""
from datetime import timedelta

import pytest

from app import continuous_approvals as controls, continuous_policy, cyber_approvals as approvals
from app.execution_summaries import payload_digest
from app.models import (Execution, Finding, FindingObservation, Group, PoamEntry, Service, User,
                        WorkflowRequest, utcnow)
from app.release_validity import utc
from test_oci_approval_authority import _reads
from test_oci_proxy import project, registry
from test_oci_compliance import finding, payload


@pytest.mark.parametrize('recovery', ['automatic', 'manual'])
def test_approved_poam_can_restore_live_pulls_until_its_due_date(project, recovery):
    exercise_poam_recovery(project, recovery)


def exercise_poam_recovery(s, recovery):
    path = f'/v2/{s.routes[s.published]}/'
    identity = s.approvals[s.published]
    with s.sessions() as db:
        row = db.get(approvals.CyberApproval, identity)
        service = db.get(Service, row.service_id)
        owner = User(username='maintainer', display_name='Maintainer')
        cyber = User(username='approver', display_name='Cyber')
        service.groups.append(Group(name='Team'))
        db.add_all([owner, cyber])
        db.flush()
        source = db.get(Execution, row.source_execution_id)
        scan_date = utc(source.scanned_at)
        reference = row.snapshot['artifacts'][0]['reference']
        clean = payload(when=scan_date, pin=s.image)
        clean['service_overview']['images'][0]['image'] = reference
        source.raw_payload, source.payload_digest = clean, payload_digest(clean)
        policy = continuous_policy.normalize_policy({'rules': {'critical': {
            'action': 'deny', 'poam': True, 'recovery': recovery}}})
        row.variant = 'current_service'
        row.snapshot = dict(row.snapshot, source_payload_digest=source.payload_digest,
            approval_validity=dict(row.snapshot['approval_validity'], owning_group_id=service.groups[0].id),
            continuous_approval=dict(policy=policy, version=1, parent_id=None))
        row.snapshot_digest = approvals.digest(row.snapshot)
        row.publication = dict(row.publication, manifest=dict(row.publication['manifest'], snapshot_digest=row.snapshot_digest))
        db.add(controls.Control(approval_id=row.id, actor_id=cyber.id, service_id=row.service_id, policy=policy,
                                checked_at=utcnow(), due=utcnow(), status='active', conditions=[]))
        db.commit()
        owner_id, cyber_id, sid = owner.id, cyber.id, service.id
    _reads(s, path)
    with s.sessions() as db:
        now = utcnow()
        problem = finding(repository=reference.split('@')[0], pin=s.image)
        raw = payload(when=now, pin=s.image, findings=[problem])
        raw['service_overview']['images'][0]['image'] = reference
        scan = Execution(service_id=sid, execution_key='rescan', scanned_at=now, complete=True,
                         scan_scope='service', raw_payload=raw, payload_digest=payload_digest(raw))
        item = Finding(service_id=sid, cve=problem['cve'], severity='Critical',
                       first_seen=now, episode_started=now, last_seen=now)
        db.add_all([scan, item])
        db.flush()
        db.add(FindingObservation(finding_id=item.id, execution_id=scan.id, image=reference,
                                  image_digest=s.image, evidence={}))
        plan = PoamEntry(service_id=sid, item_type='vulnerability', finding_id=item.id, title='Patch',
                         description='Update', remediation='Redeploy', status='active', created_by_id=owner_id,
                         approved_by_id=cyber_id, approved_at=now, due_date=now + timedelta(days=2))
        db.add(plan)
        db.commit()
        plan_id, finding_id = plan.id, item.id
    _reads(s, path, 403)
    with s.sessions() as db:
        assert db.get(controls.Control, identity).status == 'suspended'
        db.add(WorkflowRequest(request_type='poam', service_id=sid, finding_id=finding_id,
                               poam_id=plan_id, requested_by_id=owner_id, reviewed_by_id=cyber_id,
                               reviewed_at=now, status='approved', justification='Approved remediation plan'))
        db.commit()
    if recovery == 'manual':
        _reads(s, path, 403)
        with s.sessions() as db:
            control = db.get(controls.Control, identity)
            assert control.status == 'review_required'
            controls.refresh(db, db.get(approvals.CyberApproval, identity), control, utcnow(), clear=['critical'])
            db.commit()
    _reads(s, path)
    with s.sessions() as db:
        db.get(PoamEntry, plan_id).due_date = utcnow()
        db.commit()
    _reads(s, path, 403)
