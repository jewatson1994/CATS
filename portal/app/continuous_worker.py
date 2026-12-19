"""Reassess standing decisions and admit eligible, newly assessed service versions."""
from copy import deepcopy
from datetime import timedelta
import logging
import secrets
from types import SimpleNamespace

from fastapi import HTTPException
from sqlalchemy import select

from . import continuous_approvals as controls, continuous_lease, continuous_policy, cyber_approvals as approvals
from .auth import AuthContext
from .continuous_approvals import Control
from .cyber_approvals import CyberApproval
from .imported_services import imported_service_predicate
from .models import Service, User, utcnow
from .operating_mode import is_replica
from .release_validity import utc
from .service_evidence import current_execution

logger = logging.getLogger(__name__)


def operator(db, identity, service_id, *permissions):
    user = db.get(User, identity) if identity else None
    if not user or not user.enabled:
        return None
    auth = AuthContext(user=user, session=SimpleNamespace(csrf_token=secrets.token_urlsafe(32)))
    return auth if all(auth.has(p, service_id) for p in ('service.view', *permissions)) else None


def candidate_policy(spec):
    # Change controls compare the next version against Cyber's original baseline.
    # Each admitted release is subsequently enforced against its own exact inventory.
    child = deepcopy(spec)
    child['scope'] = 'release'
    for key in continuous_policy.SERVICE_KEYS:
        child['rules'][key]['action'] = 'off'
    return child


def consider(db, original, item, candidate, reviewer, now):
    def review(reason):
        item.last_error = f'#{candidate.id} needs Cyber review'
        controls.record(db, item, 'review_required', f'Request #{candidate.id} · ' + reason, now=now)
        return False

    if (item.standing_service_id != original.service_id or item.parent_id or item.hold
            or item.policy['scope'] != 'service' or original.revoked_at or original.status != 'approved'
            or original.publish_status != 'published' or original.snapshot_digest != approvals.digest(original.snapshot)
            or candidate.service_id != original.service_id or candidate.status != 'pending'
            or candidate.source_execution_id == original.source_execution_id
            or not controls.service_eligible(candidate) or candidate.snapshot.get('renews_approval_id')
            or candidate.snapshot.get('additional_destination') or candidate.remediation_id
            or candidate.destination_id != original.destination_id
            or candidate.snapshot.get('destination') != original.snapshot.get('destination')
            or candidate.snapshot.get('signing_fingerprint') != original.snapshot.get('signing_fingerprint')):
        return review('Release type, destination or signer requires explicit approval.')
    if not candidate.snapshot.get('version') or candidate.snapshot['version'] == original.snapshot.get('version'):
        return review('A distinct service version is required.')
    service = db.get(Service, original.service_id)
    execution = current_execution(db, service)
    group_id = original.snapshot['approval_validity']['owning_group_id']
    if (not execution or not execution.complete or execution.scan_scope != 'service'
            or execution.id != candidate.source_execution_id or utc(execution.scanned_at) <= utc(original.decided_at)
            or utc(execution.scanned_at) > now or execution.service_version_id != service.current_version_id
            or candidate.snapshot.get('source_version_id') != service.current_version_id
            or service.lifecycle_status != 'active' or [g.id for g in service.groups] != [group_id]):
        return review('Service assessment or ownership changed.')
    results = controls.check(db, candidate, item.policy, now, baseline=original)
    failures = [c for c in results if c['state'] not in ('pass', 'warn', 'grace')]
    if failures:
        return review(', '.join(continuous_policy.RULES[c['key']] for c in failures))
    spec = candidate_policy(item.policy)
    if spec.get('rescan_days') and not controls.can_scan(db, candidate, reviewer):
        return review('Rescan requires an authorized operator and pinned images.')
    warnings = [continuous_policy.RULES[c['key']] for c in results if c['state'] == 'warn']
    reason = f'Automatic approval under #{original.id}, policy version {item.version}.'
    if warnings:
        reason += ' Warnings · ' + ', '.join(warnings)
    controls.record(db, item, 'admitted', f'Request #{candidate.id} · ' + reason, now=now)
    approvals.decide_snapshot(db, reviewer, candidate.id,
                              dict(decision='approved', rationale=reason, continuous=spec), parent=original.id)
    return True


def future_version(db, row, item, now):
    if (not item.standing_service_id or item.hold or row.publish_status != 'published'
            or any(c['state'] in ('manual', 'review') or (c['key'] == 'integrity' and not c['passed'])
                   for c in item.conditions)):
        return
    service = db.get(Service, row.service_id)
    if not service.current_version_id or service.current_version_id == row.snapshot.get('source_version_id'):
        return
    execution = current_execution(db, service, defer_payload=True)
    if (not execution or execution.id <= (item.last_execution or 0) or not execution.complete
            or execution.scan_scope != 'service' or not utc(row.decided_at) < utc(execution.scanned_at) <= now):
        return
    reviewer = operator(db, item.actor_id, service.id, 'approval.decide')
    if not reviewer:
        item.last_error = 'The standing Cyber reviewer no longer has access'
        return
    # A human decision or an earlier submission must never be bypassed by a new scan.
    existing = db.scalars(select(CyberApproval).where(
        CyberApproval.service_id == service.id, CyberApproval.variant == 'current_service',
        CyberApproval.snapshot['source_version_id'].as_integer() == service.current_version_id
    ).order_by(CyberApproval.id.desc())).all()
    if existing:
        candidate = existing[0]
        if (len(existing) != 1 or candidate.status != 'pending' or candidate.source_execution_id != execution.id
                or utc(candidate.requested_at) <= utc(row.decided_at)):
            item.last_execution = execution.id
            return
    else:
        requester = operator(db, row.requested_by_id, row.service_id, 'approval.request', 'service.export')
        if not requester:
            item.last_error = 'An authorized operator must submit the new version'
            return
        try:
            candidate = approvals.submit_snapshot(db, requester, dict(
                service_key=service.service_key, variant='current_service', destination_id=row.destination_id,
                rationale=f'New service assessment under standing Cyber approval #{row.id}'),
                expected_execution=execution.id)
        except HTTPException:
            item.last_error = 'New version needs complete evidence and an eligible destination'
            return
    item.last_execution = execution.id
    consider(db, row, item, candidate, reviewer, now)


def maintenance(db, clock=None, limit=100):
    if is_replica():
        return
    now = utc(clock or utcnow())
    due = list(db.scalars(select(Control.approval_id).where(
        Control.due <= now, Control.status != 'revoked', ~imported_service_predicate(Control.service_id)
    ).order_by(Control.due, Control.approval_id).limit(limit)))
    for identity in due:
        stage = 'reassessment'
        try:
            item = db.scalar(select(Control).where(Control.approval_id == identity, Control.due <= now)
                             .with_for_update(skip_locked=True).execution_options(populate_existing=True))
            if not item:
                db.rollback()
                continue
            row = db.get(CyberApproval, identity, populate_existing=True)
            if not row or row.revoked_at:
                item.status, item.lease, item.standing_service_id = 'revoked', None, None
                db.commit()
                continue
            previous_error, item.last_error = item.last_error, ''
            controls.refresh(db, row, item, now, periodic=True)
            # Persist observed failures and first-breach deadlines even when
            # signing or a later candidate fails. Never partially admit a child.
            for stage, task in (('authorization renewal', continuous_lease.renew),
                                ('future release assessment', future_version)):
                try:
                    with db.begin_nested():
                        task(db, row, item, now)
                except Exception:
                    logger.exception('Continuous approval %s failed during %s', identity, stage)
                    item.last_error = f'Check {stage}. Retrying in one minute.'
                    if item.last_error != previous_error:
                        controls.record(db, item, 'failed', item.last_error, now=now)
                    break
            db.commit()
        except Exception:
            db.rollback()
            logger.exception('Continuous approval %s failed during %s', identity, stage)
            item = controls.locked(db, identity)
            if item and item.status != 'revoked':
                message = f'Check {stage}. Retrying in one minute.'
                if item.last_error != message:
                    controls.record(db, item, 'failed', message, now=now)
                item.last_error, item.due = message, now + timedelta(minutes=1)
                if stage == 'reassessment':
                    item.status, item.lease = 'suspended', None
            db.commit()
