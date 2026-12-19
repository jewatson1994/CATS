"""Versioned continuous Cyber decisions and per-condition enforcement."""
from datetime import datetime, timedelta
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, select
from sqlalchemy.orm import Mapped, mapped_column, Session

from . import cyber_approvals as approvals
from .auth import AuthContext, require_user
from .database import Base, get_db
from .models import Service, utcnow
from .release_validity import utc
from .service_oci import _csrf

router = APIRouter()


class Control(Base):
    __tablename__ = 'continuous_approvals'
    approval_id: Mapped[int] = mapped_column(ForeignKey('cyber_approvals.id'), primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey('services.id'), index=True)
    standing_service_id: Mapped[int | None] = mapped_column(ForeignKey('services.id'), unique=True)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey('cyber_approvals.id'))
    actor_id: Mapped[int] = mapped_column(ForeignKey('users.id'))
    policy: Mapped[dict] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(default=1)
    hold: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(24), index=True)
    conditions: Mapped[list] = mapped_column(JSON, default=list)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    lease: Mapped[dict | None] = mapped_column(JSON)
    last_error: Mapped[str] = mapped_column(String(250), default='')
    last_execution: Mapped[int | None] = mapped_column(Integer)
    # Optimistic concurrency also protects SQLite, where FOR UPDATE is ignored.
    serial: Mapped[int] = mapped_column(default=1)
    __mapper_args__ = {'version_id_col': serial}


class Evaluation(Base):
    __tablename__ = 'continuous_evaluations'
    id: Mapped[int] = mapped_column(primary_key=True)
    approval_id: Mapped[int] = mapped_column(ForeignKey('cyber_approvals.id'), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(200))
    event: Mapped[str] = mapped_column(String(50))
    version: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(Text)
    policy: Mapped[dict | None] = mapped_column(JSON)
    conditions: Mapped[list] = mapped_column(JSON)


class Template(Base):
    __tablename__ = 'continuous_templates'
    service_id: Mapped[int] = mapped_column(ForeignKey('services.id'), primary_key=True)
    name: Mapped[str] = mapped_column(String(60), primary_key=True)
    policy: Mapped[dict] = mapped_column(JSON)


def record(db, control, event, reason, actor=None, *, include_policy=False, now=None):
    db.add(Evaluation(approval_id=control.approval_id, at=now or utcnow(),
                      actor=actor.user.username if actor else 'CATS', event=event,
                      version=control.version, reason=reason,
                      policy=control.policy if include_policy else None, conditions=control.conditions))
    if actor or include_policy:
        approvals.record_audit(db, actor, 'continuous.' + event, 'cyber_approval', control.approval_id,
                               version=control.version, reason=reason, status=control.status)


def transition(rules, checks, prior, clock, *, clear=()):
    """The first breach owns its deadline. Rechecks/restarts never grant a fresh grace period."""
    previous = {c['key']: c for c in prior}
    conditions = []
    for check in checks:
        key = check['key']
        rule = rules[key]
        if rule['action'] == 'off':
            continue
        old = previous.get(key, {})
        action = rule['action']
        manual = old.get('state') in ('manual', 'review') and key not in clear
        failed = check['passed'] is not True
        since = until = None
        state = 'pass'
        if failed:
            first = old.get('since') if old.get('passed') is False else None
            first = first or check.get('deadline') or clock.isoformat()
            start = min(clock, utc(datetime.fromisoformat(first)))
            since = start.isoformat()
            if action == 'warn':
                state = 'warn'
            elif action == 'review' or check.get('review'):
                state = 'review'
            else:
                deadline = start + timedelta(hours=rule.get('grace_hours', 0))
                if old.get('grace_until'):
                    deadline = min(deadline, utc(datetime.fromisoformat(old['grace_until'])))
                if clock < deadline and old.get('state') != 'deny':
                    until, state = deadline.isoformat(), 'grace'
                else:
                    state = 'manual' if rule.get('recovery') == 'manual' else 'deny'
        if manual and state != 'review':
            state = 'manual'
            since = old.get('since')
        conditions.append({**check, 'action': action, 'recovery': rule.get('recovery', 'automatic'),
                           'state': state, 'since': since, 'grace_until': until})
    enabled = {k for k, v in rules.items() if v['action'] != 'off'}
    if {c['key'] for c in conditions} != enabled or len(conditions) != len(enabled):
        raise ValueError('The policy evaluation is incomplete')
    return conditions


def status_of(conditions, hold=False, revoked=False):
    states = {c['state'] for c in conditions}
    if revoked:
        return 'revoked'
    if hold or 'deny' in states or any(c['state'] == 'manual' and not c['passed'] for c in conditions):
        return 'suspended'
    if states & {'manual', 'review'}:
        return 'review_required'
    if 'grace' in states:
        return 'grace'
    return 'warning' if 'warn' in states else 'active'


def blocked(status):
    return status not in ('active', 'warning', 'grace')


def locked(db, identity):
    db.flush()
    return db.scalar(select(Control).where(Control.approval_id == identity)
                     .with_for_update().execution_options(populate_existing=True))


def check(db, row, spec, clock, prior=(), *, baseline=None, clear=()):
    from . import continuous_policy as policy
    if approvals.digest(row.snapshot) != row.snapshot_digest or row.revoked_at:
        raise ValueError('The original decision is revoked or its evidence has changed')
    if row.status == 'approved':
        group = row.snapshot.get('approval_validity', {}).get('owning_group_id')
        service = db.get(Service, row.service_id)
        if not service or service.lifecycle_status != 'active' or [g.id for g in service.groups] != [group]:
            raise ValueError('Service is inactive or its ownership changed')
    raw = policy.evaluate(db, row, spec, clock, baseline=baseline)
    return transition(spec['rules'], raw, prior, clock, clear=clear)


def refresh(db, row, control, clock, *, clear=(), periodic=False):
    if control.service_id != row.service_id or row.status != 'approved':
        raise ValueError('Continuous approval identity mismatch')
    if row.revoked_at:
        control.status = 'revoked'
        return
    conditions = check(db, row, control.policy, clock, control.conditions, clear=clear)
    status = status_of(conditions, control.hold)
    changed = conditions != control.conditions or status != control.status
    if changed or periodic:
        previous = control.status
        control.conditions, control.status, control.checked_at = conditions, status, clock
        control.due = min([clock + timedelta(minutes=1)] + [
            datetime.fromisoformat(c['grace_until']) for c in conditions if c.get('grace_until')])
        # Policy checks always precede use. Keep an unexpired signature during
        # automatic suspension so a compliant pull can recover immediately.
        if control.hold:
            control.lease = None
        if changed:
            record(db, control, 'evaluation', f'{previous} → {status}', now=clock)
    return status


def permitted(db, row, clock=None):
    """Re-evaluate before each use. Never fall back to time-based access on missing controls."""
    if 'continuous_approval' not in row.snapshot:
        return True
    control = locked(db, row.id)
    if not control or row.revoked_at or control.hold:
        return False
    try:
        status = refresh(db, row, control, utc(clock or utcnow()))
        return not blocked(status)
    except (ValueError, TypeError, KeyError, OSError):
        return False


def require_authority(db, row, clock=None):
    if not permitted(db, row, clock):
        raise ValueError('Continuous approval is suspended or requires Cyber review')
    try:
        approvals.release_validity.require_current(row, clock)
    except ValueError:
        if 'continuous_approval' not in row.snapshot:
            raise
        from .continuous_lease import valid
        if not valid(row, db.get(Control, row.id), utc(clock or utcnow())):
            raise


def can_scan(db, row, auth):
    from .oci_lifecycle import scan_references
    service = db.get(Service, row.service_id)
    if (not service_eligible(row) or not service or service.lifecycle_status != 'active'
            or row.snapshot.get('service_id') != row.service_id
            or row.snapshot.get('service_key') != service.service_key
            or not service.current_version or service.current_version_id != row.snapshot.get('source_version_id')
            or service.current_version.version != row.snapshot.get('version')):
        return False
    if not all(auth.has(p, row.service_id) for p in
               ('service.view', 'service.export', 'service.edit', 'scan.ingest', 'approval.request')):
        return False
    try:
        scan_references(row)
        return True
    except HTTPException:
        return False


def schedule(db, row, auth, days, *, immediate=False):
    from .oci_lifecycle import OCIReassessmentSchedule, scan_references
    item = db.get(OCIReassessmentSchedule, row.id)
    if not days and not immediate:
        if item:
            item.enabled = False
        return
    scan_references(row)
    if not can_scan(db, row, auth):
        raise HTTPException(403, 'Scheduling requires service edit/export, scan ingest and approval request access')
    if not item:
        item = OCIReassessmentSchedule(approval_id=row.id)
        db.add(item)
    item.actor_id, item.enabled, item.interval_days = auth.user.id, True, days or 1
    if immediate or not item.next_run:
        item.next_run = utcnow()
    else:
        item.next_run = min(utc(item.next_run), utcnow() + timedelta(days=days))


def normalize(raw):
    from . import continuous_policy as policy
    try:
        return policy.normalize_policy(raw)
    except (TypeError, ValueError, KeyError) as exc:
        raise HTTPException(422, str(exc)) from None


def service_eligible(row):
    return (row.variant == 'current_service' and row.snapshot.get('evidence_scope') == 'current-service-scan'
            and not any(row.snapshot.get(k) for k in ('distribution', 'runtime_evidence', 'release_revision',
                                                      'amendment_proposal_id', 'additional_destination')))


def claim_service(db, row, item):
    if item.policy['scope'] != 'service':
        item.standing_service_id = None
        return
    db.scalar(select(Service.id).where(Service.id == row.service_id).with_for_update())
    existing = db.scalar(select(Control.approval_id).where(Control.standing_service_id == row.service_id))
    if existing and existing != row.id:
        raise HTTPException(409, f'Approval #{existing} already covers future versions. Change its scope or revoke it first.')
    item.standing_service_id = row.service_id


def prepare(db, row, auth, spec, clock, parent=None):
    if not auth.user.id:
        raise HTTPException(403, 'A Cyber reviewer account is required')
    if spec['scope'] == 'service' and (not service_eligible(row) or parent):
        raise HTTPException(422, 'Service approval requires a standard current-service release')
    try:
        results = check(db, row, spec, clock)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if blocked(status_of(results)):
        raise HTTPException(409, 'The policy would block approval. Test the policy and resolve the failing conditions.')
    if spec.get('rescan_days') and not can_scan(db, row, auth):
        raise HTTPException(422, 'Automatic rescans require pinned registry images and an authorized scan operator')
    return Control(approval_id=row.id, service_id=row.service_id, actor_id=auth.user.id, policy=spec,
                   parent_id=parent, version=1, checked_at=clock, due=clock, hold=False,
                   conditions=results, status=status_of(results), last_execution=row.source_execution_id)


def install(db, row, auth, control):
    claim_service(db, row, control)
    db.add(control)
    schedule(db, row, auth, control.policy.get('rescan_days'))
    record(db, control, 'automatic_approval' if control.parent_id else 'approved',
           row.decision_rationale, None if control.parent_id else auth, include_policy=True)
    db.flush()


def revoke_control(db, row, auth):
    control = locked(db, row.id)
    if control:
        control.status, control.lease = 'revoked', None
        control.standing_service_id = None
        control.version += 1
        schedule(db, row, auth, None)
        record(db, control, 'revoked', row.revocation_reason, auth)


def notifications(db, auth):
    query = (select(Control, Service.name).join(Service, Service.id == Control.service_id)
             .where(Control.status != 'revoked',
                    (Control.status != 'active') | (Control.last_error != ''))
             .order_by(Control.checked_at.desc()))
    allowed = auth.accessible_service_ids('service.view')
    if allowed is not None:
        query = query.where(Control.service_id.in_(allowed))
    return [dict(label='Continuous approval · ' + (item.last_error or item.status.replace('_', ' ')),
                 service=name, href=f'/approved-releases?id={item.approval_id}')
            for item, name in db.execute(query.limit(8))]


def describe(db, row, auth, *, detail=True):
    from .oci_lifecycle import OCIReassessmentSchedule
    item = db.get(Control, row.id)
    if not item:
        return dict(status='suspended', blocked=True, conditions=[], can_manage=False,
                    scope='release', policy=row.snapshot['continuous_approval']['policy'],
                    last_error='Continuous approval record missing')
    scheduled = db.get(OCIReassessmentSchedule, row.id)
    status = 'revoked' if row.revoked_at else item.status
    expires = None
    if item.lease and not blocked(status):
        from .continuous_lease import valid
        if valid(row, item, utcnow()):
            expires = item.lease['expires_at']
    if not expires and not blocked(status) and approvals.release_validity.summary(row)['validity_status'] not in ('valid', 'expiring_soon'):
        status = 'suspended'
    result = dict(scope=item.policy['scope'], policy=item.policy, conditions=item.conditions,
                  status=status, hold=item.hold, blocked=blocked(status), version=item.version,
                  checked_at=utc(item.checked_at).isoformat(), parent_id=item.parent_id,
                  lease_expires_at=expires, last_error=item.last_error,
                  next_scan=utc(scheduled.next_run).isoformat() if scheduled and scheduled.enabled else None,
                  can_manage=not row.revoked_at and approvals.can_review_release(auth, row),
                  can_rescan=not row.revoked_at and can_scan(db, row, auth))
    if detail:
        from .continuous_policy import RULES
        result['rules'] = RULES
        result['history'] = [dict(at=utc(event.at).isoformat(), actor=event.actor, event=event.event,
                                 reason=event.reason, version=event.version, conditions=event.conditions,
                                 policy=event.policy) for event in db.scalars(
                                     select(Evaluation).where(Evaluation.approval_id == row.id)
                                     .order_by(Evaluation.id.desc()).limit(100))]
    return result


def template_permission(db, service_id, auth):
    if type(service_id) is not int or not db.get(Service, service_id) or not auth.has('service.view', service_id):
        raise HTTPException(404, 'Service not found')
    approvals._permission(auth, 'approval.decide', service_id)


@router.get('/api/continuous-approvals/templates')
def templates(service_id: int, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    from . import continuous_policy as policy
    template_permission(db, service_id, auth)
    custom = db.scalars(select(Template).where(Template.service_id == service_id))
    return {'templates': {**policy.BUILTINS, **{t.name: t.policy for t in custom}}, 'rules': policy.RULES}


@router.post('/api/continuous-approvals/templates')
async def save_template(request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    from . import continuous_policy as policy
    _csrf(request, auth)
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(422, 'Expected a template')
    identity = data.get('service_id')
    template_permission(db, identity, auth)
    name = data.get('name')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}', name.strip()):
        raise HTTPException(422, 'Use a template name of 1–60 letters, digits, spaces, periods, hyphens or underscores')
    name = name.strip()
    if name.lower() in {k.lower() for k in policy.BUILTINS} or db.get(Template, (identity, name)):
        raise HTTPException(409, 'Choose a new template name')
    from sqlalchemy.exc import IntegrityError
    db.add(Template(service_id=identity, name=name, policy=normalize(data.get('policy'))))
    approvals.record_audit(db, auth, 'continuous.template', 'service', identity, template=name)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, 'Choose a new template name') from None
    return templates(identity, db, auth)


@router.post('/api/cyber-approvals/{identity}/continuous/{action}')
async def manage(identity: int, action: str, request: Request, db: Session = Depends(get_db),
                 auth: AuthContext = Depends(require_user)):
    _csrf(request, auth)
    row = approvals._record(db, auth, identity)
    approvals._require_reviewer(auth, row)
    if row.revoked_at or row.status not in ('approved', 'pending') or approvals.is_imported_service(db, row.service_id):
        raise HTTPException(409, 'This decision is not eligible for continuous approval')
    data = await request.json()
    if not isinstance(data, dict) or action not in ('preview', 'suspend', 'update', 'reinstate', 'evaluate', 'rescan'):
        raise HTTPException(422, 'Unknown continuous approval action')
    clock = utcnow()
    item = locked(db, row.id)
    if action == 'preview':
        spec = normalize(data.get('policy'))
        if spec['scope'] == 'service' and (not service_eligible(row) or item and item.parent_id):
            raise HTTPException(422, 'Service approval requires a standard current-service release')
        if spec.get('rescan_days') and not can_scan(db, row, auth):
            raise HTTPException(422, 'Automatic rescans require pinned registry images and an authorized scan operator')
        try:
            results = check(db, row, spec, clock, item.conditions if item else ())
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        status = status_of(results, item.hold if item else False)
        return dict(conditions=results, status=status, blocked=blocked(status), checked_at=clock.isoformat(),
                    version=item.version if item else 0, policy=spec, scope=spec['scope'])
    if not item or row.status != 'approved' or 'continuous_approval' not in row.snapshot:
        raise HTTPException(409, 'A continuous Cyber decision is required')
    if type(data.get('version')) is not int or item.version != data['version']:
        raise HTTPException(409, 'Approval changed. Reload before making a decision.')
    reason = data.get('reason', '')
    if not isinstance(reason, str) or len(reason) > 2000 or (
            action in ('update', 'suspend', 'reinstate') and len(reason.strip()) < 3):
        raise HTTPException(422, 'Supply a reason between 3 and 2000 characters')
    clear = []
    if action == 'update':
        spec = normalize(data.get('policy'))
        if spec['scope'] == 'service' and (not service_eligible(row) or item.parent_id):
            raise HTTPException(422, 'Service approval requires a standard current-service release')
        if spec.get('rescan_days') != item.policy.get('rescan_days') or can_scan(db, row, auth):
            schedule(db, row, auth, spec.get('rescan_days'))
        item.policy, item.actor_id, item.lease = spec, auth.user.id, None
        claim_service(db, row, item)
        item.due = clock
    elif action == 'suspend':
        item.hold = True
    elif action == 'reinstate':
        clear = data.get('keys')
        if clear is None:
            clear = [c['key'] for c in item.conditions if c['state'] in ('manual', 'review')]
            item.hold = False
        if not isinstance(clear, list) or not all(isinstance(k, str) and k in item.policy['rules'] for k in clear):
            raise HTTPException(422, 'Select recognized conditions')
    elif action == 'rescan':
        schedule(db, row, auth, item.policy.get('rescan_days'), immediate=True)
    if action in ('update', 'suspend', 'reinstate'):
        item.version += 1
        item.lease = None
    try:
        refresh(db, row, item, clock, clear=clear, periodic=True)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    if action == 'reinstate' and any(c['key'] in clear and not c['passed'] for c in item.conditions):
        raise HTTPException(409, 'Resolve the selected violations before reinstatement')
    if action in ('reinstate', 'update'):
        item.due = clock
    record(db, item, action, reason.strip(), auth, include_policy=action == 'update')
    from sqlalchemy.orm.exc import StaleDataError
    try:
        db.commit()
    except StaleDataError:
        db.rollback()
        raise HTTPException(409, 'Approval changed. Reload before making a decision.') from None
    return describe(db, row, auth)
