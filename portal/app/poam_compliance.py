"""Time-bound compliance treatment for individually reviewed POA&M items."""
from sqlalchemy import String, and_, cast, false, func, or_, select

from .models import Finding, PolicyFinding, PoamEntry, Service, ServiceVersion, WorkflowRequest
from .sql_sets import member_of

SETTING = "approved_poams_compliant"
_CURRENT_VERSION = object()


def service_policy_enabled():
    """Select the effective local POA&M switch alongside a Service row.

    Exports need only this setting. Loading the entire configuration would
    materialize all of an imported service's finding decisions.
    """
    from .imported_services import imported_service_predicate
    from .models import PortalSetting, ServiceGroup
    from .operating_mode import is_replica

    if is_replica():
        return false()
    # As in configuration_for_service, legacy multiple owners inherit global.
    owner = (select(func.min(ServiceGroup.group_id)).where(ServiceGroup.service_id == Service.id)
             .having(func.count() == 1).correlate(Service).scalar_subquery())
    scoped_key = "group:" + cast(PortalSetting.group_id, String) + ":" + SETTING
    policy = (select(PortalSetting.value).where(or_(
        and_(PortalSetting.group_id.is_(None), PortalSetting.key == SETTING),
        and_(PortalSetting.group_id == owner, or_(PortalSetting.key == scoped_key, PortalSetting.key == SETTING)),
    )).order_by(PortalSetting.group_id.is_(None)).limit(1).correlate(Service).scalar_subquery())
    return and_(~imported_service_predicate(Service.id), func.coalesce(policy, "false") == "true")


def _current_version():
    return (select(func.coalesce(ServiceVersion.version, Service.manual_version))
            .select_from(Service).outerjoin(ServiceVersion, and_(
                ServiceVersion.id == Service.current_version_id, ServiceVersion.service_id == Service.id))
            .where(Service.id == PoamEntry.service_id).correlate(PoamEntry).scalar_subquery())


def _approved(model, now, version=_CURRENT_VERSION):
    """Require the current POA&M decision made via the scoped poam.review workflow.

    A linked id alone is insufficient. A CVE can recur under the same id, and
    the vulnerability and configuration id spaces overlap. A pending update
    cannot grant relief or extend the existing approved due date.
    """
    p, w = PoamEntry, WorkflowRequest
    if version is _CURRENT_VERSION:
        version = _current_version()
    if model is PolicyFinding:
        linked = and_(p.item_type == "configuration", p.policy_finding_id == model.id,
                      p.finding_id.is_(None), w.policy_finding_id == model.id, w.finding_id.is_(None))
    else:
        linked = and_(p.item_type == "vulnerability", p.finding_id == model.id,
                      p.policy_finding_id.is_(None), w.finding_id == model.id, w.policy_finding_id.is_(None))
    return and_(linked, model.active.is_(True), model.service_id == p.service_id,
                p.status == "active", p.due_date > now, p.approved_at <= now,
                p.approved_at >= model.episode_started,
                or_(p.service_version.is_(None), p.service_version == version),
                w.poam_id == p.id, w.service_id == p.service_id,
                w.request_type.in_(("poam", "poam_update", "poam_reopen")),
                w.status == "approved", w.reviewed_by_id == p.approved_by_id,
                w.reviewed_at == p.approved_at, w.reviewed_by_id != w.requested_by_id)


def approved_poams(db, service_id, now, *, version=_CURRENT_VERSION):
    """Return current vulnerability and configuration approvals by finding id.

    Omit version for service posture. Explicit None means an unversioned scan.
    Callers supply the effective policy. When several plans cover the same
    item, use the one with the longest remaining coverage, then the latest id.
    """
    def entries(model, key):
        query = (select(PoamEntry).join(model, model.id == key)
                 .join(WorkflowRequest, WorkflowRequest.poam_id == PoamEntry.id)
                 .where(PoamEntry.service_id == service_id, _approved(model, now, version))
                 .order_by(PoamEntry.due_date, PoamEntry.id).execution_options(populate_existing=True))
        return {getattr(entry, key.key): entry for entry in db.scalars(query)}
    return entries(Finding, PoamEntry.finding_id), entries(PolicyFinding, PoamEntry.policy_finding_id)


def for_service(db, service_id, configuration, now):
    if db is None or configuration.get(SETTING) != "true" or "_replica_execution_id" in configuration:
        return {}, {}
    return approved_poams(db, service_id, now)


def covered(model, configurations, now):
    """SQL predicate for live and classified readers. Never cache approval as a rule."""
    services = [sid for sid, cfg in configurations.items()
                if cfg.get(SETTING) == "true" and "_replica_execution_id" not in cfg]
    if not services:
        return false()
    source = PolicyFinding if model is PolicyFinding else Finding
    key = model.id if model is source else model.finding_id
    covered_ids = (select(source.id)
                   .join(PoamEntry, PoamEntry.service_id == source.service_id)
                   .join(WorkflowRequest, WorkflowRequest.poam_id == PoamEntry.id)
                   .where(member_of(source.service_id, services, numeric=True), _approved(source, now))
                   .correlate(None))
    return key.in_(covered_ids)
