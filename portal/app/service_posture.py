"""Service Posture read model: bounded portfolio reads with exact semantics.

Services and Cybersecurity used to recompute every accessible service's
active findings (with KEV/EPSS, exception, overdue and evidence rules) on
every request, so their cost grew with portfolio x finding population. This
module stores, per service, the *outputs of those same functions* and serves
them while they are provably current. Parity holds by construction: a row is
only ever produced by the original computation, restricted to that service.

Services and Cybersecurity rows are built independently (each page pays
only for its own computation). A stored row is current only if all hold:
  * its built generation equals ``data_generation`` - every posture-relevant write
    (findings, observations, exceptions, policy findings, executions and
    their summaries, POA&Ms, archive events, validation runs, watchlist
    matches, service fields and group membership) bumps the service's data
    generation in the same flush, so the bump commits atomically with it;
  * the KEV/EPSS catalog content token is unchanged;
  * the service's resolved configuration digest (per page) is unchanged;
  * the portfolio posture epoch is unchanged (replaced by bulk deletes);
  * ``now < *_valid_until`` - the next time boundary at which any count can
    change by time alone (overdue/warning thresholds, exception start or
    expiry, POA&M due dates, oldest-finding age in days);
  * the algorithm version matches.

When background jobs are running, readers queue stale or missing rows for
refresh. An idle portal can rebuild small batches inline. A queued row is
marked refreshing or preparing until it becomes current. Security-sensitive
actions never read this model.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import chain
import json
import logging
import os
from threading import Lock
from time import perf_counter
from types import SimpleNamespace
from uuid import uuid4

from sqlalchemy import bindparam, case, delete, event, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .sql_sets import member_of
from . import poam_compliance
from .models import (DependencyWatchlistMatch, DeploymentValidationRun, ExceptionRecord, Execution,
                     ExecutionSummary, Finding, FindingObservation, PoamEntry, PolicyExceptionRecord,
                     PolicyFinding, PortalSetting, Service, ServiceArchiveEvent, ServiceGroup, ServicePosture,
                     ServiceVersion, WorkflowRequest)

logger = logging.getLogger("cats.posture")
ALGORITHM_VERSION = 2
EPOCH_KEY = "service_posture_epoch"
# Settings that never affect posture (they change for unrelated reasons).
_CONFIG_EXCLUDED = frozenset({"authorization_revision", EPOCH_KEY})
_FLAG = "cats_posture_bulk_change"
_PENDING = "cats_posture_bulk_services"
_SERVICE_TABLES = (Finding, PolicyFinding, Execution, PoamEntry, ServiceArchiveEvent, DeploymentValidationRun,
                   DependencyWatchlistMatch, ServiceGroup, ServiceVersion, WorkflowRequest)
_BULK_TABLES = frozenset(model.__table__.name for model in (
    Finding, FindingObservation, ExceptionRecord, PolicyFinding, PolicyExceptionRecord, Execution, ExecutionSummary,
    PoamEntry, ServiceArchiveEvent, DeploymentValidationRun, DependencyWatchlistMatch, ServiceGroup, Service,
    ServiceVersion, WorkflowRequest))
_SERVICES_ROW_COUNTS = ("active", "noncompliant", "policy_noncompliant", "excepted", "policy_excepted", "overdue")


def sync_limit() -> int:
    """Most stale rows a page read refreshes inline before serving stale rows.

    Measured on PostgreSQL with 10,000 findings per service, one service's
    Cybersecurity row takes ~0.15 s to rebuild, so 25 keeps the worst inline
    refresh to a couple of seconds; portfolio-wide invalidations (catalog or
    configuration changes) are refreshed in the background instead.
    """
    try:
        return max(1, int(os.getenv("CATS_POSTURE_SYNC_LIMIT", "25")))
    except ValueError:
        return 25


def shadow_enabled() -> bool:
    return os.getenv("CATS_POSTURE_SHADOW", "").strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------- invalidation

def _chunks(values, size=500):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def invalidate_services(connection, service_ids):
    """Invalidate posture rows in the caller's transaction."""
    ids = sorted({int(value) for value in service_ids if value is not None})
    for chunk in _chunks(ids):
        connection.execute(update(ServicePosture.__table__).where(member_of(ServicePosture.service_id, chunk, numeric=True))
                           .values(data_generation=ServicePosture.data_generation + 1))


@event.listens_for(Session, "after_flush")
def _mark_changed_services(session, _context):
    service_ids: set[int] = set()
    new_services: set[int] = set()
    finding_ids: set[int] = set()
    policy_ids: set[int] = set()
    execution_ids: set[int] = set()
    deleted_services: set[int] = set()
    # ``session.dirty`` is recomputed on every access: take it once (testing
    # membership against the property per instance was quadratic per flush).
    dirty = session.dirty
    for instance in chain(session.new, dirty, session.deleted):
        if isinstance(instance, ServicePosture):
            continue
        if instance in dirty and not session.is_modified(instance, include_collections=True):
            continue  # touched without a net change (e.g. idempotent backfills)
        if isinstance(instance, _SERVICE_TABLES):
            if getattr(instance, "service_id", None) is not None:
                service_ids.add(instance.service_id)
        elif isinstance(instance, Service):
            if instance.id is not None:
                if instance in session.deleted:
                    deleted_services.add(instance.id)
                else:
                    (new_services if instance in session.new else service_ids).add(instance.id)
        elif isinstance(instance, FindingObservation):
            finding = instance.__dict__.get("finding")
            if finding is not None and finding.service_id is not None:
                service_ids.add(finding.service_id)
            elif instance.finding_id is not None:
                finding_ids.add(instance.finding_id)
        elif isinstance(instance, ExceptionRecord):
            finding = instance.__dict__.get("finding")
            if finding is not None and finding.service_id is not None:
                service_ids.add(finding.service_id)
            elif instance.finding_id is not None:
                finding_ids.add(instance.finding_id)
        elif isinstance(instance, PolicyExceptionRecord):
            if instance.policy_finding_id is not None:
                policy_ids.add(instance.policy_finding_id)
        elif isinstance(instance, ExecutionSummary):
            if instance.execution_id is not None:
                execution_ids.add(instance.execution_id)
    if not (service_ids or new_services or finding_ids or policy_ids or execution_ids or deleted_services):
        return
    connection = session.connection()
    for chunk in _chunks(deleted_services):
        # Deleted with its service, in the same transaction (no foreign key,
        # so a cache row can never block the deletion).
        connection.execute(delete(ServicePosture.__table__).where(member_of(ServicePosture.service_id, chunk, numeric=True)))
    for chunk in _chunks(finding_ids):
        service_ids.update(connection.execute(select(Finding.service_id).where(member_of(Finding.id, chunk, numeric=True))).scalars())
    for chunk in _chunks(policy_ids):
        service_ids.update(connection.execute(select(PolicyFinding.service_id).where(member_of(PolicyFinding.id, chunk, numeric=True))).scalars())
    for chunk in _chunks(execution_ids):
        service_ids.update(connection.execute(select(Execution.service_id).where(member_of(Execution.id, chunk, numeric=True))).scalars())
    invalidate_services(connection, service_ids - new_services - deleted_services)
    for service_id in new_services:
        # A row exists from creation onward, so no later write can miss it.
        # SQLite can reuse a deleted service's id: replace any leftover row
        # (written by an earlier release that did not delete it).
        connection.execute(delete(ServicePosture.__table__).where(ServicePosture.service_id == service_id))
        connection.execute(insert(ServicePosture.__table__).values(service_id=service_id, data_generation=1))


# How a bulk statement's rows identify their services: column name on the
# statement's table -> model whose ``service_id`` it resolves through
# (``None``: the column is the service id itself).
def _bulk_keys(table_name):
    keys = {"service_id": None}
    owners = {Finding.__table__.name: Finding, PolicyFinding.__table__.name: PolicyFinding,
              Execution.__table__.name: Execution, ServiceVersion.__table__.name: ServiceVersion,
              WorkflowRequest.__table__.name: WorkflowRequest}
    if table_name == Service.__table__.name:
        keys = {"id": None}
    elif table_name in owners:
        keys["id"] = owners[table_name]
    keys.update(execution_id=Execution, finding_id=Finding, policy_finding_id=PolicyFinding)
    return keys


def _narrowing_values(statement, keys):
    """Values of one top-level ``AND`` predicate ``key = :v`` / ``key IN (...)``.

    Every affected row satisfies that predicate, so its values bound the set
    of services touched. Returns ``(column name, values)`` or ``None``.
    """
    from sqlalchemy.sql import operators
    from sqlalchemy.sql.elements import BinaryExpression, BindParameter, BooleanClauseList
    where = getattr(statement, "whereclause", None)
    if where is None:
        return None
    clauses = list(where.clauses) if isinstance(where, BooleanClauseList) and where.operator is operators.and_ else [where]
    table = statement.table
    for clause in clauses:
        if not (isinstance(clause, BinaryExpression) and isinstance(clause.right, BindParameter)):
            continue
        column = clause.left
        # ORM statements carry annotated copies of the table's columns.
        if getattr(getattr(column, "table", None), "name", None) != table.name or column.name not in keys:
            continue
        value = clause.right.effective_value
        if clause.operator is operators.eq and value is not None:
            return column.name, [value]
        if clause.operator is operators.in_op and isinstance(value, (list, tuple)):
            return column.name, list(value)
    return None


@event.listens_for(Session, "do_orm_execute")
def _detect_bulk_changes(state):
    if not (state.is_delete or state.is_update or state.is_insert):
        return
    table = getattr(state.statement, "table", None)
    if getattr(table, "name", None) not in _BULK_TABLES:
        return
    keys = _bulk_keys(table.name)
    narrowed = None if state.is_insert else _narrowing_values(state.statement, keys)
    if narrowed is None:
        # Statements that name no service: replace the epoch at commit so
        # every row is treated as stale (rare: service deletion, maintenance).
        state.session.info[_FLAG] = True
        return
    name, values = narrowed
    owner = keys[name]
    if state.is_delete and table.name == Service.__table__.name:
        connection = state.session.connection()
        for chunk in _chunks(values):
            connection.execute(delete(ServicePosture.__table__).where(member_of(ServicePosture.service_id, chunk, numeric=True)))
        return
    pending = state.session.info.setdefault(_PENDING, {})
    if owner is None:
        pending.setdefault(None, set()).update(values)
    elif owner.__table__.name == table.name:
        # The statement changes the rows that name the service: resolve now,
        # before a delete removes them.
        connection = state.session.connection()
        for chunk in _chunks(values):
            pending.setdefault(None, set()).update(connection.execute(select(owner.service_id).where(
                member_of(owner.id, chunk, numeric=True))).scalars())
    else:
        # Resolved through another table in one batch at commit.
        pending.setdefault(owner, set()).update(values)


@event.listens_for(Session, "before_commit")
def _publish_bulk_services(session):
    pending = session.info.pop(_PENDING, None)
    if not pending:
        return
    service_ids = set(pending.pop(None, set()))
    connection = session.connection()
    for owner, values in pending.items():
        for chunk in _chunks(values):
            service_ids.update(connection.execute(select(owner.service_id).where(
                member_of(owner.id, chunk, numeric=True))).scalars())
    invalidate_services(connection, service_ids)


@event.listens_for(Session, "before_commit")
def _publish_epoch(session):
    # Bulk statements bypass the unit of work and name no service: replace
    # the epoch so every row is treated as stale (rare: service deletion).
    if session.info.pop(_FLAG, False):
        with session.no_autoflush:
            row = session.scalar(select(PortalSetting).where(PortalSetting.key == EPOCH_KEY))
        if row is None:
            session.add(PortalSetting(key=EPOCH_KEY, value=uuid4().hex))
        else:
            row.value = uuid4().hex


@event.listens_for(Session, "after_rollback")
def _discard(session):
    session.info.pop(_FLAG, None)
    session.info.pop(_PENDING, None)


def ensure_rows(connection):
    """Startup migration: every service has a posture row to invalidate, and
    no row outlives its service (earlier releases left rows behind)."""
    connection.execute(delete(ServicePosture.__table__).where(ServicePosture.service_id.not_in(select(Service.id))))
    existing = select(ServicePosture.service_id)
    missing = [row[0] for row in connection.execute(select(Service.id).where(Service.id.not_in(existing)))]
    for chunk in _chunks(missing, 100):
        connection.execute(insert(ServicePosture.__table__), [{"service_id": sid, "data_generation": 1} for sid in chunk])


def current_epoch(db) -> str:
    return db.scalar(select(PortalSetting.value).where(PortalSetting.key == EPOCH_KEY)) or "initial"


# ---------------------------------------------------------------- provenance

def config_digest(configuration: dict) -> str:
    relevant = {str(key): str(value) for key, value in configuration.items()
                if key not in _CONFIG_EXCLUDED and not str(key).startswith("maintenance:")}
    return sha256(json.dumps(relevant, sort_keys=True).encode("utf-8")).hexdigest()


def _intelligence_token(db=None) -> str:
    from .policy_data import risk_catalog_token
    if db is None:
        return risk_catalog_token()[:80]
    from .native_vex import cache_token
    import hashlib
    token = cache_token(db, posture=True)
    if ":split:unavailable" in token:
        from .intelligence_generation import GenerationUnavailable
        raise GenerationUnavailable("Posture intelligence generation is unavailable")
    return hashlib.sha256((risk_catalog_token() + token).encode()).hexdigest()


def _aware(value):
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _days(value, default):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return default


def _rules(value):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        return []
    return [rule for rule in parsed or [] if isinstance(rule, dict)] if isinstance(parsed, list) else []


def valid_until(db, ids, configurations, now) -> dict[int, datetime | None]:
    """Earliest future instant at which any posture count changes by time alone.

    Conservative (may be earlier than necessary, never later): every
    configured overdue, warning and hardening offset is considered for every
    service, as are exception start/expiry (and expiry-warning) instants,
    POA&M due dates and the next whole-day boundary of the oldest finding.
    """
    finding_offsets, policy_offsets, warnings = set(), set(), set()
    poam_enabled = False
    for cfg in configurations:
        poam_enabled |= cfg.get(poam_compliance.SETTING) == "true"
        overdue = _days(cfg.get("overdue_days"), 90)
        warning = _days(cfg.get("warning_days"), 14)
        warnings.add(warning)
        offsets = {overdue} | {_days(rule.get("days"), overdue) for rule in _rules(cfg.get("raw_due_rules"))}
        for days in offsets:
            finding_offsets.add(days)
            if days - warning > 0:
                finding_offsets.add(days - warning)
        policy_offsets.add(_days(cfg.get("hardening_overdue_days"), 90))
    boundaries: dict[int, list[datetime]] = {sid: [] for sid in ids}

    def gather(model, offsets):
        columns = [func.min(case((model.episode_started > now - timedelta(days=days), model.episode_started))).label(f"o{index}")
                   for index, days in enumerate(sorted(offsets))]
        query = select(model.service_id, func.min(model.episode_started).label("oldest"), *columns).where(
            member_of(model.service_id, ids, numeric=True), model.active.is_(True)).group_by(model.service_id)
        for row in db.execute(query):
            for index, days in enumerate(sorted(offsets)):
                value = _aware(getattr(row, f"o{index}"))
                if value is not None:
                    boundaries[row.service_id].append(value + timedelta(days=days))
            oldest = _aware(row.oldest)
            if oldest is not None:
                boundaries[row.service_id].append(oldest + timedelta(days=(now - oldest).days + 1))

    def exceptions(record, parent, key):
        columns = [func.min(case((record.starts_at > now, record.starts_at))).label("start"),
                   func.min(case((record.expires_at > now, record.expires_at))).label("expiry")]
        columns += [func.min(case((record.expires_at > now + timedelta(days=days), record.expires_at))).label(f"w{index}")
                    for index, days in enumerate(sorted(warnings))]
        query = select(parent.service_id, *columns).join(parent, parent.id == key).where(
            member_of(parent.service_id, ids, numeric=True), record.revoked_at.is_(None)).group_by(parent.service_id)
        for row in db.execute(query):
            for value in (row.start, row.expiry):
                if value is not None:
                    boundaries[row.service_id].append(_aware(value))
            for index, days in enumerate(sorted(warnings)):
                value = _aware(getattr(row, f"w{index}"))
                if value is not None:
                    boundaries[row.service_id].append(value - timedelta(days=days))

    if ids:
        from .native_vex_models import VexDispositionService as VS, VexDispositionEvaluation as VE
        for sid, expiry in db.execute(select(VS.service_id, VE.valid_until).join(VE, VE.id == VS.evaluation_id).where(member_of(VS.service_id, ids, numeric=True), VE.valid_until > now)):
            boundaries[sid].append(_aware(expiry))
        gather(Finding, finding_offsets or {90})
        gather(PolicyFinding, policy_offsets or {90})
        exceptions(ExceptionRecord, Finding, ExceptionRecord.finding_id)
        exceptions(PolicyExceptionRecord, PolicyFinding, PolicyExceptionRecord.policy_finding_id)
        # Overdue means due_date < now (strict), so an entry due exactly now
        # becomes overdue immediately after: the boundary is due_date + 1 µs.
        for row in db.execute(select(PoamEntry.service_id, func.min(PoamEntry.due_date),
                func.min(case((PoamEntry.due_date > now, PoamEntry.due_date))),
                func.min(case((PoamEntry.approved_at > now, PoamEntry.approved_at)))).where(
                member_of(PoamEntry.service_id, ids, numeric=True), PoamEntry.status == "active", PoamEntry.due_date >= now).group_by(PoamEntry.service_id)):
            if row[1] is not None:
                boundaries[row[0]].append(_aware(row[1]) + timedelta(microseconds=1))
            # Unlike overdue status, relief ends at the exact due instant.
            if poam_enabled:
                boundaries[row[0]].extend(_aware(value) for value in row[2:] if value is not None)
    return {sid: min((value for value in values if value > now), default=None) for sid, values in boundaries.items()}


# ---------------------------------------------------------------- building

def resolve_configurations(db, service_ids, configuration):
    """Per-service effective configuration (same rules as the page readers)."""
    from . import main as m
    groups: dict[int, list[int]] = {}
    group_ids: set[int] = set()
    for chunk in _chunks(service_ids):
        for row in db.execute(select(ServiceGroup.service_id, ServiceGroup.group_id).where(member_of(ServiceGroup.service_id, chunk, numeric=True))):
            groups.setdefault(row.service_id, []).append(row.group_id)
            group_ids.add(row.group_id)
    settings: dict[int, list] = {group_id: [] for group_id in group_ids}
    for chunk in _chunks(group_ids):
        for setting in db.scalars(select(PortalSetting).where(member_of(PortalSetting.group_id, chunk, numeric=True))):
            settings.setdefault(setting.group_id, []).append(setting)
    from .operating_mode import is_replica
    from .imported_services import imported_service_ids
    from .replica_findings import configuration as imported_configuration
    imported = set(service_ids) if is_replica() else imported_service_ids(db, service_ids)
    resolved = {}
    for service_id in service_ids:
        if service_id in imported:
            resolved[service_id] = imported_configuration(db, service_id, m.CONFIG_DEFAULTS, include_findings=False)
            continue
        values = dict(configuration)
        for group_id in (groups.get(service_id, []) if len(groups.get(service_id, [])) == 1 else []):
            for setting in settings.get(group_id, []):
                key = setting.key.split(":", 2)[-1]
                if key not in m.GLOBAL_CONFIGURATION_KEYS:
                    values[key] = setting.value
        resolved[service_id] = values
    return resolved


def _services_row(row):
    stored = {key: len(row[key]) for key in _SERVICES_ROW_COUNTS}
    stored.update({key: row[key] for key in ("compliant", "version", "evidence_state", "oldest_age", "archive", "poam")})
    return stored


def _cyber_row(row):
    stored = dict(row)
    stored.pop("service", None)
    if isinstance(stored.get("last_scan"), datetime):
        stored["last_scan"] = _aware(stored["last_scan"]).isoformat()
    return stored


def _restore_cyber(row):
    restored = dict(row)
    if isinstance(restored.get("last_scan"), str):
        restored["last_scan"] = datetime.fromisoformat(restored["last_scan"])
    return restored


KINDS = ("services", "cyber")


def _column(kind, name):
    return getattr(ServicePosture, f"{kind}_{name}")


def rebuild(bind, kind, service_ids, now=None) -> int:
    """Recompute one page's posture rows with the original function.

    ``now`` is the reader's clock, so a row recomputed for a request is exact
    for the instant it is served (background refreshes use the current time).
    """
    from . import main as m
    from .dashboard_portfolio import compute_rows
    if kind not in KINDS:
        raise ValueError("Unknown posture kind")
    ids = sorted(set(service_ids))
    if not ids:
        return 0
    started = perf_counter()
    # Only this short-lived projection session can omit native exclusions after
    # its cache token records a disabled policy. User actions never use it.
    with Session(bind=bind, info={'posture_without_native_exclusions': False}) as db:
        from .operating_mode import is_replica
        from .imported_services import imported_service_ids
        ids = [] if is_replica() else sorted(set(ids) - imported_service_ids(db, ids))
        if not ids:
            return 0
        def generations():
            return dict(db.execute(select(ServicePosture.service_id, ServicePosture.data_generation)
                                   .where(member_of(ServicePosture.service_id, ids, numeric=True))).all())
        # Generations are read before any source data, so a concurrent write
        # (which bumps the generation) always leaves the row stale.
        built_from = generations()
        missing = [sid for sid in ids if sid not in built_from]
        if missing:
            try:
                with Session(bind=bind) as writer, writer.begin():
                    for chunk in _chunks(missing, 100):
                        writer.execute(insert(ServicePosture.__table__), [{"service_id": sid, "data_generation": 1} for sid in chunk])
            except IntegrityError:
                pass
            built_from = generations()
        epoch, token = current_epoch(db), _intelligence_token(db)
        from .native_vex_models import VexDispositionService
        vex_generations = dict(db.execute(select(VexDispositionService.service_id,
            VexDispositionService.generation).where(member_of(VexDispositionService.service_id, ids, numeric=True))).all())
        now = _aware(now) if now is not None else _aware(m.utcnow())
        columns = (Service.id, Service.name, Service.service_key, Service.owner, Service.poc,
                   Service.manual_version, Service.lifecycle_status)
        services = [SimpleNamespace(**row._mapping) for row in db.execute(select(*columns).where(member_of(Service.id, ids, numeric=True)))]
        present = [service.id for service in services]
        if kind == "services":
            base = m.get_configuration(db)
            configurations = resolve_configurations(db, present, base)
            rows, _poam = m.service_overview_rows_aggregated(db, None, now, base, services, configurations)
            stored = {row["service"].id: _services_row(row) for row in rows}
        else:
            base = m.get_global_configuration(db)
            configurations = resolve_configurations(db, present, base)
            stored = {sid: _cyber_row(row) for sid, row in compute_rows(db, services, configurations, base, now).items()}
        for sid, value in stored.items():
            value['_native_vex_generation'] = vex_generations.get(sid)
            if configurations[sid].get(poam_compliance.SETTING) == "true":
                value['_poam_compliance'] = True
        boundaries = valid_until(db, present, configurations.values(), now)
        fields = ("built_generation", "algorithm", "epoch", "token", "config_digest", "row", "valid_until", "calculated_at")
        statement = update(ServicePosture.__table__).where(ServicePosture.__table__.c.service_id == bindparam("target")).values(
            {f"{kind}_{name}": bindparam(f"v_{name}") for name in fields})
        # Batched executemany: a handful of statements per rebuild, each well
        # within bind/parameter-set budgets.
        for chunk in _chunks(present, 100):
            db.connection().execute(statement, [{
                "target": sid, "v_built_generation": built_from.get(sid, 1), "v_algorithm": ALGORITHM_VERSION,
                "v_epoch": epoch, "v_token": token, "v_config_digest": config_digest(configurations[sid]),
                "v_row": stored[sid], "v_valid_until": boundaries.get(sid), "v_calculated_at": now} for sid in chunk])
        db.commit()
    logger.info("service_posture_rebuilt %s", json.dumps({"kind": kind, "services": len(present),
                                                          "ms": round((perf_counter() - started) * 1000, 1)}))
    return len(present)


_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cats-posture")
_queued: set[tuple[object, str, int]] = set()
_queue_lock = Lock()
_log_times = {}


def _refresh_log(event, kind, count):
    # Bound repeated refresh/outage messages; never include database URLs.
    with _queue_lock:
        key = (event, kind)
        previous = _log_times.get(key, 0)
        if perf_counter() - previous < 30:
            return
        _log_times[key] = perf_counter()
    logger.info("service_posture_%s kind=%s services=%s", event, kind, count)


def schedule(bind, service_ids, kinds=KINDS):
    """Coalesce queued AND running work, separately for each database engine."""
    from .operating_mode import is_replica
    if is_replica():
        return None
    from .database import background_bind
    bind = background_bind(getattr(bind, "engine", bind))
    # rebuild() filters imported services using its own session. Scheduling
    # from a GET must never wait for a connection in the background pool.
    service_ids = set(service_ids)
    with _queue_lock:
        fresh = {(bind, kind, sid) for kind in kinds for sid in service_ids} - _queued
        if not fresh:
            return None
        _queued.update(fresh)
    for kind in kinds:
        _refresh_log("scheduled", kind, sum(item[1] == kind for item in fresh))

    def run():
        try:
            for kind in KINDS:
                for chunk in _chunks(sorted(sid for _, item_kind, sid in fresh if item_kind == kind), 250):
                    try:
                        rebuild(bind, kind, chunk)
                    except Exception as exc:
                        # Exception type is sufficient here; DB driver messages can contain secrets.
                        _refresh_log("failed_" + type(exc).__name__, kind, len(chunk))
        finally:
            with _queue_lock:
                _queued.difference_update(fresh)
    try:
        return _executor.submit(run)
    except Exception:
        with _queue_lock:
            _queued.difference_update(fresh)
        raise


# ---------------------------------------------------------------- reading

def _read(db, kind, ids):
    from .native_vex_models import VexDispositionService
    row_column = _column(kind, "row")
    rows = {}
    for chunk in _chunks(ids):
        for row in db.execute(select(
                ServicePosture.service_id, ServicePosture.data_generation,
                _column(kind, "built_generation").label("built"), _column(kind, "algorithm").label("algorithm"),
                _column(kind, "epoch").label("epoch"), _column(kind, "token").label("token"),
                _column(kind, "config_digest").label("digest"), _column(kind, "valid_until").label("until"),
                row_column.label("row"), VexDispositionService.generation.label("vex_generation"))
                .outerjoin(VexDispositionService, VexDispositionService.service_id == ServicePosture.service_id)
                .where(member_of(ServicePosture.service_id, chunk, numeric=True))):
            rows[row.service_id] = row
    return rows


def _classify(db, rows, service_ids, configurations, now):
    """(stale, missing) service ids against the current provenance."""
    token, epoch = _intelligence_token(db), current_epoch(db)
    vex_generations = {sid: row.vex_generation for sid, row in rows.items()}
    stale, missing = [], []
    for sid in service_ids:
        row = rows.get(sid)
        if row is None or row.row is None:
            missing.append(sid)
        elif not (row.algorithm == ALGORITHM_VERSION and row.built == row.data_generation and row.epoch == epoch
                  and row.token == token and row.digest == config_digest(configurations[sid])
                  and row.row.get("_native_vex_generation") == vex_generations.get(sid)
                  and (row.until is None or _aware(row.until) > now)):
            stale.append(sid)
    return stale, missing


def _load(db, kind, service_ids, configurations, now):
    from .intelligence_generation import GenerationUnavailable
    try:
        return _load_available(db, kind, service_ids, configurations, now)
    except GenerationUnavailable:
        _refresh_log("intelligence_unavailable", kind, len(service_ids))
        if background_enabled(db.get_bind()):
            schedule(db.get_bind(), service_ids, kinds=(kind,))
        return {}, {"services": len(service_ids), "stale": 0, "missing": 0,
                    "recomputed": 0, "refreshing": True, "preparing": len(service_ids)}


def _load_available(db, kind, service_ids, configurations, now):
    rows = _read(db, kind, service_ids)
    stale, missing = _classify(db, rows, service_ids, configurations, now)
    synchronous, deferred = missing + stale, []
    background = background_enabled(db.get_bind())
    if synchronous:
        _refresh_log("freshness_rejected", kind, len(synchronous))
        # Only invalid projections need this indexed lookup. During a job,
        # readers use the existing pending/refreshing view without competing
        # for the database writes or CPU required by a synchronous rebuild.
        from .durable_jobs import DurableJob
        from .scan_coordination import ScanJob
        running_job = select(DurableJob.id).where(DurableJob.status == "running").exists()
        active_scan = select(ScanJob.id).where(ScanJob.status.in_(("claimed", "running", "evidence_ready"))).exists()
        if background and (len(synchronous) > sync_limit() or db.scalar(select(running_job | active_scan))):
            synchronous, deferred = [], synchronous
            schedule(db.get_bind(), deferred, kinds=(kind,))
    if synchronous:
        for chunk in _chunks(synchronous, 250):
            rebuild(db.get_bind(), kind, chunk, now=now)
        # Each statement sees committed rows (READ COMMITTED / SQLite default).
        rows.update(_read(db, kind, synchronous))
        # A write that raced the rebuild leaves its row stale: rebuild once more,
        # then report whatever is still not current as refreshing.
        raced, _ = _classify(db, rows, synchronous, configurations, now)
        if raced:
            rebuild(db.get_bind(), kind, raced, now=now)
            rows.update(_read(db, kind, raced))
            raced, _ = _classify(db, rows, raced, configurations, now)
            if raced and background:
                schedule(db.get_bind(), raced, kinds=(kind,))
        deferred = deferred + raced
    from .native_vex_models import VexDispositionPolicy
    native_enabled = bool(deferred) and bool(db.scalar(select(VexDispositionPolicy.enabled).where(VexDispositionPolicy.id == 1)))
    current_token = _intelligence_token(db) if deferred else None
    for sid in deferred:
        # An enabled exclusion or changed policy/intelligence cannot be served
        # from stale counts. Preserve the legacy stale-cache behavior otherwise.
        if (native_enabled or configurations[sid].get(poam_compliance.SETTING) == "true"
                or (sid in rows and (rows[sid].token != current_token or (rows[sid].row or {}).get('_poam_compliance')))):
            rows.pop(sid, None)
    preparing = [sid for sid in service_ids if sid not in rows or rows[sid].row is None]
    meta = {"services": len(service_ids), "stale": len(stale), "missing": len(missing),
            "recomputed": len(synchronous), "refreshing": bool(deferred) or bool(preparing),
            "preparing": len(preparing)}
    return {sid: rows[sid].row for sid in service_ids if sid in rows and rows[sid].row is not None}, meta


def _mixed_rows(db, kind, service_ids, configurations, now):
    """Retained publisher rows and local projections coexist in one portfolio."""
    from .operating_mode import is_replica
    from .imported_services import imported_service_ids
    from .replica_views import posture_rows
    imported = set(service_ids) if is_replica() else imported_service_ids(db, service_ids)
    local = [identity for identity in service_ids if identity not in imported]
    stored, meta = (_load(db, kind, local, configurations, now) if local else
        ({}, {"services": 0, "stale": 0, "missing": 0, "recomputed": 0,
              "refreshing": False, "preparing": 0}))
    if imported:
        captured, _ = posture_rows(db, kind, sorted(imported))
        stored.update(captured)
        missing = len(imported - captured.keys())
        meta = {**meta, 'services': len(service_ids), 'imported': len(imported),
                'missing': meta.get('missing', 0) + missing,
                'preparing': meta.get('preparing', 0) + missing,
                'refreshing': bool(meta.get('refreshing')) or bool(missing)}
    return stored, meta, set(local)


def services_rows(db, services, configurations, configuration, now):
    """Projection-backed equivalent of service_overview_rows_aggregated."""
    from .execution_summaries import CountOnly
    from . import main as m
    ids = [service.id for service in services]
    stored, meta, local = _mixed_rows(db, 'services', ids, configurations, now)
    rows, poam_counts = [], {}
    for service in services:
        value = stored.get(service.id)
        if value is None:
            continue  # Missing captured evidence cannot become invented local posture.
        row = {key: CountOnly(int(value[key])) for key in _SERVICES_ROW_COUNTS}
        row.update({key: value[key] for key in ("compliant", "version", "evidence_state", "oldest_age", "archive")})
        row.update(service=service, policy_findings=[], poam=dict(value["poam"]))
        rows.append(row)
        poam_counts[service.id] = dict(value["poam"])
    if shadow_enabled() and local:
        direct, _ = m.service_overview_rows_aggregated(db, None, now, configuration,
            [service for service in services if service.id in local],
            {identity: configurations[identity] for identity in local})
        _compare("services", {row["service"].id: _services_row(row) for row in direct}, stored)
    return rows, poam_counts, meta


def cyber_rows(db, services, configurations, configuration, now):
    """Projection-backed Cybersecurity rows keyed by service id."""
    ids = [service.id for service in services]
    stored, meta, local = _mixed_rows(db, 'cyber', ids, configurations, now)
    if shadow_enabled() and local:
        from .dashboard_portfolio import compute_rows
        _compare("cyber", {sid: _cyber_row(row) for sid, row in compute_rows(db,
            [service for service in services if service.id in local],
            {identity: configurations[identity] for identity in local}, configuration, now).items()}, stored)
    return {sid: _restore_cyber(row) for sid, row in stored.items()}, meta

def _compare(kind, direct, stored):
    mismatched = sorted(sid for sid in direct if json.loads(json.dumps(direct[sid], default=str)) != json.loads(json.dumps(stored.get(sid), default=str)))
    if mismatched:
        logger.warning("service_posture_shadow_mismatch %s", json.dumps({"kind": kind, "services": len(mismatched), "first": mismatched[:5]}))
    return mismatched


def background_enabled(bind) -> bool:
    """Background work is skipped for in-memory SQLite (tests, ephemeral tools)."""
    from .operating_mode import is_replica
    if is_replica():
        return False
    url = getattr(bind, "engine", bind).url
    return not (url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:"))


def warm(bind, chunk_size=200, max_chunks=1000) -> int:
    """Bounded, resumable startup preparation of rows that are not current.

    Selects rows by cheap scalar checks only (generation, algorithm version,
    intelligence token, epoch); configuration and time freshness are verified
    on read. Each chunk commits independently, so a restart resumes.
    """
    from .operating_mode import is_replica
    from .imported_services import imported_service_predicate
    if is_replica():
        return 0
    total = 0
    for kind in KINDS:
        for _ in range(max_chunks):
            with Session(bind=bind) as db:
                epoch = current_epoch(db)
                token = _intelligence_token(db)
                ids = list(db.scalars(select(ServicePosture.service_id).join(
                    Service, Service.id == ServicePosture.service_id).where(
                    (_column(kind, "built_generation") != ServicePosture.data_generation)
                    | (_column(kind, "algorithm") != ALGORITHM_VERSION)
                    | _column(kind, "token").is_distinct_from(token)
                    | _column(kind, "epoch").is_distinct_from(epoch)
                    | _column(kind, "row").is_(None)).where(~imported_service_predicate(Service.id)).order_by(ServicePosture.service_id).limit(chunk_size)))
            if not ids:
                break
            total += rebuild(bind, kind, ids)
    return total
