import os
import asyncio
from copy import deepcopy
import re
import logging
import secrets
import json
import hashlib
import urllib.parse
import urllib.request
import urllib.error
import shutil
import ssl
import socket
import subprocess
import sys
import tempfile
import threading
from collections import OrderedDict
import time
import tarfile
import uuid
from contextlib import asynccontextmanager, contextmanager, ExitStack, nullcontext
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor
from zipfile import ZIP_DEFLATED, ZipFile
from io import BytesIO
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Annotated, Any
from types import SimpleNamespace
from zoneinfo import ZoneInfo, available_timezones

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.exceptions import RequestValidationError
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from .service_exports import (format_sheet, _service_mitigations_book,
                              _service_findings_book, _service_diagrams_bytes, _service_sbom_components,
                              _service_raw_scanner_bytes, _service_sboms_bytes)
from .frontend import FrontendTemplates as Jinja2Templates
from starlette.middleware.gzip import GZipMiddleware
from sqlalchemy import and_, case, delete, false, func, insert, inspect, or_, select, text, true, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, defer, selectinload
from pydantic import ValidationError
from openpyxl import Workbook
import yaml

from .database import Base, background_engine, engine, get_db, SessionLocal, portal_tables
from .operating_mode import is_replica
from . import scan_coordination
from .durable_jobs import DurableJob
from . import scan_protocol
from .performance import PerformanceMiddleware, install_sqlalchemy_diagnostics
from .authorization_revision import cache_scope, current_revision as current_authorization_revision, session_identity
from .status_contracts import validation_revision
from . import poam_compliance, service_posture as posture
from .execution_summaries import install_execution_summary_hooks
install_sqlalchemy_diagnostics(engine, SessionLocal.class_)
# Background-pool statements issued while serving a request (inline posture
# rebuilds, scheduling) are attributed to that request too.
install_sqlalchemy_diagnostics(background_engine, SessionLocal.class_)
install_execution_summary_hooks(SessionLocal.class_)
from .simplified_queries import upgrade_projection
from .schema_migrations import install_startup_indexes
from . import dependency_queries
from .helm_sources import normalize_chart_reference, oci_pull_arguments
from .definition_acquisition import _collect_helm_source_files
from .helm_archives import extract_chart, compressed_limit
from .runtime_diagnostics import runtime_failure_details
from .helm_downloads import DownloadedChart, copy_bounded, close_downloads, check_space
from .auth import (
    PERMISSIONS, APPLICATION_PERMISSIONS, SESSION_COOKIE, AuthContext, hash_password, record_audit,
    require_permission, require_user, optional_user, seed_auth, INITIAL_SETUP_STEPS, token_hash, utcnow as auth_utcnow,
    verify_password, oidc_enabled, oidc_authorization_url, oidc_exchange_code,
    provision_oidc_user, verify_oidc_id_token,
)
from .oidc_diagnostics import (correlation_id as oidc_correlation_id, diagnostic as oidc_diagnostic,
                               failure_reason as oidc_failure_reason, OidcDiagnosticError,
                               install_access_log_filter)
install_access_log_filter()
from .models import (
    ExceptionRecord, Execution, Finding, FindingObservation, PolicyFinding, ServiceVersion,
    PolicyExceptionRecord, Service, Group,
    ServiceArchiveEvent, ServiceDeletionAudit, ServiceImage, User, UserSession, Role,
    UserRoleAssignment, WorkflowRequest, AuditEvent, PortalSetting, PoamEntry,
    ServiceGroup,
    PoamHistory, PoamChangeRequest,
    PatchExecution,
    RemediationExecution,
    DeploymentValidationRun, ServiceArtifact, ServiceArtifactRevision, ServiceChartAssessmentValues,
    DependencyWatchlistEntry, DependencyWatchlistMatch,
    OidcClaimMapping,
    SecurityDataSource,
)
from .security_data import (MAX_GRYPE_LISTING, MAX_UPLOAD as MAX_SECURITY_DATA_UPLOAD,
                            DEFAULT_SOURCES, SOURCE_KEYS as SECURITY_DATA_KEYS, refresh as refresh_security_data)
from . import announcements, artifact_submissions, daily_security_data, project_credentials, service_scan_schedule
from .validator_client import validate as validate_remote_artifact, health as validator_health
from .validator_protocol import SCHEMA_VERSION as VALIDATION_PACKAGE_VERSION
from . import managed_validators as validator_management
from .watchlist import parse_entries as parse_watchlist_entries, reconcile_matches as reconcile_watchlist_matches
from .schemas import ExecutionPayload
from .pipeline_api import (AmendmentReceipt, PipelineReceipt, bound_project_payload, pipeline_openapi,
                           require_pipeline, router as pipeline_router)
from .policy_data import epss_scores, intelligence_status, kev_cves, observation_risk, risk_metadata
from .overview import image_index_rows, normalize_overview, overview_image_references
from .helm_assessment_values import archive_digest, checked_values, open_values, sealed_values, submitted_values, save_job_values
from .scan_artifacts import pack_scan_input, prepare_scan_input, public_job_root
from .service_export import build_service_workbook, service_export_filename
from .export_jobs import portfolio_service_ids, queued_export
from .purpose_exports import CATALOG as PURPOSE_CATALOG, NAMES as PURPOSE_NAMES, default_template as purpose_default_template, template_for as purpose_template_for, template_policy as purpose_template_policy, template_for_service as purpose_template_for_service, policy_key as purpose_policy_key, validate_template as validate_purpose_template, setting_key as purpose_setting_key, workbook_for as purpose_workbook_for
from .helm_diagram import build_helm_diagram
from .architecture import build_architecture_graph
from .architecture_evidence import architecture_summary_json, architecture_verification
from .compose_architecture import compose_services
from .capability_evidence import WORKLOAD_KINDS, pod_spec
from .architecture_export import build_architecture_svg
from .report_html import build_public_scan_report
from .patch_publication import resolve_destination
from .patching import PATCH_PHASES, advance_patch_stages, initial_patch_stages, redact, registry_host, safe_job_config
from .secrets import encrypt_secret, decrypt_secret, secret_configured
from . import signing, release_validity
from .admin_config import OS_DEFINITIONS, PACKAGE_MANAGERS, certificate_bundle_metadata, merge_certificate_metadata, normalize_policy, parse_json, policy_bool, test_repository, validate_os_definition, validate_policy
from .trusted_ca import ephemeral_trust
from .runtime_version import deployed_version
from .remediation import build_plan, candidate_files, classify_policy_finding, plan_yaml, static_validation, versioned_charts, summarize_grype_reports, summarize_configuration_report, resolve_decisions, plan_digest
from .remediation_summary import build_summary as build_remediation_summary, artifacts as remediation_summary_artifacts
from . import cyber_approvals
from . import continuous_approvals
from . import risk_routes, discovery_routes, discovery_distributions
from . import vex_models, risk_models, intelligence_models, native_vex_models, discovery_models
from . import oci_models, oci_lifecycle, oci_admin
from . import artifact_catalog, artifact_catalog_routes, release_revisions, patch_campaigns, proposal_assessments
from . import service_oci
from . import replica_models, local_cyber_overrides, replica_routes
from . import runtime_models, runtime_routes, runtime_report_pages, runtime_candidates
from . import diagnostic_store, diagnostic_routes, audit_forward_routes, audit_forward_store
from . import component_log_history, component_log_ingest, replica_audit_reporter
from . import topic_intake_models
from .diagnostic_http import error_response, request_diagnostic, DiagnosticMiddleware
from .diagnostics import public_diagnostic, sanitize, capture_failure
from .service_evidence import view_executions
from .remediation_lineage import record_reingestion_provenance, provenance_for_execution
from .service_image_patches import image_patch_history
from .remediation_delivery import DeliveryAttempt, attempt_dto, retained_candidate, deliver, checked_values_files
from .remediation_retention import cleanup_remediation_artifacts
from .deployment_validation import (
    KindDeploymentValidator, ValidationArtifact, ValidationConfig,
    ValidationStatus, capability_assessment_groups, cleanup_stale_clusters, validation_names,
)


from .managed_validator_migrations import upgrade_connection as upgrade_validators
from .exchange_migrations import migration_transaction, upgrade_connection
from .preview_cleanup import preview_cleanup_lifespan
from . import storage_policy
# Lightweight additive upgrade for deployments created before service POC
# metadata existed. This keeps the existing create_all-based deployment model
# upgrade-safe without touching or deleting evidence.
with migration_transaction(engine) as connection:
    Base.metadata.create_all(bind=connection, tables=portal_tables())
    runtime_models.upgrade_connection(connection)
    from .schema_migrations import upgrade_topic_scopes
    upgrade_topic_scopes(connection)
    from .diagnostic_migrations import upgrade_connection as upgrade_diagnostics
    upgrade_diagnostics(connection)
    audit_forward_store.upgrade_connection(connection)
    component_log_ingest.upgrade_connection(connection)
    scan_coordination.upgrade_connection(connection)
    service_scan_schedule.upgrade_connection(connection)
    upgrade_connection(connection)
    upgrade_validators(connection)
    from .cyber_approval_migrations import upgrade_connection as upgrade_approvals
    upgrade_approvals(connection)
    from .service_ownership_migrations import upgrade_connection as upgrade_ownership
    upgrade_ownership(connection)
    upgrade_projection(connection)
    dependency_queries.upgrade_dependency_schema(connection)
    posture.ensure_rows(connection)
    if "payload_digest" not in {column["name"] for column in inspect(connection).get_columns("executions")}:
        connection.execute(text("ALTER TABLE executions ADD COLUMN payload_digest VARCHAR(64)"))
    if "current_version_id" not in {column["name"] for column in inspect(connection).get_columns("services")}:
        connection.execute(text("ALTER TABLE services ADD COLUMN current_version_id INTEGER REFERENCES service_versions(id)"))
    if "service_version_id" not in {column["name"] for column in inspect(connection).get_columns("executions")}:
        connection.execute(text("ALTER TABLE executions ADD COLUMN service_version_id INTEGER REFERENCES service_versions(id)"))
    # Legacy evidence keeps its recorded release when one exists. A missing or
    # fabricated Unknown release is explicitly unversioned, never guessed.
    for legacy in connection.execute(text(
        "SELECT id, service_id, raw_payload FROM executions WHERE service_version_id IS NULL ORDER BY id"
    )).mappings():
        raw = legacy["raw_payload"]
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (TypeError, ValueError):
                raw = {}
        service_data = raw.get("service") if isinstance(raw, dict) else None
        recorded = str((service_data or {}).get("version") or "").strip() if isinstance(service_data, dict) else ""
        version_label = recorded if recorded and recorded.lower() != "unknown" else "Unversioned"
        version_id = connection.execute(text(
            "SELECT id FROM service_versions WHERE service_id = :service_id AND version = :version"
        ), {"service_id": legacy["service_id"], "version": version_label}).scalar_one_or_none()
        if version_id is None:
            version_id = connection.execute(text(
                "INSERT INTO service_versions (service_id, version, created_at) "
                "VALUES (:service_id, :version, :created_at) RETURNING id"
            ), {"service_id": legacy["service_id"], "version": version_label,
                "created_at": datetime.now(timezone.utc)}).scalar_one()
        connection.execute(text(
            "UPDATE executions SET service_version_id = :version_id WHERE id = :id"
        ), {"version_id": version_id, "id": legacy["id"]})
    for service_row in connection.execute(text(
        "SELECT id, manual_version FROM services WHERE current_version_id IS NULL"
    )).mappings():
        latest = connection.execute(text(
            "SELECT service_version_id FROM executions WHERE service_id = :service_id "
            "AND complete = TRUE AND scan_scope = 'service' AND service_version_id IS NOT NULL "
            "ORDER BY scanned_at DESC, id DESC LIMIT 1"
        ), {"service_id": service_row["id"]}).scalar_one_or_none()
        if latest is not None:
            connection.execute(text("UPDATE services SET current_version_id = :version_id WHERE id = :id"),
                               {"version_id": latest, "id": service_row["id"]})
    if "parent_id" not in {column["name"] for column in inspect(connection).get_columns("groups")}:
        connection.execute(text("ALTER TABLE groups ADD COLUMN parent_id INTEGER REFERENCES groups(id)"))
    if "poc" not in {column["name"] for column in inspect(connection).get_columns("services") }:
        connection.execute(text("ALTER TABLE services ADD COLUMN poc VARCHAR(240)"))
    if "manual_version" not in {column["name"] for column in inspect(connection).get_columns("services") }:
        connection.execute(text("ALTER TABLE services ADD COLUMN manual_version VARCHAR(120)"))
    if "description" not in {column["name"] for column in inspect(connection).get_columns("services") }:
        connection.execute(text("ALTER TABLE services ADD COLUMN description TEXT"))
    if "lifecycle_status" not in {column["name"] for column in inspect(connection).get_columns("services") }:
        connection.execute(text("ALTER TABLE services ADD COLUMN lifecycle_status VARCHAR(20) DEFAULT 'active'"))
        connection.execute(text("UPDATE services SET lifecycle_status = 'staged' WHERE name LIKE 'Staged %' AND (lifecycle_status IS NULL OR lifecycle_status = 'active')"))
    service_columns = {column["name"] for column in inspect(connection).get_columns("services")}
    if "staging_original_name" not in service_columns:
        connection.execute(text("ALTER TABLE services ADD COLUMN staging_original_name VARCHAR(240)"))
    if "staging_name_generated" not in service_columns:
        connection.execute(text("ALTER TABLE services ADD COLUMN staging_name_generated BOOLEAN DEFAULT FALSE"))
        # This exact legacy shape was generated by CATS staging. Do not infer
        # ownership from the prefix alone: users may legitimately choose it.
        connection.execute(text(
            "UPDATE services SET staging_original_name = service_key, staging_name_generated = TRUE "
            "WHERE lifecycle_status = 'staged' AND name = 'Staged — ' || service_key"
        ))
    if "staging_name_upgrade_v2" not in service_columns:
        connection.execute(text("ALTER TABLE services ADD COLUMN staging_name_upgrade_v2 BOOLEAN DEFAULT FALSE"))
        # One-time repair marker for records created before staging ownership
        # metadata existed. Exact equality to CATS' generated shape is required.
        connection.execute(text(
            "UPDATE services SET staging_original_name = service_key, staging_name_generated = TRUE "
            "WHERE lifecycle_status IN ('staged', 'active') AND name = 'Staged — ' || service_key"
        ))
        connection.execute(text("UPDATE services SET staging_name_upgrade_v2 = TRUE"))
    if "theme" not in {column["name"] for column in inspect(connection).get_columns("users") }:
        connection.execute(text("ALTER TABLE users ADD COLUMN theme VARCHAR(30) DEFAULT 'cats'"))
    if "last_login_at" not in {column["name"] for column in inspect(connection).get_columns("users") }:
        connection.execute(text("ALTER TABLE users ADD COLUMN last_login_at TIMESTAMP"))
    if "group_id" not in {column["name"] for column in inspect(connection).get_columns("user_role_assignments") }:
        connection.execute(text("ALTER TABLE user_role_assignments ADD COLUMN group_id INTEGER"))
    if "source" not in {column["name"] for column in inspect(connection).get_columns("user_role_assignments") }:
        connection.execute(text("ALTER TABLE user_role_assignments ADD COLUMN source VARCHAR(20) DEFAULT 'local'"))
    if "oidc_mapping_id" not in {column["name"] for column in inspect(connection).get_columns("user_role_assignments")}:
        connection.execute(text("ALTER TABLE user_role_assignments ADD COLUMN oidc_mapping_id INTEGER"))
    if "scope_mode" not in {column["name"] for column in inspect(connection).get_columns("oidc_claim_mappings")}:
        connection.execute(text("ALTER TABLE oidc_claim_mappings ADD COLUMN scope_mode VARCHAR(30) DEFAULT 'fixed'"))
    if "group_id" not in {column["name"] for column in inspect(connection).get_columns("portal_settings") }:
        connection.execute(text("ALTER TABLE portal_settings ADD COLUMN group_id INTEGER"))
    if "poam_id" not in {column["name"] for column in inspect(connection).get_columns("workflow_requests") }:
        connection.execute(text("ALTER TABLE workflow_requests ADD COLUMN poam_id INTEGER"))
    if "policy_finding_id" not in {column["name"] for column in inspect(connection).get_columns("workflow_requests") }:
        connection.execute(text("ALTER TABLE workflow_requests ADD COLUMN policy_finding_id INTEGER"))
    if "bulk_group_id" not in {column["name"] for column in inspect(connection).get_columns("workflow_requests") }:
        connection.execute(text("ALTER TABLE workflow_requests ADD COLUMN bulk_group_id INTEGER"))
    from .review_imports import upgrade_workflow_imports
    upgrade_workflow_imports(connection)
    if "scan_scope" not in {column["name"] for column in inspect(connection).get_columns("executions") }:
        connection.execute(text("ALTER TABLE executions ADD COLUMN scan_scope VARCHAR(20) DEFAULT 'service'"))
    image_columns = {column["name"] for column in inspect(connection).get_columns("service_images")}
    if "scan_status" not in image_columns:
        connection.execute(text("ALTER TABLE service_images ADD COLUMN scan_status VARCHAR(20) DEFAULT 'never_scanned'"))
    if "scan_job_id" not in image_columns:
        connection.execute(text("ALTER TABLE service_images ADD COLUMN scan_job_id VARCHAR(64)"))
    if "last_scanned_at" not in image_columns:
        connection.execute(text("ALTER TABLE service_images ADD COLUMN last_scanned_at TIMESTAMP"))
    if "scan_error" not in image_columns:
        connection.execute(text("ALTER TABLE service_images ADD COLUMN scan_error TEXT"))
    if "scope_image" not in {column["name"] for column in inspect(connection).get_columns("executions") }:
        connection.execute(text("ALTER TABLE executions ADD COLUMN scope_image TEXT"))
    if "service_image_id" not in {column["name"] for column in inspect(connection).get_columns("workflow_requests") }:
        connection.execute(text("ALTER TABLE workflow_requests ADD COLUMN service_image_id INTEGER"))
    if "replacement_reference" not in {column["name"] for column in inspect(connection).get_columns("workflow_requests") }:
        connection.execute(text("ALTER TABLE workflow_requests ADD COLUMN replacement_reference TEXT"))
    if "policy_finding_id" not in {column["name"] for column in inspect(connection).get_columns("poam_entries") }:
        connection.execute(text("ALTER TABLE poam_entries ADD COLUMN policy_finding_id INTEGER"))
    if "security_policy_violations" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN security_policy_violations JSON"))
    if "resource_isolation" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN resource_isolation JSON"))
    if "warnings" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN warnings JSON"))
    if "capability_preflight" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN capability_preflight JSON"))
    if "capability_bootstrap" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN capability_bootstrap JSON"))
    if "classification_reasons" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN classification_reasons JSON"))
    if "artifact_revision_id" not in {column["name"] for column in inspect(connection).get_columns("deployment_validation_runs") }:
        connection.execute(text("ALTER TABLE deployment_validation_runs ADD COLUMN artifact_revision_id INTEGER"))
    artifact_columns = {column["name"] for column in inspect(connection).get_columns("service_artifacts")}
    for column_name, definition in (
        ("parent_repository_id", "INTEGER"), ("source_type", "VARCHAR(30)"),
        ("chart_name", "VARCHAR(240)"), ("chart_version", "VARCHAR(120)"),
        ("source_metadata", "JSON"), ("last_refreshed_at", "TIMESTAMP"),
    ):
        if column_name not in artifact_columns:
            connection.execute(text(f"ALTER TABLE service_artifacts ADD COLUMN {column_name} {definition}"))
    revision_columns = {column["name"] for column in inspect(connection).get_columns("service_artifact_revisions")}
    if "source_metadata" not in revision_columns:
        connection.execute(text("ALTER TABLE service_artifact_revisions ADD COLUMN source_metadata JSON"))
    remediation_columns = {column["name"] for column in inspect(connection).get_columns("remediation_executions")}
    if "output_mode" not in remediation_columns:
        connection.execute(text("ALTER TABLE remediation_executions ADD COLUMN output_mode VARCHAR(20) DEFAULT 'publish'"))
    if "stages" not in remediation_columns:
        connection.execute(text("ALTER TABLE remediation_executions ADD COLUMN stages JSON"))
    if "retry_of_id" not in remediation_columns:
        connection.execute(text("ALTER TABLE remediation_executions ADD COLUMN retry_of_id INTEGER"))
    for column_name, definition in (
        ("source_execution_id", "INTEGER"), ("source_version_id", "INTEGER"),
        ("revision_number", "INTEGER"), ("artifact_digest", "VARCHAR(80)"),
        ("workflow_inputs", "JSON"),
        ("remediation_status", "VARCHAR(30) DEFAULT 'pending'"),
        ("delivery_status", "VARCHAR(30) DEFAULT 'not_delivered'"),
        ("verification_status", "VARCHAR(30) DEFAULT 'not_verified'"),
        ("signing_status", "VARCHAR(30) DEFAULT 'not_requested'"),
    ):
        if column_name not in remediation_columns:
            connection.execute(text(f"ALTER TABLE remediation_executions ADD COLUMN {column_name} {definition}"))
            if column_name in {"remediation_status", "delivery_status", "verification_status", "signing_status"}:
                # Historic combined statuses cannot prove any individual lifecycle.
                connection.execute(text(f"UPDATE remediation_executions SET {column_name} = 'legacy_unknown'"))
    # Conservatively link legacy WORKING rows only when their strict historical
    # reference resolves to one exact revision owned by the same service.
    legacy_working = connection.execute(text(
        "SELECT id, service_id, artifact_reference FROM deployment_validation_runs "
        "WHERE artifact_type = 'WORKING' AND artifact_revision_id IS NULL"
    )).mappings().all()
    for legacy in legacy_working:
        match = re.fullmatch(r"artifact:(\d+):r(\d+)", str(legacy["artifact_reference"] or ""))
        if not match:
            continue
        revision_id = connection.execute(text(
            "SELECT r.id FROM service_artifact_revisions r JOIN service_artifacts a ON a.id = r.artifact_id "
            "WHERE a.id = :artifact_id AND a.service_id = :service_id AND r.revision_number = :revision_number"
        ), {"artifact_id": int(match.group(1)), "service_id": legacy["service_id"], "revision_number": int(match.group(2))}).scalar_one_or_none()
        if revision_id:
            connection.execute(text("UPDATE deployment_validation_runs SET artifact_revision_id = :revision_id WHERE id = :run_id"),
                               {"revision_id": revision_id, "run_id": legacy["id"]})
    install_startup_indexes(connection)
seed_auth()


MAINTENANCE_LOCK_KEY = 0x43415453  # "CATS"


def _start_read_model_maintenance():
    """Restore derived read models after an upgrade without blocking startup.

    Loads the KEV/EPSS catalogs once (status is reported on Configuration) and
    rebuilds outdated execution summaries in small committed batches.  Readers
    stay correct meanwhile: a stale summary falls back to the authoritative
    payload.  In-memory databases (tests) are skipped.
    """
    database = engine.url.database
    if engine.url.get_backend_name() == "sqlite" and database in (None, "", ":memory:"):
        return None
    def run():
        log = logging.getLogger("cats.maintenance")

        def step(name, work):
            started = time.perf_counter()
            try:
                result = work()
            except Exception as exc:
                capture_failure(exc, component="Portal maintenance", operation=name)
                log.exception("Maintenance step %s failed; readers fall back to authoritative evidence", name)
                result = None
            log.info("maintenance_step %s", json.dumps({"step": name, "ms": round((time.perf_counter() - started) * 1000),
                                                        "result": result if isinstance(result, (int, type(None))) else None}))
            return result

        # Per process: the risk-intelligence catalogs this process serves from.
        step("intelligence", intelligence_status)
        from .database import background_bind
        lock = None
        if engine.dialect.name == "postgresql":
            # Shared, idempotent preparation runs in one process at a time;
            # other processes serve immediately and rely on reader fallbacks.
            lock = background_bind(engine).connect()
            if not lock.execute(text("select pg_try_advisory_lock(:key)"), {"key": MAINTENANCE_LOCK_KEY}).scalar():
                lock.close()
                log.info("maintenance_step %s", json.dumps({"step": "shared", "skipped": "another process holds the maintenance lock"}))
                return
        try:
            from .execution_summaries import backfill_stale_summaries
            from .evidence_reads import warm_overviews
            # Order: everything that changes source or summary data first, so
            # posture and overviews are prepared once, from settled data (their
            # writes would otherwise invalidate what was just prepared).
            step("execution_summaries", lambda: backfill_stale_summaries(SessionLocal))
            # One-time/idempotent upgrade backfills: bounded background work,
            # never part of module import or request serving.
            step("legacy_policy_findings", backfill_policy_findings)
            step("incomplete_scan_findings", backfill_incomplete_scan_findings)
            # Classification first: posture rows built afterwards count from it.
            from .finding_classification import warm as warm_classifications
            step("finding_classifications", lambda: warm_classifications(background_bind(engine)))
            step("service_posture", lambda: posture.warm(background_bind(engine)))
            step("service_overviews", lambda: warm_overviews(background_bind(engine)))
        finally:
            if lock is not None:
                try:
                    lock.execute(text("select pg_advisory_unlock(:key)"), {"key": MAINTENANCE_LOCK_KEY})
                finally:
                    lock.close()
    thread = threading.Thread(target=run, name="cats-read-model-maintenance", daemon=True)
    thread.start()
    return thread


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    from .operating_mode import is_replica
    if is_replica():
        yield
        return
    from .discovery_sources import prepare_shared_upload_root
    prepare_shared_upload_root()
    # Compose runs imports in a dedicated process. Legacy single-database
    # installations retain their startup behavior until configured to split.
    if not os.getenv('INTELLIGENCE_DATABASE_URL'):
        from .embedded_intelligence import install_package
        await asyncio.to_thread(install_package, SessionLocal)
    # Recovery is a safety obligation even when administrators disable new runs.
    validator_management.recover_operations()
    DEPLOYMENT_VALIDATION_WORKERS.submit(recover_stale_validation_runs)
    async def monitor_validators():
        while True:
            try:
                await asyncio.to_thread(validator_management.maintenance)
            except Exception as exc:
                capture_failure(exc, component="Validation", operation="validator maintenance")
                logging.getLogger(__name__).exception('Managed validator maintenance failed')
            await asyncio.sleep(30)
    monitor = asyncio.create_task(monitor_validators())
    scan_monitor = asyncio.create_task(scan_protocol.maintenance())
    _start_read_model_maintenance()
    try:
        async with preview_cleanup_lifespan(SessionLocal):
            yield
    finally:
        scan_monitor.cancel()
        try:
            await scan_monitor
        except asyncio.CancelledError:
            pass
        monitor.cancel()
        try:
            await monitor
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Continuous Assessment & Tracking System", version="2.0.0", lifespan=app_lifespan)

app.include_router(validator_management.router)
from .exchange_routes import router as exchange_router
app.include_router(exchange_router)
from .review_imports import router as review_import_router
app.include_router(review_import_router)
app.include_router(service_oci.router)
app.include_router(cyber_approvals.router)
app.include_router(continuous_approvals.router)
app.include_router(risk_routes.router)
app.include_router(discovery_routes.router)
from .topic_intake_admin import router as topic_admin_router
from .topic_intake_claims import router as topic_claim_router
app.include_router(topic_admin_router)
app.include_router(topic_claim_router)
app.include_router(discovery_distributions.router)
app.include_router(oci_admin.router)
from .oci_service_access import router as oci_service_access_router, service_pull_is_public
app.include_router(oci_service_access_router)
from .oci_pull_instructions import router as oci_pull_router
app.include_router(oci_pull_router)
app.include_router(replica_routes.router)
app.include_router(runtime_routes.router)
app.include_router(runtime_report_pages.router)
app.include_router(local_cyber_overrides.router)
app.include_router(oci_lifecycle.router)
app.include_router(artifact_catalog_routes.router)
app.include_router(patch_campaigns.router)
from .definition_routes import router as definition_router
app.include_router(definition_router)
from .account_management import router as account_router
app.include_router(account_router)
from . import access_requests
app.include_router(access_requests.router)
app.include_router(project_credentials.router)
from .jobs_view import router as jobs_router
from .export_jobs import router as export_jobs_router
app.include_router(jobs_router)
app.include_router(export_jobs_router)
app.include_router(diagnostic_routes.router)
app.include_router(audit_forward_routes.router)
app.include_router(component_log_ingest.router)
app.include_router(component_log_history.router)
app.include_router(replica_audit_reporter.router)
from .upload_limits import UploadLimitMiddleware
app.add_middleware(UploadLimitMiddleware)
# Registered once, inside GZip: it measures uncompressed response bytes (the
# payload budget) and owns the only measurement context for the request. A
# second instance would replace that context and report zero queries.
app.add_middleware(PerformanceMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=1000, compresslevel=5)
from .operating_mode import ReplicaModeMiddleware
app.add_middleware(ReplicaModeMiddleware)
snapshot_logger = logging.getLogger("cats.snapshot")
PIPELINE_MAX_REQUEST_BYTES = max(1024, int(os.getenv("CATS_PIPELINE_MAX_REQUEST_BYTES", str(16 * 1024 * 1024))))


def access_pending_response(request, db, auth):
    from . import announcements
    return templates.TemplateResponse(request, "access_directory.html", {
        "services": access_requests.service_directory(db, auth.user.id),
        "notice": announcements.current(db, auth.user.id), "csrf_token": auth.csrf_token,
    }, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


def _pending_access_response(request: Request):
    path = request.url.path
    with SessionLocal() as db:
        auth = optional_user(request, db)
        if not auth or access_requests.has_effective_access(auth):
            return None
        access_requests.register_pending_request(db, auth)
        db.commit()
        if path.startswith("/api/") or request.method != "GET":
            return JSONResponse({"detail": "Request service access at /account/access."}, status_code=403,
                                headers={"Cache-Control": "no-store"})
        return RedirectResponse("/account/access", status_code=303, headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def pending_access_gate(request: Request, call_next):
    # Keep synchronous session lookups off the event loop shared by all page requests.
    path = request.url.path
    account_action = request.method == "POST" and (
        path in {"/logout", "/account/access/service"} or re.fullmatch(r"/account/announcements/\d+/read", path))
    if request.cookies.get(SESSION_COOKIE) and not account_action and not (request.method == "GET" and path == "/account/access"):
        response = await run_in_threadpool(_pending_access_response, request)
        if response is not None:
            return response
    return await call_next(request)


@app.middleware("http")
async def pipeline_request_size_middleware(request: Request, call_next):
    path = request.url.path.removesuffix("/")
    if request.method == "POST" and (path == "/api/v1/pipeline-results"
            or re.fullmatch(r"/api/v1/amendment-assessments/[^/]+", path)):
        try:
            content_length = int(request.headers.get("content-length", "0"))
            if content_length < 0:
                raise ValueError()
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        if content_length > PIPELINE_MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "Pipeline evidence exceeds the configured request-size limit"}, status_code=413)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > PIPELINE_MAX_REQUEST_BYTES:
                return JSONResponse({"detail": "Pipeline evidence exceeds the configured request-size limit"}, status_code=413)
            body.extend(chunk)
        # Starlette's cached request wrapper replays this bounded body to the
        # downstream JSON parser, including for chunked/missing-length input.
        request._body = bytes(body)
    return await call_next(request)


@app.middleware("http")
async def snapshot_timing_middleware(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    if request.url.path in {"/", "/cybersecurity", "/api/dashboard/services", "/api/dashboard/cybersecurity"} or request.url.path.startswith("/api/dashboard/cybersecurity/services/"):
        timings = getattr(request.state, "snapshot_timings", {})
        timings["http_total_ms"] = round((time.perf_counter() - started) * 1000, 2)
        snapshot_logger.debug("service_snapshot_timing", extra={"path": request.url.path, "status": response.status_code, "timings_ms": timings})
    return response
root = Path(__file__).parent
app.mount("/static", StaticFiles(directory=root / "static"), name="static")
templates = Jinja2Templates(directory=root / "templates")
templates.env.globals["cats_deployed_version"] = deployed_version()


def _api_error_request(request: Request) -> bool:
    return request.url.path.startswith("/api/") or (
        "application/json" in request.headers.get("accept", "")
        and "text/html" not in request.headers.get("accept", "")
    )


@app.exception_handler(StarletteHTTPException)
async def expected_http_error(request: Request, exc: StarletteHTTPException):
    if _api_error_request(request):
        if exc.status_code < 400:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        return error_response(request, exc, status=exc.status_code, detail=exc.detail, headers=exc.headers)
    descriptions = {403: "You do not have permission to access this page or perform this action.",
                    404: "The requested page or item was not found."}
    # Structured errors carry a user-facing message; never stringify their
    # remaining diagnostic fields into the browser response.
    message = exc.detail.get("message") if isinstance(exc.detail, dict) else exc.detail
    detail = descriptions.get(exc.status_code, message if isinstance(message, str) else "The request could not be completed.")
    diagnostic = request_diagnostic(request, exc, status=exc.status_code, summary=detail) if exc.status_code >= 400 else None
    return templates.TemplateResponse(request, "request_error.html",
                                      {"detail": sanitize(detail), "diagnostic": public_diagnostic(diagnostic) if diagnostic else None, "home_url": request.url_for("dashboard")},
                                      status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def expected_validation_error(request: Request, exc: RequestValidationError):
    # Pydantic's input/ctx may contain submitted passwords or entire request bodies.
    errors = [{key: sanitize(value) for key, value in row.items() if key in {"type", "loc", "msg"}} for row in exc.errors()[:30]]
    if _api_error_request(request):
        return error_response(request, exc, status=422, detail=errors, context={"validation_errors": errors})
    diagnostic = request_diagnostic(request, exc, status=422,
        summary="Please check the submitted fields and try again.", context={"validation_errors": errors})
    return templates.TemplateResponse(request, "request_error.html",
                                      {"detail": "Please check the submitted fields and try again.",
                                       "diagnostic": public_diagnostic(diagnostic),
                                       "home_url": request.url_for("dashboard")}, status_code=422)


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    if _api_error_request(request):
        return error_response(request, exc, status=500, detail="The operation failed while processing your request.")
    diagnostic = request_diagnostic(request, exc, status=500)
    return templates.TemplateResponse(request, "boozled.html", {"home_url": request.url_for("dashboard"), "diagnostic": public_diagnostic(diagnostic)}, status_code=500)

# Public scan jobs retain immutable artifacts in a persistent directory.
# PostgreSQL owns durable execution and recovery state.
PUBLIC_JOB_ROOT = public_job_root()
PUBLIC_JOBS = scan_coordination.DurableJobs()
PUBLIC_PROCESSES: dict[str, subprocess.Popen] = {}
PUBLIC_JOB_LOCK = threading.Lock()
PUBLIC_WORKERS = ThreadPoolExecutor(max_workers=max(1, int(os.getenv("CATS_PUBLIC_WORKERS", "2"))))
SBOM_OUTPUT_FORMATS = {
    "syft-json": "Syft JSON",
    "cyclonedx-json": "CycloneDX JSON",
    "cyclonedx-xml": "CycloneDX XML",
    "spdx-json": "SPDX JSON",
}
CYCLONEDX_SPEC_VERSIONS = ("1.4", "1.5", "1.6")
PATCH_JOB_ROOT = Path(os.getenv("CATS_PATCH_JOB_ROOT", Path(tempfile.gettempdir()) / "cats-patch-jobs"))
PATCH_JOBS: dict[str, dict] = {}
PATCH_PROCESSES: dict[str, subprocess.Popen] = {}
PATCH_JOB_LOCK = threading.Lock()
PATCH_WORKER_URL = os.getenv("CATS_PATCH_WORKER_URL", "").rstrip("/")
PATCH_WORKER_TOKEN = os.getenv("CATS_PATCH_WORKER_TOKEN", "")
REMEDIATION_JOB_ROOT = cyber_approvals.remediation_job_root()
# Replicas never run assessment jobs and need no access to their working paths.
if not is_replica():
    for job_root in (PUBLIC_JOB_ROOT, PATCH_JOB_ROOT, REMEDIATION_JOB_ROOT):
        job_root.mkdir(parents=True, exist_ok=True)
# Remediation work is consumed exclusively by app.remediation_worker.
from . import remediation_jobs
DEPLOYMENT_VALIDATION_WORKERS = ThreadPoolExecutor(max_workers=max(1, int(os.getenv("CATS_DEPLOYMENT_VALIDATION_WORKERS", "1"))))


@lru_cache(maxsize=1024)
def _resolve_manifest_digest(reference: str) -> str | None:
    """Best-effort OCI enrichment; failure never changes assessment state."""
    if os.getenv("CATS_RESOLVE_IMAGE_DIGESTS", "true").lower() not in {"1", "true", "yes"}:
        return None
    try:
        completed = subprocess.run(
            ["docker", "manifest", "inspect", "--verbose", reference],
            capture_output=True, text=True, timeout=4, check=False,
        )
        if completed.returncode:
            return None
        candidate = json.loads(completed.stdout)
        candidates = candidate if isinstance(candidate, list) else [candidate]
        for manifest in candidates:
            if not isinstance(manifest, dict):
                continue
            digest = (manifest.get("Descriptor") or {}).get("digest") or manifest.get("digest")
            if str(digest or "").startswith("sha256:"):
                return str(digest)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def utcnow():
    return datetime.now(timezone.utc)


def aware(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def deployment_validation_enabled() -> bool:
    return os.getenv("CATS_DEPLOYMENT_VALIDATION_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}


VALIDATION_TERMINAL_STATUSES = {item.value for item in ValidationStatus} | {"FAILED", "ERROR", "CANCELLED", "TIMED_OUT"}


def deployment_validation_view(run: DeploymentValidationRun | None) -> dict | None:
    if not run:
        return None
    diagnostics = dict(run.diagnostics or {})
    if "diagnostic" in diagnostics:
        # Technical exception chains are available only through the admin center.
        diagnostics["diagnostic"] = public_diagnostic(diagnostics["diagnostic"])
    terminal_statuses = VALIDATION_TERMINAL_STATUSES
    cleanup_terminal = str(run.cleanup_status or "").upper() in {"COMPLETE", "FAILED", "NOT_REQUIRED", "NOT_ATTEMPTED", "UNKNOWN"}
    terminal = str(run.status or "").upper() in terminal_statuses and str(run.phase or "").upper() == "COMPLETE" and cleanup_terminal
    return {
        "id": run.id, "run_id": run.run_key, "run_key": run.run_key,
        "status": run.status, "phase": run.phase, "engine": run.engine,
        "artifact_type": run.artifact_type, "artifact_reference": run.artifact_reference,
        "artifact_revision_id": run.artifact_revision_id,
        "execution_key": run.execution.execution_key if run.execution else None,
        "execution_scanned_at": run.execution.scanned_at if run.execution else None,
        "static_scan_complete": run.execution.complete if run.execution else None,
        "created_at": run.created_at, "started_at": run.started_at,
        "completed_at": run.completed_at, "checked_at": run.completed_at or run.started_at or run.created_at,
        "duration_seconds": run.duration_seconds, "reason_category": run.reason_category,
        "classification": run.status, "classification_reasons": run.classification_reasons or [],
        "classification_summary": (run.diagnostics or {}).get("classification_summary") or (run.diagnostics or {}).get("classification", {}),
        "capability_assessment": capability_assessment_groups(run.capability_preflight or []),
        "reason": run.reason, "detail": run.reason,
        "failure_details": runtime_failure_details({**((run.diagnostics or {}).get("runtime_evidence") or {"events": run.events or []}), "helm_failures": (run.diagnostics or {}).get("helm_failures") or []}) if run.status != "VERIFIED" else [],
        # Security boundary violations remain preflight blocks; optional
        # resource-governance warnings are exposed separately below.
        "preflight_blocked": run.reason_category == "SECURITY_POLICY_VIOLATION" or bool(run.security_policy_violations or []),
        "cluster_name": run.cluster_name,
        "namespace": run.namespace, "cleanup_status": run.cleanup_status,
        "helm": run.helm_result or {}, "helm_result": run.helm_result or {},
        "resources": run.resource_summary or {}, "resource_summary": run.resource_summary or {},
        "conditions": run.conditions or {}, "dependencies": run.dependencies or {},
        "observed_topology": run.observed_topology or {}, "comparison": run.comparison or {},
        "events": run.events or [], "unhealthy_resources": run.unhealthy_resources or [],
        "capability_preflight": run.capability_preflight or [],
        "capability_bootstrap": run.capability_bootstrap or {},
        "security_policy_violations": run.security_policy_violations or [],
        "sandbox_sensitive_behaviors": (run.diagnostics or {}).get("sandbox_preflight", []),
        "policy_violations": run.security_policy_violations or [],
        "resource_isolation": run.resource_isolation or {},
        "warnings": run.warnings or [],
        "diagnostics": diagnostics,
        "checks": {"helm_template": (run.helm_result or {}).get("template", "NOT_ATTEMPTED"),
                   "helm_install": (run.helm_result or {}).get("install", "NOT_ATTEMPTED"),
                   "cleanup": run.cleanup_status},
        "cleanup_terminal": cleanup_terminal,
        "terminal": terminal,
        "revision": validation_revision(run),
    }


def artifact_validation_summary(run: DeploymentValidationRun | None) -> dict:
    """Small, exact-revision display summary for the Artifacts workspace."""
    if not run:
        return {"key": "not-validated", "label": "Not Validated", "symbol": "\u2014", "run_key": None}
    status = str(run.status or "").upper()
    blocked = run.reason_category == "SECURITY_POLICY_VIOLATION" or bool(run.security_policy_violations or [])
    if status == ValidationStatus.VERIFIED.value:
        key, label, symbol = "validated", "Validated", "\u2713"
    elif status == ValidationStatus.PARTIALLY_VERIFIED.value:
        key, label, symbol = "partially-validated", "Partially Validated", "\u25d0"
    elif blocked:
        key, label, symbol = "blocked", "Blocked", "!"
    elif status in {ValidationStatus.COULD_NOT_VALIDATE.value, "FAILED"}:
        key, label, symbol = "failed", "Validation Failed", "\u00d7"
    elif status in {"ERROR", "TIMED_OUT", "CANCELLED"}:
        key, label, symbol = "unable", "Unable to Validate", "!"
    elif status == ValidationStatus.NOT_ATTEMPTED.value:
        key, label, symbol = "not-validated", "Not Validated", "\u2014"
    else:
        key, label, symbol = "in-progress", "Validation In Progress", "\u2026"
    return {
        "key": key, "label": label, "symbol": symbol, "run_key": run.run_key,
        "checked_at": run.completed_at or run.started_at or run.created_at,
        "reason": run.reason,
    }


def latest_eligible_helm_execution(executions: list[Execution]) -> Execution | None:
    eligible = [execution for execution in executions if execution.scan_scope == "service" and isinstance(execution.raw_payload, dict)
                and execution.raw_payload.get("artifact_type") == "helm" and execution.raw_payload.get("helm_source_files")]
    return max(eligible, key=lambda item: aware(item.scanned_at), default=None)


def latest_architecture_execution(executions: list[Execution]) -> Execution | None:
    def has_architecture(execution: Execution) -> bool:
        payload = execution.raw_payload if isinstance(execution.raw_payload, dict) else {}
        overview = payload.get("service_overview") if isinstance(payload.get("service_overview"), dict) else {}
        return bool(overview.get("rendered_resources") or payload.get("rendered_resources") or payload.get("helm_source_files") or compose_services(payload))
    return max((item for item in executions if has_architecture(item)), key=lambda item: aware(item.scanned_at), default=None)


_REMEDIATION_PREVIEW_CACHE: "OrderedDict[tuple, tuple]" = OrderedDict()
_REMEDIATION_PREVIEW_LOCK = threading.Lock()


def _remediation_preview_cached(key, compute):
    """Small LRU for the display-only remediation preview counts.

    The key holds the evidence digest and every active policy finding field,
    so any new scan or finding change computes a fresh preview.
    """
    if key[1] is None:
        return compute()
    with _REMEDIATION_PREVIEW_LOCK:
        if key in _REMEDIATION_PREVIEW_CACHE:
            _REMEDIATION_PREVIEW_CACHE.move_to_end(key)
            return _REMEDIATION_PREVIEW_CACHE[key]
    value = compute()
    with _REMEDIATION_PREVIEW_LOCK:
        _REMEDIATION_PREVIEW_CACHE[key] = value
        while len(_REMEDIATION_PREVIEW_CACHE) > 64:
            _REMEDIATION_PREVIEW_CACHE.popitem(last=False)
    return value


def _remediation_preview_counts(db: Session, service: Service, preview_payload, preview_policy, key=None, cached_only=False):
    """Display-only counts for the Remediations tab plan preview.

    ``key`` (evidence digest plus exact active policy finding fields) enables
    the content-keyed cache; with ``cached_only`` a miss returns ``None`` so
    the caller can defer the computation instead of blocking the tab.
    """
    from .remediation_list_queries import active_image_references

    def compute_preview():
        payload = _remediation_source_payload(SimpleNamespace(raw_payload=preview_payload()))
        plan = build_plan(payload, preview_policy, "PREVIEW")
        files = payload.get("helm_source_files") or payload.get("source_files") or {}
        return ({str(item.get("original")) for item in plan.get("images", [])},
                sum(str(path).replace("\\", "/").endswith("Chart.yaml") for path in files) if isinstance(files, dict) else 0,
                sum(item.get("classification") == "AUTO-REMEDIABLE" for item in plan.get("configuration_changes", [])),
                sum(item.get("classification") == "REVIEW REQUIRED" for item in plan.get("configuration_changes", [])))
    # The preview is informational: a planner defect must never make the tab
    # (and with it POA&M, exception and candidate history) unreachable.
    preview_error = None
    try:
        if key is not None and key[1] is not None:
            if cached_only:
                with _REMEDIATION_PREVIEW_LOCK:
                    cached = _REMEDIATION_PREVIEW_CACHE.get(key)
                if cached is None:
                    return None
            plan_images, plan_charts, plan_changes, plan_review = _remediation_preview_cached(key, compute_preview)
        else:
            plan_images, plan_charts, plan_changes, plan_review = compute_preview()
    except Exception as exc:
        capture_failure(exc, component="Remediation", operation="plan preview", resource={"service_id": service.id})
        logging.getLogger("cats.remediation").exception(
            "Remediation plan preview failed", extra={"service_id": service.id})
        plan_images, plan_charts, plan_changes, plan_review = set(), 0, 0, 0
        preview_error = f"The remediation plan preview could not be built ({type(exc).__name__}). Remediation history remains available."
    preview_images = set(plan_images)
    preview_images.update(active_image_references(db, service.id))
    return {"images": len(preview_images), "charts": plan_charts,
            "configuration_changes": plan_changes, "manual_review": plan_review, "error": preview_error}


def _service_remediation_preview(db: Session, service: Service, *, cached_only=False):
    """Preview from scalar rows: active policy findings and the newest evidence
    (untracked copy), read only when the content-keyed preview is not cached."""
    from .evidence_reads import execution_payload
    from .findings_query import _rows
    preview_id = db.scalar(select(Execution.id).where(Execution.service_id == service.id)
                           .order_by(Execution.scanned_at.desc(), Execution.id.asc()).limit(1))
    preview_policy = _rows(db, PolicyFinding, PolicyFinding.service_id == service.id,
                           PolicyFinding.active.is_(True), order_by=PolicyFinding.id)
    key = (preview_id, db.scalar(select(Execution.payload_digest).where(Execution.id == preview_id)),
           tuple(tuple(sorted((k, str(v)) for k, v in vars(item).items())) for item in preview_policy))
    preview = _remediation_preview_counts(db, service, lambda: execution_payload(db, preview_id), preview_policy,
                                          key=key, cached_only=cached_only)
    return {"pending": True} if preview is None else preview


def _architecture_has_resources(payload) -> bool:
    """Whether retained evidence declares any Kubernetes resources (Architecture READY)."""
    from .execution_summaries import architecture_has_resources
    return architecture_has_resources(payload)


def latest_architecture_working_revision(db: Session, service_id: int) -> ServiceArtifactRevision | None:
    """Return the newest edited architecture subject, never an untouched copy of scan evidence."""
    return db.scalar(
        select(ServiceArtifactRevision)
        .join(ServiceArtifact)
        .where(
            ServiceArtifact.service_id == service_id,
            ServiceArtifact.artifact_type.in_(("helm", "kubernetes")),
            ServiceArtifact.lifecycle_status == "active",
            ServiceArtifactRevision.revision_label == "WORKING",
        )
        .order_by(ServiceArtifactRevision.created_at.desc(), ServiceArtifactRevision.id.desc())
        .limit(1)
    )


def _validation_audit(db: Session, run: DeploymentValidationRun, action: str, **detail) -> None:
    db.add(AuditEvent(
        action=action, target_type="deployment_validation", target_id=str(run.id),
        detail={"service_id": run.service_id, "run_key": run.run_key,
                "artifact_type": run.artifact_type, **detail},
    ))


def _new_validation_run(
    db: Session, service: Service, execution: Execution | None, *, requested_by_id: int | None = None,
    artifact_type: str = "ORIGINAL", artifact_reference: str | None = None,
    artifact_revision_id: int | None = None, source_files_override: dict[str, str] | None = None,
) -> tuple[DeploymentValidationRun, bool]:
    from .imported_services import require_local_service
    require_local_service(db, service.id)
    source_files = source_files_override if source_files_override is not None else (
        execution.raw_payload.get("helm_source_files") if execution and isinstance(execution.raw_payload, dict) else {}
    )
    enabled = deployment_validation_enabled()
    can_attempt = enabled and isinstance(source_files, dict) and bool(source_files)
    reason = None
    if not enabled:
        reason = "Deployment Validation is disabled by configuration. Static scan state remains unchanged and authoritative."
    elif not source_files:
        reason = "The scan did not retain Helm source files required for Deployment Validation."
    run = DeploymentValidationRun(
        run_key=f"DV-{uuid.uuid4().hex[:20].upper()}", service_id=service.id,
        execution_id=execution.id if execution else None, requested_by_id=requested_by_id,
        artifact_revision_id=artifact_revision_id,
        artifact_type=artifact_type, artifact_reference=artifact_reference or (execution.execution_key if execution else None),
        engine="kind", status="QUEUED" if can_attempt else ValidationStatus.NOT_ATTEMPTED.value,
        phase="QUEUED" if can_attempt else "COMPLETE", reason_category=None, reason=reason,
        cleanup_status="NOT_ATTEMPTED",
    )
    db.add(run); db.flush()
    _validation_audit(db, run, "deployment_validation.queued" if can_attempt else "deployment_validation.not_attempted", reason=reason)
    return run, can_attempt


def _validation_progress(run_id: int, phase: str) -> None:
    if phase not in {"PREFLIGHT", "RENDERING", "CREATING_CLUSTER", "INSTALLING", "WAITING_FOR_READY", "COLLECTING", "COMPARING", "CLEANING_UP", "COMPLETE"}:
        return
    actions = {
        "PREFLIGHT": ["deployment_validation.started"],
        "CREATING_CLUSTER": ["deployment_validation.cluster_creation_started"],
        "INSTALLING": ["deployment_validation.cluster_created", "deployment_validation.helm_installation_started"],
        "WAITING_FOR_READY": ["deployment_validation.helm_installation_completed"],
        "COLLECTING": ["deployment_validation.workload_readiness_completed", "deployment_validation.evidence_collection_started"],
        "COMPARING": ["deployment_validation.topology_captured"],
        "CLEANING_UP": ["deployment_validation.cleanup_started"],
    }
    with SessionLocal() as db:
        run = db.get(DeploymentValidationRun, run_id)
        from .imported_services import is_imported_service
        if not run or is_imported_service(db, run.service_id):
            return
        run.phase = phase
        if phase != "COMPLETE":
            run.status = phase
        run.updated_at = utcnow()
        if not run.started_at and phase != "COMPLETE":
            run.started_at = utcnow()
        for action in actions.get(phase, []):
            _validation_audit(db, run, action, phase=phase, cluster_name=run.cluster_name)
        db.commit()


def _run_deployment_validation(run_id: int) -> None:
    try:
        _execute_deployment_validation(run_id)
    except Exception as exc:
        logging.getLogger("cats.deployment_validation").exception("Deployment Validation setup failed", extra={"run_id": run_id})
        diagnostic = capture_failure(exc, component="Validation", operation="deployment validation setup",
            resource={"job_id": str(run_id)}, context={"failed_stage": "setup"})
        with SessionLocal() as db:
            run = db.get(DeploymentValidationRun, run_id)
            from .imported_services import is_imported_service
            if not run or run.phase == "COMPLETE" or is_imported_service(db, run.service_id):
                return
            run.status = ValidationStatus.COULD_NOT_VALIDATE.value if run.started_at else "NOT_ATTEMPTED"
            run.phase = "COMPLETE"
            run.reason_category = "INTERNAL_VALIDATION_ERROR"
            run.reason = f"Validation could not complete: {type(exc).__name__}. Open diagnostics for technical evidence and resolution."
            run.diagnostics = {**(run.diagnostics or {}), "diagnostic": diagnostic}
            run.cleanup_status = "UNKNOWN" if run.started_at else "NOT_REQUIRED"
            run.classification_reasons = [{"code": run.reason_category, "severity": "blocking", "explanation": run.reason}]
            run.completed_at = utcnow()
            run.updated_at = utcnow()
            _validation_audit(db, run, "deployment_validation.completed", status=run.status, reason_category=run.reason_category)
            db.commit()


def _execute_deployment_validation(run_id: int) -> None:
    config = ValidationConfig.from_env()
    with SessionLocal() as db:
        run = db.get(DeploymentValidationRun, run_id)
        from .imported_services import is_imported_service
        if not run or is_imported_service(db, run.service_id):
            return
        execution = db.get(Execution, run.execution_id) if run.execution_id else None
        if (not execution or not isinstance(execution.raw_payload, dict)) and not run.artifact_revision_id:
            run.status = ValidationStatus.COULD_NOT_VALIDATE.value
            run.phase = "COMPLETE"
            run.reason_category = "SOURCE_EVIDENCE_UNAVAILABLE"
            run.reason = "The source scan evidence is no longer available."
            run.classification_reasons = [{
                "code": "SOURCE_EVIDENCE_UNAVAILABLE", "severity": "blocking",
                "expected_state": "Retained Helm source evidence",
                "observed_state": "Unavailable",
                "explanation": run.reason,
            }]
            run.diagnostics = {
                "classification_summary": {
                    "expected_resources": 0, "observed_expected": 0,
                    "expected_only": 0, "runtime_generated": 0,
                    "observed_only": 0, "failed": 0,
                },
                "classification": {
                    "status": run.status, "reason_category": run.reason_category,
                    "reason_count": 1,
                },
            }
            run.completed_at = utcnow(); run.updated_at = utcnow(); db.commit()
            return
        payload = dict(execution.raw_payload) if execution and isinstance(execution.raw_payload, dict) else {}
        source_files = dict(payload.get("helm_source_files") or {})
        if run.artifact_type == "WORKING":
            revision = db.scalar(select(ServiceArtifactRevision).join(ServiceArtifact).where(
                ServiceArtifactRevision.id == run.artifact_revision_id,
                ServiceArtifact.service_id == run.service_id,
            )) if run.artifact_revision_id else None
            if not revision:
                run.status = ValidationStatus.COULD_NOT_VALIDATE.value
                run.phase = "COMPLETE"
                run.reason_category = "SOURCE_EVIDENCE_UNAVAILABLE"
                run.reason = "The exact immutable artifact revision selected for validation is unavailable. Original evidence was not substituted."
                run.completed_at = utcnow(); run.updated_at = utcnow(); db.commit()
                return
            source_files = dict(revision.files or {})
        overview = payload.get("service_overview") if isinstance(payload.get("service_overview"), dict) else {}
        declared = overview.get("rendered_resources") or payload.get("rendered_resources") or []
        configuration = get_global_configuration(db)
        remote_validator = validator_management.select_configuration(db, parse_json(configuration.get("validator_configuration"), {}), 'helm-chart')
        if not remote_validator.get("endpoint"):
            run.status = "NOT_ATTEMPTED"
            run.phase = "COMPLETE"
            run.reason_category = "VALIDATOR_UNAVAILABLE"
            run.reason = "No available validator can run this Helm validation. Check validator health, self-test, and available capacity, then retry."
            run.cleanup_status = "NOT_REQUIRED"
            run.completed_at = utcnow()
            run.updated_at = utcnow()
            _validation_audit(db, run, "deployment_validation.completed", status=run.status, reason_category=run.reason_category)
            db.commit()
            return
        service_key_for_validation = db.get(Service, run.service_id).service_key
        retained_version = db.get(ServiceVersion, execution.service_version_id) if execution and execution.service_version_id else None
        validation_service = {"id": service_key_for_validation, "version": retained_version.version if retained_version else "Unversioned"}
        trusted_cas = parse_json(configuration.get("trusted_ca_certificates"), [])
        artifact = ValidationArtifact(
            source_files=source_files, artifact_type=run.artifact_type,
            values_files=list(payload.get("helm_values_files") or []),
            declared_resources=[item for item in declared if isinstance(item, dict)],
            job_id=run.run_key, reference=run.artifact_reference,
            trusted_ca_certificates=trusted_cas if isinstance(trusted_cas, list) else [], require_helm_lifecycle=True,
        )
        cluster_name, namespace = validation_names(config, run.run_key)
        run.cluster_name = cluster_name; run.namespace = namespace; run.started_at = utcnow(); run.updated_at = utcnow()
        db.commit()
    try:
        from .deployment_bundle import build_helm_archive, file_digest
        from .validator_protocol import REQUEST_SCHEMA_VERSION
        with tempfile.TemporaryDirectory(prefix="cats-original-validation-") as transport:
            archive = Path(transport) / "prepared-helm.zip"
            build_helm_archive(archive, source_files, artifact.values_files, service=validation_service)
            declaration = {"schema_version": REQUEST_SCHEMA_VERSION, "request_id": uuid.uuid4().hex, "validation_type": "helm-chart",
                "service": validation_service, "artifact": {"reference": run.run_key, "digest": file_digest(archive)},
                "deployment": {"type": "helm"}, "validation_profile": "default"}
            result = validate_remote_artifact(remote_validator, declaration, artifact_path=archive,
                progress_callback=lambda value: _validation_progress(run_id, value))
        result["diagnostics"] = {**(result.get("diagnostics") or {}), "schrodinger": {
            key: result.get(key) for key in ("schema_version", "validator", "validation_type", "service", "artifact", "artifact_digest", "deployment", "helm", "network", "offlineVerified")},
            "evidence_scope": run.artifact_type, "source_execution_id": run.execution_id,
            "validated_at": utcnow().isoformat(), "validation_run_id": run.run_key}
    except Exception as exc:  # The optional pass must never escape into scan state.
        logging.getLogger("cats.deployment_validation").exception("Deployment Validation worker failed", extra={"run_id": run_id})
        diagnostic = capture_failure(exc, component="Validation", operation="deployment validation",
            resource={"job_id": str(run_id)}, context={"failed_stage": "validation"})
        error_reason = f"Deployment Validation encountered an internal error: {type(exc).__name__}"
        result = {
            "status": ValidationStatus.COULD_NOT_VALIDATE.value, "phase": "COMPLETE",
            "reason_category": "INTERNAL_VALIDATION_ERROR", "reason": error_reason,
            "classification_reasons": [{
                "code": "INTERNAL_VALIDATION_ERROR", "severity": "blocking",
                "expected_state": "Validation completed", "observed_state": "Internal error",
                "explanation": error_reason,
            }],
            "diagnostics": {
                "diagnostic": diagnostic,
                "classification_summary": {
                    "expected_resources": 0, "observed_expected": 0,
                    "expected_only": 0, "runtime_generated": 0,
                    "observed_only": 0, "failed": 0,
                },
                "classification": {
                    "status": ValidationStatus.COULD_NOT_VALIDATE.value,
                    "reason_category": "INTERNAL_VALIDATION_ERROR",
                    "reason_count": 1,
                },
            },
            "cleanup_status": "UNKNOWN",
        }
    with SessionLocal() as db:
        run = db.get(DeploymentValidationRun, run_id)
        from .imported_services import is_imported_service
        if not run or is_imported_service(db, run.service_id):
            return
        for field, key, default in (
            ("status", "status", ValidationStatus.COULD_NOT_VALIDATE.value), ("phase", "phase", "COMPLETE"),
            ("reason_category", "reason_category", None), ("reason", "reason", None),
            ("classification_reasons", "classification_reasons", []),
            ("helm_result", "helm_result", {}), ("resource_summary", "resource_summary", {}),
            ("conditions", "conditions", {}), ("dependencies", "dependencies", {}),
            ("capability_preflight", "capability_preflight", []), ("capability_bootstrap", "capability_bootstrap", {}),
            ("observed_topology", "observed_topology", {}), ("comparison", "comparison", {}),
            ("events", "events", []), ("unhealthy_resources", "unhealthy_resources", []),
            ("security_policy_violations", "security_policy_violations", []),
            ("resource_isolation", "resource_isolation", {}),
            ("warnings", "warnings", []),
            ("diagnostics", "diagnostics", {}), ("cluster_name", "cluster_name", run.cluster_name),
            ("namespace", "namespace", run.namespace), ("cleanup_status", "cleanup_status", "UNKNOWN"),
            ("duration_seconds", "duration_seconds", None),
        ):
            setattr(run, field, result.get(key, default))
        run.completed_at = utcnow(); run.updated_at = utcnow(); run.phase = "COMPLETE"
        # Persist reconciliation with validation so a worker restart cannot lose it.
        if run.status == ValidationStatus.VERIFIED.value:
            artifact_catalog.enqueue_recommendation_reconciliation(db, validation_run_id=run.id)
        terminal_action = {
            ValidationStatus.VERIFIED.value: "deployment_validation.verified",
            ValidationStatus.PARTIALLY_VERIFIED.value: "deployment_validation.partially_verified",
            ValidationStatus.COULD_NOT_VALIDATE.value: "deployment_validation.could_not_validate",
        }.get(run.status, "deployment_validation.completed")
        _validation_audit(db, run, terminal_action, status=run.status, reason_category=run.reason_category, cleanup_status=run.cleanup_status)
        if run.cleanup_status == "COMPLETE":
            _validation_audit(db, run, "deployment_validation.cluster_destroyed", cluster_name=run.cluster_name)
        db.commit()


def _submit_validation_run(run_id: int) -> None:
    try:
        DEPLOYMENT_VALIDATION_WORKERS.submit(_run_deployment_validation, run_id)
    except Exception as exc:
        logging.getLogger("cats.deployment_validation").exception("Deployment Validation could not be scheduled", extra={"run_id": run_id})
        diagnostic = capture_failure(exc, component="Validation", operation="schedule validation",
            resource={"job_id": str(run_id)}, context={"failed_stage": "queued"})
        with SessionLocal() as db:
            run = db.get(DeploymentValidationRun, run_id)
            from .imported_services import is_imported_service
            if run and not is_imported_service(db, run.service_id):
                run.diagnostics = {**(run.diagnostics or {}), "diagnostic": diagnostic}
                run.status = ValidationStatus.NOT_ATTEMPTED.value; run.phase = "COMPLETE"
                run.reason = "Deployment Validation could not be scheduled. Static scan results are unaffected."
                run.completed_at = utcnow(); run.updated_at = utcnow()
                _validation_audit(db, run, "deployment_validation.not_attempted", reason=run.reason)
                db.commit()


def recover_stale_validation_runs() -> None:
    """Reconcile expired attempts and retry exact-name failed cleanup."""
    config = ValidationConfig.from_env(); cutoff = utcnow() - timedelta(seconds=config.total_timeout_seconds * 2)
    terminal_statuses = tuple(VALIDATION_TERMINAL_STATUSES)
    from .imported_services import imported_service_predicate
    with SessionLocal() as db:
        runs = db.scalars(select(DeploymentValidationRun).where(
            DeploymentValidationRun.created_at < cutoff,
            ~imported_service_predicate(DeploymentValidationRun.service_id),
            or_(DeploymentValidationRun.status.not_in(terminal_statuses), DeploymentValidationRun.cleanup_status.in_(("FAILED", "UNKNOWN"))),
        )).all()
        run_ids = [run.id for run in runs]
        names = [run.cluster_name for run in runs if run.cluster_name]
    if not runs:
        return
    cleanup = cleanup_stale_clusters(names, config=config) if names else {"deleted": [], "failed": []}
    with SessionLocal() as db:
        for run in db.scalars(select(DeploymentValidationRun).where(DeploymentValidationRun.id.in_(run_ids),
                ~imported_service_predicate(DeploymentValidationRun.service_id))).all():
            cleanup_retry = run.status in terminal_statuses and run.cleanup_status in {"FAILED", "UNKNOWN"}
            if cleanup_retry:
                run.cleanup_status = "FAILED" if run.cluster_name in cleanup["failed"] else "COMPLETE"
                run.reason = "Stale ephemeral resources were removed during recovery; the original validation outcome is retained." if run.cleanup_status == "COMPLETE" else "Stale ephemeral resources still require administrator cleanup."
                run.updated_at = utcnow()
                _validation_audit(db, run, "deployment_validation.cleanup_retried", cleanup_status=run.cleanup_status)
                continue
            never_started = not run.cluster_name and not run.started_at
            diagnostic = capture_failure(RuntimeError("Validation worker stopped before completing the run"),
                component="Validation", operation="Recover stale validation run",
                resource={"service_id": run.service_id, "job_id": run.run_key},
                context={"failed_stage": run.phase, "timeout_seconds": config.total_timeout_seconds * 2})
            run.diagnostics = {**(run.diagnostics or {}), "diagnostic": diagnostic}
            run.status = ValidationStatus.NOT_ATTEMPTED.value if never_started else ValidationStatus.COULD_NOT_VALIDATE.value; run.phase = "COMPLETE"
            run.reason_category = None if never_started else ("CLEANUP_FAILURE" if run.cluster_name in cleanup["failed"] else "WORKLOAD_TIMEOUT")
            run.reason = "A queued validation could not be scheduled before the worker stopped." if never_started else "A stale validation attempt was recovered after the worker stopped unexpectedly."
            run.cleanup_status = "NOT_REQUIRED" if never_started else ("FAILED" if run.cluster_name in cleanup["failed"] else ("COMPLETE" if run.cluster_name else "NOT_REQUIRED"))
            run.completed_at = utcnow(); run.updated_at = utcnow()
            _validation_audit(db, run, "deployment_validation.stale_recovered", cleanup_status=run.cleanup_status)
        db.commit()


def cybersecurity_group(service: Service):
    """Choose the service's Cybersecurity scope for an optional bulk request."""
    groups = list(getattr(service, "groups", []) or [])
    named = [group for group in groups if "cyber" in group.name.lower()]
    if len(named) == 1:
        return named[0]
    return groups[0] if len(groups) == 1 else None


def policy_finding_values(item) -> dict:
    raw = item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
    optional_fields = ("scanner", "framework", "target", "namespace", "title", "description", "remediation", "fingerprint")
    field_limits = {"scanner": 120, "framework": 240, "namespace": 240, "title": 500, "fingerprint": 240}
    finding_name = str(raw.get("finding") or "Unknown").strip() or "Unknown"
    values = {
        "finding": finding_name[:120],
        "severity": str(raw.get("severity") or "Unknown").strip()[:30],
    }
    for field in optional_fields:
        value = raw.get(field)
        values[field] = str(value).strip() if value is not None and str(value).strip() else None
        if values[field] and field in field_limits:
            values[field] = values[field][:field_limits[field]]
    return values


def policy_finding_identity(values: dict) -> str:
    if values.get("fingerprint"):
        source = {"fingerprint": values["fingerprint"]}
    else:
        source = {
            key: values.get(key)
            for key in ("scanner", "framework", "finding", "target", "namespace")
        }
    encoded = json.dumps(source, sort_keys=True, separators=(",", ":"), ensure_ascii=True).casefold()
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def sync_policy_findings(db: Session, service: Service, items, scanned_at: datetime, complete: bool) -> None:
    existing = {
        item.identity_key: item
        for item in db.scalars(select(PolicyFinding).where(PolicyFinding.service_id == service.id))
    }
    observed = set()
    for payload_item in items:
        values = policy_finding_values(payload_item)
        identity_key = policy_finding_identity(values)
        observed.add(identity_key)
        finding = existing.get(identity_key)
        if not finding:
            finding = PolicyFinding(
                service_id=service.id, identity_key=identity_key,
                first_seen=scanned_at, episode_started=scanned_at,
                last_seen=scanned_at, active=True, **values,
            )
            db.add(finding)
            existing[identity_key] = finding
        else:
            if not finding.active:
                finding.active = True
                finding.episode_started = scanned_at
                finding.resolved_at = None
                finding.recurrence_count += 1
            finding.last_seen = scanned_at
            for field, value in values.items():
                setattr(finding, field, value)
    if complete:
        for finding in existing.values():
            if finding.active and finding.identity_key not in observed:
                finding.active = False
                finding.resolved_at = scanned_at


LEGACY_POLICY_BACKFILL_KEY = "maintenance:legacy_policy_findings_v1"


def backfill_policy_findings(*, force: bool = False) -> None:
    """Materialize the latest legacy JSON policy findings without changing evidence.

    A one-time upgrade step (recorded in portal settings), run by background
    maintenance rather than at import. Only the ``policy_findings`` element of
    each latest payload is read, never the full retained evidence.
    """
    with SessionLocal() as db:
        if not force and db.scalar(select(PortalSetting.id).where(PortalSetting.key == LEGACY_POLICY_BACKFILL_KEY)):
            return
        newest = lambda column: select(column).where(Execution.service_id == Service.id).order_by(
            Execution.scanned_at.desc(), Execution.id.desc()).limit(1).correlate(Service).scalar_subquery()
        # Ingest syncs a scan's policy findings with last_seen = its scan time,
        # so a service with such a row for its latest scan is already
        # materialized; only the others need their payload element read.
        synced = select(PolicyFinding.id).where(PolicyFinding.service_id == Service.id,
                                                PolicyFinding.last_seen >= newest(Execution.scanned_at)).correlate(Service).exists()
        from .imported_services import imported_service_predicate
        services = db.execute(select(Service.id, newest(Execution.id).label("execution_id")).where(
            ~synced, ~imported_service_predicate(Service.id))).all()
        for offset in range(0, len(services), 32):
            ids = [row.execution_id for row in services[offset:offset + 32] if row.execution_id]
            for latest in db.execute(select(Execution.service_id, Execution.scanned_at,
                                            Execution.raw_payload["policy_findings"].label("items")).where(Execution.id.in_(ids))):
                items = latest.items if isinstance(latest.items, list) else []
                if items:
                    sync_policy_findings(db, SimpleNamespace(id=latest.service_id), items, latest.scanned_at, complete=False)
            db.commit()
        if db.scalar(select(PortalSetting.id).where(PortalSetting.key == LEGACY_POLICY_BACKFILL_KEY)) is None:
            db.add(PortalSetting(key=LEGACY_POLICY_BACKFILL_KEY, value=utcnow().isoformat()))
            db.commit()


def restore_generated_staging_name(service: Service) -> bool:
    """Restore a name only when CATS recorded that it generated the staging label."""
    if not service.staging_name_generated or not service.staging_original_name:
        return False
    changed = service.name != service.staging_original_name
    service.name = service.staging_original_name
    service.staging_original_name = None
    service.staging_name_generated = False
    return changed


def reconcile_generated_active_names() -> int:
    """One-way startup repair for active services affected by the old promotion bug."""
    restored = 0
    with SessionLocal() as db:
        from .imported_services import imported_service_predicate
        services = db.scalars(select(Service).where(
            Service.lifecycle_status == "active", Service.staging_name_generated.is_(True),
            ~imported_service_predicate(Service.id),
        )).all()
        for service in services:
            previous_name = service.name
            if not restore_generated_staging_name(service):
                continue
            db.add(AuditEvent(
                action="service.name_restored", target_type="service", target_id=str(service.id),
                detail={"service_id": service.id, "reason": "generated_staging_name_reconciliation",
                        "previous_name": previous_name, "name": service.name},
            ))
            restored += 1
        if restored:
            db.commit()
    return restored


reconcile_generated_active_names()


def promote_staged_services_with_evidence() -> int:
    """Repair staged records that were populated before lifecycle promotion existed.

    Staging is an empty pre-ingest state. A service that already has an
    execution, finding, policy finding, or image is no longer staged, even if
    the original ingest happened before the automatic promotion logic.
    """
    promoted = 0
    with SessionLocal() as db:
        from .imported_services import imported_service_predicate
        services = db.scalars(
            select(Service)
            .where(Service.lifecycle_status == "staged", ~imported_service_predicate(Service.id))
            .options(
                selectinload(Service.executions),
                selectinload(Service.findings),
                selectinload(Service.policy_findings),
                selectinload(Service.images),
            )
        ).all()
        for service in services:
            if not (service.executions or service.findings or service.policy_findings or service.images):
                continue
            previous_name = service.name
            restore_generated_staging_name(service)
            service.lifecycle_status = "active"
            db.add(AuditEvent(
                action="service.promoted", target_type="service", target_id=str(service.id),
                detail={"service_id": service.id, "reason": "existing_ingested_evidence",
                        "previous_name": previous_name, "name": service.name},
            ))
            promoted += 1
        if promoted:
            db.commit()
    return promoted


promote_staged_services_with_evidence()


def optional_form_datetime(value: str, field_name: str) -> datetime | None:
    if not value.strip():
        return None
    try:
        return aware(datetime.fromisoformat(value.strip()))
    except ValueError as exc:
        raise HTTPException(422, detail=f"{field_name} must be a valid date and time") from exc


def excel_datetime(value):
    return aware(value).astimezone(timezone.utc).replace(tzinfo=None) if value else None


def page_context(auth: AuthContext, **values):
    from .topic_intake_claims import may_view_unclaimed, scope_user_session
    from .imported_services import is_imported_service
    from sqlalchemy.orm import object_session
    view = values.get("view") or {}
    service = values.get("service") or (view.get("service") if isinstance(view, dict) else getattr(view, "service", None))
    imported = False
    service_id = service.get("id") if isinstance(service, dict) else getattr(service, "id", None)
    header = values.pop("_findings_header", None)
    if header is not None and service_id == header.Service.id:
        imported = header.imported
    elif service_id is not None:
        service_db = next((object_session(item) for item in (service, auth.user)
                           if getattr(item, "_sa_instance_state", None) is not None
                           and object_session(item) is not None), None)
        if service_db is None:
            with SessionLocal() as service_db:
                imported = is_imported_service(service_db, service_id)
        else:
            imported = is_imported_service(service_db, service_id)
    values["imported_service"] = imported
    values["read_only"] = is_replica() or imported
    # Keep the global navigation useful without making each individual page
    # route calculate workflow state.  The count is limited to pending
    # requests for services visible to the signed-in account.
    pending_request_count = 0
    pending_poam_count = 0
    actionable_notifications = []
    announcement = None
    try:
        allowed_services = auth.accessible_service_ids("service.view")
        # Navigation shares the request's scoped connection. Under load, taking
        # a second connection here would make page readers wait on each other.
        request_db = object_session(auth.user) if hasattr(auth.user, "_sa_instance_state") else None
        with (nullcontext(request_db) if request_db is not None else SessionLocal()) as nav_db:
            scope_user_session(nav_db)
            announcement = announcements.current(nav_db, auth.user.id)
            request_query = select(
                WorkflowRequest.request_type, WorkflowRequest.service_id,
                WorkflowRequest.requested_by_id, Service.name, WorkflowRequest.id,
                WorkflowRequest.import_batch_id,
            ).join(Service, Service.id == WorkflowRequest.service_id).where(WorkflowRequest.status == "pending")
            if allowed_services is not None:
                request_query = request_query.where(
                    WorkflowRequest.service_id.in_(allowed_services)
                )
            permission_by_type = {"exception": "exception.review", "poam": "poam.review", "poam_update": "poam.review", "poam_complete": "poam.review", "poam_reopen": "poam.review", "archive": "archive.review", "image_remove": "archive.review", "image_replace": "archive.review"}
            pending_items = nav_db.execute(request_query).all()
            import_notifications = {}
            for item in pending_items:
                if item.requested_by_id == auth.user.id:
                    continue
                permission = permission_by_type.get(item.request_type, "exception.review")
                if not auth.has(permission, item.service_id):
                    continue
                if item.import_batch_id:
                    notification = import_notifications.get(item.import_batch_id)
                    if notification is None:
                        notification = {"label": "Imported entries awaiting review", "service": item.name or "Service",
                                        "href": f"/requests?batch_id={item.import_batch_id}", "count": 0}
                        import_notifications[item.import_batch_id] = notification
                        actionable_notifications.append(notification)
                    notification["count"] += 1
                else:
                    actionable_notifications.append({"label": item.request_type.replace("_", " ").title(), "service": item.name or "Service", "href": f"/requests#request-{item.id}"})
            access_notifications = []
            for item in access_requests.list_pending_requests(nav_db, auth):
                requester = item["display_name"] or item["username"]
                name = f"{requester} · {item['service_name']}" if item.get("service_name") else requester
                access_notifications.append({"label": "Access requested", "service": name, "href": "/admin#access-requests"})
            from .runtime_application_routes import runtime_notifications
            actionable_notifications = (access_notifications + runtime_notifications(nav_db, auth)
                + continuous_approvals.notifications(nav_db, auth)
                + artifact_catalog_routes.replacement_notifications(nav_db, auth)
                + actionable_notifications)
            pending_request_count = len(actionable_notifications)
            # The pending rows already use the same status and service scope
            # as the navigation count, so counting them in memory avoids a
            # second query against workflow_requests.
            pending_poam_count = sum(str(item.request_type).startswith("poam") for item in pending_items)
            cache_scope_value = cache_scope(auth.session.id, auth.user.id, current_authorization_revision(nav_db))
    except Exception:
        # Navigation must never prevent a page from rendering if an older
        # deployment is still applying its database migrations.
        pending_request_count = 0
        # An unknown revision must never share a partition with a known one.
        cache_scope_value = f"uncached-{uuid.uuid4().hex}"
    return {
        "may_claim_accounts": access_requests.is_cybersecurity(auth),
        "may_view_unclaimed": may_view_unclaimed(auth),
        "may_manage_storage": may_run_setup(auth),
        "may_manage_topic_sources": not is_replica() and auth.can_manage_group(None),
        "may_manage_accounts": auth.has("user.manage") or access_requests.is_cybersecurity(auth),
        "may_manage_risk_policy": any(a.service_id is None and "config.manage" in (a.role.permissions or []) for a in auth.effective_assignments),
        "current_user": auth.user,
        "cache_scope": cache_scope_value,
        "session_identity": session_identity(auth.session.id, auth.user.id) if getattr(auth, "session", None) else "",
        "csrf_token": auth.csrf_token,
        "can": auth.has,
        "may_view_diagnostics": diagnostic_routes.may_view_diagnostics(auth),
        "themes": THEMES,
        "pending_request_count": pending_request_count,
        "pending_poam_count": pending_poam_count,
        "actionable_notifications": actionable_notifications[:8],
        "announcement": announcement,
        **values,
    }


CONFIG_DEFAULTS = {
    "overdue_days": "90",
    "hardening_overdue_days": "90",
    "hardening_noncompliant": "true",
    poam_compliance.SETTING: "false",
    "warning_days": "14",
    "exception_max_days": "365",
    "skipped_images_incomplete": "true",
    "incomplete_noncompliant": "true",
    "kev_enabled": "true",
    "kev_noncompliant": "true",
    "epss_enabled": "true",
    "epss_threshold": "0.90",
    "epss_rules": '[{"severity":"Critical","threshold":0.90,"noncompliant":true},{"severity":"High","threshold":0.80,"noncompliant":true},{"severity":"Medium","threshold":0.95,"noncompliant":true}]',
    "minimum_severity": "None",
    "compliance_mode": "raw",
    "raw_due_rules": '[{"severity":"Critical","days":30},{"severity":"High","days":60},{"severity":"Medium","days":90},{"severity":"Low","days":120}]',
    "display_timezone": "UTC",
    "date_format": "%d %b %Y",
    "time_format": "%H:%M UTC",
    "log_level": "INFO",
    "audit_retention_days": "365",
    "identity_mode": "local",
    "trusted_ca_certificates": "[]",
    "repository_policies": "{}",
    "os_definitions": "{}",
    "oidc_configuration": "{}",
    "oci_registries": "[]",
    "image_signing": "{}",
    "validator_configuration": "{}",
    "cyber_warning_policy": '{"critical_high":true,"kev":true,"watchlist":true,"poam":true,"kind":true,"missing_evidence":true}',
    "remediation_enabled": "false",
    "security_data_auto_refresh": "true",
}

# These settings describe the CATS runtime itself.  They are intentionally
# global; service/group governance remains scoped in configuration_for_service
# and the policy pages.
GLOBAL_CONFIGURATION_KEYS = {
    "display_timezone", "date_format", "time_format", "identity_mode",
    "trusted_ca_certificates", "repository_policies", "os_definitions", "log_level",
    "oidc_configuration", "oci_registries", "image_signing",
    "validator_configuration",
    "cyber_warning_policy",
    "remediation_enabled", "security_data_auto_refresh",
}

DISPLAY_TIMEZONE_FALLBACKS = (
    "UTC", "America/New_York", "America/Chicago", "America/Denver",
    "America/Los_Angeles", "Europe/London", "Europe/Paris", "Asia/Tokyo",
)


def supported_display_timezones() -> list[str]:
    zones = sorted(zone for zone in available_timezones() if "/" in zone or zone == "UTC")
    return zones or list(DISPLAY_TIMEZONE_FALLBACKS)


def scoped_setting_key(key: str, group_id: int | None = None) -> str:
    return f"group:{group_id}:{key}" if group_id is not None else key


def get_configuration(db: Session, group_id: int | None = None) -> dict[str, str]:
    configuration = dict(CONFIG_DEFAULTS)
    for setting in db.scalars(select(PortalSetting).where(PortalSetting.group_id.is_(None) if group_id is None else PortalSetting.group_id == group_id)):
        if group_id is None and setting.group_id is None and not setting.key.startswith("group:"):
            configuration[setting.key] = setting.value
        elif group_id is not None and setting.group_id == group_id:
            configuration[setting.key.split(":", 2)[-1]] = setting.value
    return configuration


def get_global_configuration(db: Session) -> dict[str, str]:
    """Return runtime configuration and safely promote legacy group values.

    Older deployments stored runtime settings under group scopes.  We retain
    those rows for audit/history, but promote the first deterministic value to
    the global key so changing the UI scope cannot silently discard it.
    """
    settings = db.scalars(select(PortalSetting)).all()
    configuration = dict(CONFIG_DEFAULTS)
    configuration.update({setting.key: setting.value for setting in settings
                          if setting.group_id is None and not setting.key.startswith("group:")})
    global_keys = {
        setting.key for setting in settings if setting.group_id is None
    }
    migrated = False
    for key in GLOBAL_CONFIGURATION_KEYS:
        if key in global_keys:
            continue
        legacy = sorted(
            (setting for setting in settings
             if setting.group_id is not None and setting.key.split(":", 2)[-1] == key and setting.value not in (None, "")),
            key=lambda setting: (setting.group_id or 0, setting.id or 0),
        )
        if legacy:
            source = legacy[0]
            setting = PortalSetting(key=key, group_id=None, value=source.value,
                                    updated_by_id=source.updated_by_id, updated_at=utcnow())
            db.add(setting)
            configuration[key] = source.value
            migrated = True
    if migrated:
        db.commit()
    return configuration


def remediation_enabled(db: Session) -> bool:
    return get_global_configuration(db).get("remediation_enabled") == "true"


def configuration_for_service(db: Session, service: Service, header=None) -> dict[str, str]:
    """Apply the sole owning group's policies; legacy conflicts remain readable."""
    from .imported_services import uses_imported_evidence
    if header is not None and header.Service is service:
        imported = is_replica() or header.imported
    else:
        imported = uses_imported_evidence(db, service.id)
    if imported:
        from .replica_findings import configuration
        return configuration(db, service.id, CONFIG_DEFAULTS)
    configuration = get_configuration(db, None)
    for group_id in ([service.groups[0].id] if len(service.groups) == 1 else []):
        for setting in db.scalars(select(PortalSetting).where(PortalSetting.group_id == group_id)):
            key = setting.key.split(":", 2)[-1]
            # Runtime settings are global. Ignore legacy group-scoped copies so
            # old rows cannot override the instance-wide configuration.
            if key in GLOBAL_CONFIGURATION_KEYS:
                continue
            configuration[key] = setting.value
    return configuration


def configurations_for_services(
    db: Session,
    services: list[Service],
    global_configuration: dict[str, str] | None = None,
) -> dict[int, dict[str, str]]:
    """Resolve service configuration overrides in bulk.

    The Services overview renders several services in one request. Loading
    the same global settings and then querying each service's groups inside
    the render loop created a database round trip per service. Fetch the
    relevant group settings once and apply the same deterministic override
    rules in memory instead.
    """
    base = dict(global_configuration) if global_configuration is not None else get_configuration(db)
    group_ids = sorted({service.groups[0].id for service in services if len(service.groups) == 1})
    settings_by_group: dict[int, list[PortalSetting]] = {group_id: [] for group_id in group_ids}
    if group_ids:
        for setting in db.scalars(
            select(PortalSetting).where(PortalSetting.group_id.in_(group_ids))
        ):
            settings_by_group.setdefault(setting.group_id, []).append(setting)

    resolved: dict[int, dict[str, str]] = {}
    from .imported_services import imported_service_ids
    imported_ids = ({service.id for service in services} if is_replica()
                    else imported_service_ids(db, [service.id for service in services]))
    for service in services:
        if service.id in imported_ids:
            from .replica_findings import configuration as imported_configuration
            resolved[service.id] = imported_configuration(db, service.id, CONFIG_DEFAULTS)
            continue
        configuration = dict(base)
        for group_id in ([service.groups[0].id] if len(service.groups) == 1 else []):
            for setting in settings_by_group.get(group_id, []):
                key = setting.key.split(":", 2)[-1]
                if key in GLOBAL_CONFIGURATION_KEYS:
                    continue
                configuration[key] = setting.value
        resolved[service.id] = configuration
    return resolved


def manageable_groups(db: Session, auth: AuthContext) -> list[Group]:
    from .access_requests import authorized_claim_groups
    if auth.has("user.manage"):
        return list(db.scalars(select(Group).order_by(Group.name)))
    return authorized_claim_groups(db, auth)


def require_account_operator(auth: AuthContext = Depends(require_user)) -> AuthContext:
    from .access_requests import can_manage_accounts
    if not can_manage_accounts(auth) and not auth.has("role.manage"):
        raise HTTPException(403, detail="Account management access required")
    return auth


def scoped_assignment_visible(assignment: UserRoleAssignment, group_ids: set[int]) -> bool:
    if assignment.group_id is not None:
        return assignment.group_id in group_ids
    return bool(assignment.service and assignment.service.groups
                and {g.id for g in assignment.service.groups} <= group_ids)


def scoped_role_allowed(auth: AuthContext, role: Role, group_id: int, *, to_self: bool = False) -> bool:
    permissions = set(role.permissions or [])
    if permissions & APPLICATION_PERMISSIONS:
        if role.name not in {"Assessor", "Cybersecurity"} or not access_requests.is_canonical_role(role, role.name):
            return False
    assignments = [a for a in auth.effective_assignments if a.service_id is None and a.group_id in (None, group_id)]
    return (bool(permissions) and permissions <= PERMISSIONS.keys()
            and access_requests.may_delegate_scoped_permissions(role, assignments, to_self=to_self))


def may_remove_scoped_assignment(auth: AuthContext, assignment: UserRoleAssignment, group_ids: set[int]) -> bool:
    group_id = assignment.group_id
    if group_id is not None:
        return group_id in group_ids and scoped_role_allowed(auth, assignment.role, group_id)
    if (assignment.source != "local" or assignment.service is None or not assignment.role.system
            or assignment.role.name not in access_requests.CLAIM_ROLE_NAMES):
        return False
    # Recheck every current owner, using the same boundary as service approval.
    owners = assignment.service.groups
    return bool(owners) and all(group.id in group_ids and scoped_role_allowed(auth, assignment.role, group.id)
                                for group in owners)


def requested_group_scope(group_id: str | int | None, db: Session, auth: AuthContext) -> int | None:
    try:
        selected = int(group_id) if group_id not in (None, "", "global") else None
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, detail="Invalid group scope") from exc
    if selected is None and auth.can_manage_group(None):
        return None
    if selected is None or not auth.can_manage_group(selected):
        raise HTTPException(403, detail="You cannot administer this group scope")
    return selected


def require_config_scope(request: Request, auth: AuthContext = Depends(require_user)) -> AuthContext:
    """Authorize global or group-scoped administration before form parsing."""
    raw_group = request.query_params.get("group_id")
    try:
        group_id = int(raw_group) if raw_group else None
    except ValueError as exc:
        raise HTTPException(422, detail="Invalid group scope") from exc
    if group_id is None and auth.can_manage_group(None):
        return auth
    if group_id is None or not auth.can_manage_group(group_id):
        raise HTTPException(403, detail="You cannot administer this group scope")
    return auth


def require_global_config_scope(auth: AuthContext = Depends(require_user)) -> AuthContext:
    if not auth.can_manage_group(None):
        raise HTTPException(403, detail="Only global administrators may change runtime configuration")
    return auth


def may_run_setup(auth: AuthContext) -> bool:
    return (not is_replica() and not auth.user.must_change_password
            and auth.can_manage_group(None) and auth.has("role.manage"))


def require_initial_setup(auth: AuthContext = Depends(require_global_config_scope)) -> AuthContext:
    if not may_run_setup(auth):
        raise HTTPException(403, detail="Initial setup requires a global administrator with a permanent password")
    return auth


def _setup_destination(db: Session, auth: AuthContext, destination: str = "/") -> str:
    if destination == "/" and may_run_setup(auth):
        step = db.scalar(select(PortalSetting.value).where(PortalSetting.key == "initial_setup"))
        if step in INITIAL_SETUP_STEPS:
            return "/admin/initial-setup"
    return destination


def _json_setting(configuration: dict, key: str, fallback):
    value = parse_json(configuration.get(key), fallback)
    return value if isinstance(value, type(fallback)) else fallback


def configured_oidc(configuration: dict) -> dict:
    value = _json_setting(configuration, "oidc_configuration", {})
    if not isinstance(value, dict):
        value = {}
    safe = {key: str(value.get(key) or "") for key in (
        "provider_name", "issuer", "client_id", "scopes", "username_claim",
        "email_claim", "groups_claim", "roles_claim", "redirect_uri",
        "post_logout_redirect_uri", "browser_issuer",
    )}
    safe["client_secret_configured"] = secret_configured(str(value.get("client_secret") or ""))
    return safe


def configured_registries(configuration: dict) -> list[dict]:
    value = _json_setting(configuration, "oci_registries", [])
    if not isinstance(value, list):
        return []
    result = []
    for item in value:
        if not isinstance(item, dict):
            continue
        endpoint = str(item.get("endpoint") or "").strip().rstrip("/")
        namespace = str(item.get("namespace") or "").strip().strip("/")
        parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        resolved_path = "/".join(part for part in (parsed.netloc, namespace) if part)
        result.append({
            "id": str(item.get("id") or ""),
            "display_name": str(item.get("display_name") or item.get("endpoint") or "Registry"),
            "endpoint": endpoint,
            "namespace": namespace,
            "resolved_path": resolved_path,
            "auth_mode": str(item.get("auth_mode") or "none"),
            "username": str(item.get("username") or ""),
            "secret_configured": secret_configured(str(item.get("password") or "")),
            "status": str(item.get("status") or "Not tested"),
            "status_detail": str(item.get("status_detail") or ""),
            "use_for_remediation": item.get("use_for_remediation") is True,
        })
    return result


def _configured_registry_for_image(reference: str, registries: list[dict]) -> dict | None:
    """Find centrally configured connection settings for an OCI image host."""
    try:
        host = registry_host(reference).lower()
    except ValueError:
        return None
    for registry in registries:
        if not isinstance(registry, dict):
            continue
        endpoint = str(registry.get("endpoint") or "").strip()
        parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        if (parsed.netloc or "").lower() == host:
            return registry
    return None


def configured_ca_bundle(configuration: dict) -> str | None:
    """Return administrator-added PEM trust material without replacing system trust."""
    certificates = _json_setting(configuration, "trusted_ca_certificates", [])
    pem = [str(item.get("pem") or "") for item in certificates if isinstance(item, dict)]
    value = "\n".join(item for item in pem if "BEGIN CERTIFICATE" in item)
    return value + ("\n" if value else "") or None


def _validate_endpoint(value: str) -> str:
    raw = value.strip().rstrip("/")
    if "://" not in raw:
        raw = f"https://{raw}"
    try:
        parsed = urllib.parse.urlparse(raw)
        port = parsed.port
    except ValueError:
        raise HTTPException(422, detail="Invalid registry host or port") from None
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or port == 0 or parsed.netloc.endswith(":")
            or not raw.isprintable() or any(c.isspace() for c in raw) or "\\" in raw):
        raise HTTPException(422, detail="Registry endpoint must be an HTTP or HTTPS URL")
    if parsed.username is not None or "?" in raw or "#" in raw:
        raise HTTPException(422, detail="Keep credentials, query strings and fragments out of the registry endpoint")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


def configured_time(
    value,
    include_time: bool = False,
    configuration: dict[str, str] | None = None,
) -> str:
    if not value:
        return ""
    try:
        if configuration is None:
            with SessionLocal() as db:
                configuration = get_configuration(db)
        zone = ZoneInfo(configuration.get("display_timezone", "UTC"))
        date_pattern = configuration.get("date_format", "%d %b %Y")
        if include_time:
            pattern = f"{date_pattern}, {configuration.get('time_format', '%H:%M UTC')}"
        else:
            pattern = date_pattern
        return aware(value).astimezone(zone).strftime(pattern)
    except Exception:
        return aware(value).strftime("%d %b %Y, %H:%M UTC" if include_time else "%d %b %Y")


templates.env.globals["cats_date"] = lambda value, configuration=None: configured_time(value, configuration=configuration)
templates.env.globals["cats_datetime"] = lambda value, configuration=None: configured_time(value, include_time=True, configuration=configuration)


def check_csrf(auth: AuthContext, supplied: str):
    if not secrets.compare_digest(auth.csrf_token, supplied):
        raise HTTPException(403, detail="Invalid CSRF token")


def active_exception(finding: Finding, now: datetime):
    return next((e for e in finding.exceptions if not e.revoked_at and aware(e.starts_at) <= now < aware(e.expires_at)), None)


def archive_state(service: Service):
    latest = max(service.archive_events, key=lambda event: aware(event.created_at), default=None)
    return latest if latest and latest.action == "archive" else None


def service_lifecycle(service: Service) -> str:
    """Return the lifecycle used by the shared service snapshot filters."""
    if archive_state(service):
        return "archived"
    status = str(getattr(service, "lifecycle_status", "active") or "active").lower()
    return status if status in {"active", "staged", "unclaimed"} else "active"


def workbook_response(workbook: Workbook, filename: str):
    output = BytesIO()
    workbook.save(output)
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def service_view(service: Service, now: datetime, configuration: dict[str, str] | None = None):
    configuration = configuration or CONFIG_DEFAULTS
    from sqlalchemy.orm import object_session
    from .replica_findings import evidence_time
    now = evidence_time(configuration, now)
    if hasattr(service, '_sa_instance_state'):
        poams, policy_poams = poam_compliance.for_service(object_session(service), service.id, configuration, now)
    else:
        poams, policy_poams = getattr(service, '_approved_poams', ({}, {}))
    captured_findings = configuration.get('_replica_findings')
    overdue_days = max(1, int(configuration.get("overdue_days", "90")))
    warning_days = max(1, int(configuration.get("warning_days", "14")))
    active_all = [f for f in service.findings if f.active]
    resolved = [f for f in service.findings if not f.active]
    vulnerability_exceptions = {f.id: active_exception(f, now) for f in active_all}
    try:
        raw_due_rules = json.loads(configuration.get("raw_due_rules", "[]"))
    except (TypeError, ValueError):
        raw_due_rules = []
    raw_due_by_severity = {str(rule.get("severity", "")).lower(): max(1, int(rule.get("days", overdue_days))) for rule in raw_due_rules}
    def due_days_for(finding):
        return raw_due_by_severity.get(finding.severity.lower(), overdue_days) if configuration.get("compliance_mode") == "raw" else overdue_days
    due_dates = {f.id: aware(f.episode_started) + timedelta(days=due_days_for(f)) for f in active_all}
    overdue = [f for f in active_all if now >= due_dates[f.id] and not vulnerability_exceptions[f.id] and f.id not in poams]
    warning_items = []
    warning_cutoff = now + timedelta(days=warning_days)
    for finding in active_all:
        exception = vulnerability_exceptions[finding.id]
        due_date = due_dates[finding.id]
        if not exception and now < due_date <= warning_cutoff:
            warning_items.append({"type": "CVE", "item": finding.cve, "reason": "Due date approaching", "due": due_date,
                                  "href": f"/services/{service.service_key}/findings/{finding.id}"})
        elif exception and now < aware(exception.expires_at) <= warning_cutoff:
            warning_items.append({"type": "Exception", "item": finding.cve, "reason": "Exception expires soon", "due": aware(exception.expires_at),
                                  "href": f"/services/{service.service_key}/findings/{finding.id}"})
    current_executions = [e for e in view_executions(service.executions, configuration) if
                          '_replica_execution_id' in configuration or service.current_version_id is None
                          or e.service_version_id == service.current_version_id]
    last_execution = max((aware(e.scanned_at) for e in current_executions), default=None)
    latest_execution = max(current_executions, key=lambda e: (aware(e.scanned_at), e.id), default=None)
    version = (service.current_version.version if service.current_version else None) or service.manual_version or (latest_execution.raw_payload.get("service", {}).get("version") if latest_execution else None)
    skipped_images = latest_execution.raw_payload.get("skipped_images", []) if latest_execution else []
    skipped_charts = latest_execution.raw_payload.get("skipped_charts", []) if latest_execution else []
    policy_active_all = [finding for finding in service.policy_findings if finding.active]
    hardening_overdue_days = max(1, int(configuration.get("hardening_overdue_days", "90")))
    hardening_noncompliant = configuration.get("hardening_noncompliant", "true") == "true"
    policy_due_dates = {
        finding.id: aware(finding.episode_started) + timedelta(days=hardening_overdue_days)
        for finding in policy_active_all
    }


    policy_exceptions = {finding.id: active_exception(finding, now) for finding in policy_active_all}
    policy_excepted = [finding for finding in policy_active_all if policy_exceptions[finding.id]]
    policy_noncompliant = [
        finding for finding in policy_active_all
        if hardening_noncompliant and not policy_exceptions[finding.id] and finding.id not in policy_poams
        and now >= policy_due_dates[finding.id]
    ]
    policy_noncompliant_ids = {finding.id for finding in policy_noncompliant}
    policy_findings = [
        finding for finding in policy_active_all
        if not policy_exceptions[finding.id] and finding.id not in policy_noncompliant_ids
    ]
    policy_resolved = [finding for finding in service.policy_findings if not finding.active]
    poam_active = [entry for entry in service.poam_entries if entry.status == "active"]
    latest_payload = latest_execution.raw_payload if latest_execution and isinstance(latest_execution.raw_payload, dict) else {}
    missing_evidence = normalize_overview(
        latest_payload.get("service_overview") or {},
        skipped_images=skipped_images or [], skipped_charts=skipped_charts or [],
        incomplete=bool(latest_execution and not latest_execution.complete),
        digest_resolver=None,
    )["missing_evidence"]
    incomplete = bool(latest_execution and (not latest_execution.complete or missing_evidence))
    try:
        epss_rules = json.loads(configuration.get("epss_rules", "[]"))
    except (TypeError, ValueError):
        epss_rules = []
    if not epss_rules:
        epss_rules = [{"severity": "Any", "threshold": float(configuration.get("epss_threshold", "0.90")), "noncompliant": True}]
    compliance_mode = configuration.get("compliance_mode", "risk_based")
    # Raw mode evaluates every fixable finding. Risk-based mode first builds the
    # overlay-visible set from KEV, EPSS, and minimum-severity matches; age only
    # determines when a visible finding becomes non-compliant.
    risk_eligible = set(f.id for f in active_all) if compliance_mode == "raw" else set()
    risk_findings = set(f.id for f in overdue) if compliance_mode == "raw" else set()
    risk_metadata_by_finding = {}
    severity_rank = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    minimum_severity = configuration.get("minimum_severity", "None").lower()
    if compliance_mode != "raw" and minimum_severity in severity_rank:
        severity_matches = {
            finding.id for finding in active_all
            if severity_rank.get(finding.severity.lower(), 0) >= severity_rank[minimum_severity]
        }
        risk_eligible.update(severity_matches)
        risk_findings.update(
            finding.id for finding in active_all
            if finding.id in severity_matches and now >= due_dates[finding.id]
            and not vulnerability_exceptions[finding.id]
        )
    for finding in active_all:
        observation = max(finding.observations, key=lambda item: item.id, default=None)
        evidence = observation.evidence if observation else {}
        if captured_findings is not None:
            captured = captured_findings.get(finding.id, {})
            kev, epss = captured.get('kev', False), captured.get('epss')
        else:
            kev, epss = observation_risk(evidence, risk_metadata(finding.cve))
        epss = epss if epss is not None else 0
        risk_metadata_by_finding[finding.id] = {"kev": kev, "epss": epss}
        if compliance_mode != "raw" and configuration.get("kev_enabled") == "true" and kev:
            risk_eligible.add(finding.id)
            if configuration.get("kev_noncompliant") == "true" and now >= due_dates[finding.id] and not vulnerability_exceptions[finding.id]:
                risk_findings.add(finding.id)
        if compliance_mode != "raw" and configuration.get("epss_enabled") == "true" and epss is not None and now >= due_dates[finding.id] and not vulnerability_exceptions[finding.id]:
            for rule in epss_rules:
                severity = str(rule.get("severity", "Any")).lower()
                threshold = float(rule.get("threshold", 1))
                if severity in {"any", finding.severity.lower()} and epss >= threshold:
                    risk_eligible.add(finding.id)
                    if bool(rule.get("noncompliant", True)):
                        risk_findings.add(finding.id)
                    break
        elif compliance_mode != "raw" and configuration.get("epss_enabled") == "true" and epss is not None:
            for rule in epss_rules:
                severity = str(rule.get("severity", "Any")).lower()
                threshold = float(rule.get("threshold", 1))
                if severity in {"any", finding.severity.lower()} and epss >= threshold:
                    risk_eligible.add(finding.id)
                    break
    if captured_findings is not None:
        risk_eligible = {fid for fid, row in captured_findings.items() if row['eligible']}
        risk_findings = {fid for fid, row in captured_findings.items() if row['noncompliant']}
    from .native_vex import excluded_finding_ids
    vex_excluded_ids = set(getattr(service, '_native_vex_excluded_ids', ()))
    if hasattr(service, '_sa_instance_state'):
        vex_excluded_ids = excluded_finding_ids(object_session(service), service.id, now)
    vex_excluded_ids.difference_update(fid for fid, exception in vulnerability_exceptions.items() if exception)
    risk_eligible.difference_update(vex_excluded_ids)
    risk_findings.difference_update(vex_excluded_ids)
    risk_findings.difference_update(poams)
    excepted = [f for f in active_all if f.id in risk_eligible and vulnerability_exceptions[f.id]]
    active = [
        finding for finding in active_all
        if finding.id in risk_eligible and finding.id not in risk_findings
        and not vulnerability_exceptions[finding.id]
    ]
    eligible_cves = {finding.cve for finding in active_all if finding.id in risk_eligible}
    warning_items = [
        item for item in warning_items
        if item.get("type") not in {"CVE", "Exception"} or item.get("item") in eligible_cves
    ]
    evidence_state = "No evidence"
    if latest_execution:
        evidence_state = "Incomplete" if incomplete else "Complete"
    if skipped_images and evidence_state == "Incomplete":
        evidence_state = f"Incomplete · {len(skipped_images)} skipped"
    if skipped_charts and evidence_state == "Incomplete":
        if skipped_images:
            evidence_state = f"Incomplete · {len(skipped_images)} skipped images, {len(skipped_charts)} skipped charts"
        else:
            evidence_state = f"Incomplete · {len(skipped_charts)} skipped charts"
    if incomplete and configuration.get("incomplete_noncompliant") != "true":
        warning_items.append({"type": "Evidence", "item": "Incomplete evidence", "reason": "Latest assessment is incomplete", "due": None,
                              "href": f"/services/{service.service_key}?overview=true"})
    evidence_noncompliant = bool(incomplete and configuration.get("incomplete_noncompliant") == "true")
    noncompliant = [finding for finding in active_all if finding.id in risk_findings and not vulnerability_exceptions[finding.id]]
    noncompliance_items = [
        {
            "type": "CVE",
            "item": finding.cve,
            "finding_id": finding.id,
            "reason": "Overdue fixable vulnerability",
            "due": due_dates.get(finding.id),
            "status": "Non-Compliant",
        }
        for finding in noncompliant
    ]
    noncompliance_items.extend({
        "type": "Configuration",
        "item": finding.finding,
        "policy_finding_id": finding.id,
        "evidence_image": finding.target or "No target reported",
        "reason": finding.title or "Overdue configuration finding",
        "due": policy_due_dates[finding.id],
        "status": "Non-Compliant",
    } for finding in policy_noncompliant)
    # Use the same canonical observations as Overview, including explicit
    # missing evidence and unresolved dependencies, with identical deduplication.
    if evidence_noncompliant:
        noncompliance_items.extend({
            "type": "Evidence", "item": row["type"] if row["item"] != "Assessment" else "Assessment",
            "evidence_image": row["item"] if row["item"] != "Assessment" else "",
            "source_file": row.get("source_file", ""),
            "reason": row["reason"], "due": None, "status": "Non-Compliant",
        } for row in missing_evidence)
    noncompliance_items.sort(key=lambda item: (str(item.get("item", "")).casefold(), str(item.get("type", "")).casefold()))
    return {
        "service": service, "compliant": not risk_findings and not policy_noncompliant and not (incomplete and configuration.get("incomplete_noncompliant") == "true"), "overdue": overdue,
        "excepted": excepted, "active": active, "resolved": resolved,
        "last_execution": last_execution,
        "evidence_state": evidence_state, "version": version, "skipped_images": skipped_images, "skipped_charts": skipped_charts,
        "incomplete": incomplete, "risk_findings": risk_findings, "risk_metadata": risk_metadata_by_finding,
        "risk_eligible": risk_eligible,
        "noncompliant": noncompliant, "evidence_noncompliant": evidence_noncompliant,
        "policy_findings": policy_findings,
        "policy_excepted": policy_excepted, "policy_noncompliant": policy_noncompliant,
        "policy_resolved": policy_resolved,
        "policy_due_dates": policy_due_dates,
        "noncompliance_items": noncompliance_items,
        "due_dates": due_dates,
        "compliance_mode": compliance_mode,
        "archive": archive_state(service),
        "oldest_age": max(((now - aware(f.episode_started)).days for f in [*active_all, *policy_active_all]), default=None),
        "overdue_days": overdue_days, "hardening_overdue_days": hardening_overdue_days,
        "hardening_noncompliant": hardening_noncompliant,
        "poam_active": poam_active,
        "approved_poams": poams, "approved_policy_poams": policy_poams,
        "warning_days": warning_days, "warning_items": warning_items,
    }

def service_overview_rows_detailed(
    db: Session,
    auth: AuthContext,
    now: datetime,
    configuration: dict[str, str],
) -> tuple[list[dict], dict[int, dict[str, int]]]:
    """Build the Services page from summary columns instead of full ORM graphs.

    The detail and export paths still use ``service_view``.  The dashboard only
    needs counts and a few service metadata fields, so loading complete
    findings, observations, POA&M bodies, and scan payload history here is both
    unnecessary and a major source of latency as evidence grows.
    """
    allowed = auth.accessible_service_ids("service.view")
    if allowed == set():
        raise HTTPException(403, detail="Permission denied")
    service_query = select(Service).order_by(Service.name, Service.service_key)
    if allowed is not None:
        service_query = service_query.where(Service.id.in_(allowed))
    services = list(db.scalars(service_query))
    if not services:
        return [], {}
    service_ids = [service.id for service in services]
    service_id_set = set(service_ids)

    # Resolve group-scoped settings with two bulk queries; never query a group
    # while rendering an individual service row.
    service_group_rows = db.execute(
        select(ServiceGroup.service_id, ServiceGroup.group_id)
        .where(ServiceGroup.service_id.in_(service_ids))
    ).all()
    groups_by_service: dict[int, list[int]] = {}
    group_ids = set()
    for row in service_group_rows:
        groups_by_service.setdefault(row.service_id, []).append(row.group_id)
        group_ids.add(row.group_id)
    settings_by_group: dict[int, list[PortalSetting]] = {group_id: [] for group_id in group_ids}
    if group_ids:
        for setting in db.scalars(select(PortalSetting).where(PortalSetting.group_id.in_(group_ids))):
            settings_by_group.setdefault(setting.group_id, []).append(setting)
    configurations: dict[int, dict[str, str]] = {}
    for service_id in service_ids:
        resolved = dict(configuration)
        for group_id in (groups_by_service.get(service_id, []) if len(groups_by_service.get(service_id, [])) == 1 else []):
            for setting in settings_by_group.get(group_id, []):
                key = setting.key.split(":", 2)[-1]
                if key not in GLOBAL_CONFIGURATION_KEYS:
                    resolved[key] = setting.value
        configurations[service_id] = resolved

    # Fetch only the latest execution payload per service.  Raw history is not
    # needed by this page and is intentionally excluded from the query.
    latest_execution_time = (
        select(Execution.service_id, func.max(Execution.scanned_at).label("latest_scanned_at"))
        .where(Execution.service_id.in_(service_ids))
        .group_by(Execution.service_id)
        .subquery()
    )
    latest_executions = db.execute(
        select(Execution.service_id, Execution.scanned_at, Execution.complete, Execution.raw_payload)
        .join(
            latest_execution_time,
            and_(Execution.service_id == latest_execution_time.c.service_id,
                 Execution.scanned_at == latest_execution_time.c.latest_scanned_at),
        )
    ).all()
    latest_by_service = {row.service_id: row for row in latest_executions}

    # The dashboard needs only the active finding fields used by compliance,
    # plus the latest observation's risk metadata.  No package/CVE description
    # or historical observation payload is hydrated.
    finding_rows = db.execute(select(
        Finding.id, Finding.service_id, Finding.cve, Finding.severity, Finding.episode_started,
        poam_compliance.covered(Finding, configurations, now).label("poam_covered"),
    ).where(Finding.service_id.in_(service_ids), Finding.active.is_(True))).all()
    finding_by_service: dict[int, list] = {}
    finding_ids = []
    for row in finding_rows:
        finding_by_service.setdefault(row.service_id, []).append(row)
        finding_ids.append(row.id)
    latest_observation_by_finding: dict[int, dict] = {}
    if finding_ids:
        latest_observation = (
            select(FindingObservation.finding_id, func.max(FindingObservation.id).label("latest_id"))
            .join(Finding, Finding.id == FindingObservation.finding_id)
            .where(Finding.service_id.in_(service_ids), Finding.active.is_(True))
            .group_by(FindingObservation.finding_id)
            .subquery()
        )
        for row in db.execute(
            select(FindingObservation.finding_id, FindingObservation.evidence)
            .join(latest_observation, FindingObservation.id == latest_observation.c.latest_id)
        ):
            latest_observation_by_finding[row.finding_id] = row.evidence or {}
    active_exception_ids = set()
    if finding_ids:
        active_exception_ids = set(db.scalars(select(ExceptionRecord.finding_id).join(
            Finding, Finding.id == ExceptionRecord.finding_id,
        ).where(
            Finding.service_id.in_(service_ids), Finding.active.is_(True),
            ExceptionRecord.revoked_at.is_(None),
            ExceptionRecord.starts_at <= now,
            ExceptionRecord.expires_at > now,
        )))

    policy_rows = db.execute(select(
        PolicyFinding.id, PolicyFinding.service_id, PolicyFinding.severity, PolicyFinding.episode_started,
        poam_compliance.covered(PolicyFinding, configurations, now).label("poam_covered"),
    ).where(PolicyFinding.service_id.in_(service_ids), PolicyFinding.active.is_(True))).all()
    policy_by_service: dict[int, list] = {}
    policy_ids = []
    for row in policy_rows:
        policy_by_service.setdefault(row.service_id, []).append(row)
        policy_ids.append(row.id)
    active_policy_exception_ids = set()
    if policy_ids:
        active_policy_exception_ids = set(db.scalars(select(PolicyExceptionRecord.policy_finding_id).join(
            PolicyFinding, PolicyFinding.id == PolicyExceptionRecord.policy_finding_id,
        ).where(
            PolicyFinding.service_id.in_(service_ids), PolicyFinding.active.is_(True),
            PolicyExceptionRecord.revoked_at.is_(None),
            PolicyExceptionRecord.starts_at <= now,
            PolicyExceptionRecord.expires_at > now,
        )))

    # Archive and POA&M summaries are grouped once for all visible services.
    archive_events = db.execute(select(
        ServiceArchiveEvent.service_id, ServiceArchiveEvent.action, ServiceArchiveEvent.created_at,
    ).where(ServiceArchiveEvent.service_id.in_(service_ids)).order_by(ServiceArchiveEvent.created_at.desc())).all()
    archive_by_service: dict[int, str] = {}
    for row in archive_events:
        archive_by_service.setdefault(row.service_id, row.action)
    poam_counts: dict[int, dict[str, int]] = {}
    for row in db.execute(select(
        PoamEntry.service_id, PoamEntry.status, func.count(PoamEntry.id),
    ).where(PoamEntry.service_id.in_(service_ids)).group_by(PoamEntry.service_id, PoamEntry.status)):
        counts = poam_counts.setdefault(row.service_id, {"active": 0, "pending": 0, "overdue": 0})
        status_name = row.status
        count = int(row[2] or 0)
        if status_name == "active":
            counts["active"] += count
        elif status_name == "pending_approval":
            counts["pending"] += count
    overdue_poams = db.execute(select(PoamEntry.service_id).where(
        PoamEntry.service_id.in_(service_ids), PoamEntry.status == "active",
        PoamEntry.due_date.is_not(None), PoamEntry.due_date < now,
    )).all()
    for row in overdue_poams:
        poam_counts.setdefault(row.service_id, {"active": 0, "pending": 0, "overdue": 0})["overdue"] += 1
    severity_rank = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    rows: list[dict] = []
    for service in services:
        cfg = configurations[service.id]
        overdue_days = max(1, int(cfg.get("overdue_days", "90")))
        warning_days = max(1, int(cfg.get("warning_days", "14")))
        try:
            raw_due_rules = json.loads(cfg.get("raw_due_rules", "[]"))
        except (TypeError, ValueError):
            raw_due_rules = []
        raw_due_by_severity = {
            str(rule.get("severity", "")).lower(): max(1, int(rule.get("days", overdue_days)))
            for rule in raw_due_rules
        }
        active_findings = finding_by_service.get(service.id, [])
        due_dates = {
            row.id: aware(row.episode_started) + timedelta(days=(
                raw_due_by_severity.get(str(row.severity or "").lower(), overdue_days)
                if cfg.get("compliance_mode") == "raw" else overdue_days
            )) for row in active_findings
        }
        exception_ids = {row.id for row in active_findings if row.id in active_exception_ids}
        overdue_ids = {row.id for row in active_findings if now >= due_dates[row.id] and row.id not in exception_ids and not row.poam_covered}
        compliance_mode = cfg.get("compliance_mode", "risk_based")
        risk_eligible = {row.id for row in active_findings} if compliance_mode == "raw" else set()
        risk_findings = set(overdue_ids) if compliance_mode == "raw" else set()
        try:
            epss_rules = json.loads(cfg.get("epss_rules", "[]"))
        except (TypeError, ValueError):
            epss_rules = []
        if not epss_rules:
            epss_rules = [{"severity": "Any", "threshold": float(cfg.get("epss_threshold", "0.90")), "noncompliant": True}]
        minimum_severity = cfg.get("minimum_severity", "None").lower()
        severity_matches = {
            row.id for row in active_findings
            if minimum_severity in severity_rank and severity_rank.get(str(row.severity or "").lower(), 0) >= severity_rank[minimum_severity]
        }
        if compliance_mode != "raw":
            risk_eligible.update(severity_matches)
            risk_findings.update(row.id for row in active_findings if row.id in severity_matches and now >= due_dates[row.id] and row.id not in exception_ids)
        for row in active_findings:
            evidence = latest_observation_by_finding.get(row.id, {})
            kev, epss = observation_risk(evidence, risk_metadata(row.cve))
            epss = epss if epss is not None else 0
            if compliance_mode != "raw" and cfg.get("kev_enabled") == "true" and kev:
                risk_eligible.add(row.id)
                if cfg.get("kev_noncompliant") == "true" and now >= due_dates[row.id] and row.id not in exception_ids:
                    risk_findings.add(row.id)
            if compliance_mode != "raw" and cfg.get("epss_enabled") == "true" and epss is not None and now >= due_dates[row.id]:
                for rule in epss_rules:
                    severity = str(rule.get("severity", "Any")).lower()
                    if severity in {"any", str(row.severity or "").lower()} and epss >= float(rule.get("threshold", 1)):
                        risk_eligible.add(row.id)
                        if bool(rule.get("noncompliant", True)) and row.id not in exception_ids:
                            risk_findings.add(row.id)
                        break
            elif compliance_mode != "raw" and cfg.get("epss_enabled") == "true" and epss is not None:
                for rule in epss_rules:
                    severity = str(rule.get("severity", "Any")).lower()
                    if severity in {"any", str(row.severity or "").lower()} and epss >= float(rule.get("threshold", 1)):
                        risk_eligible.add(row.id)
                        break
        from .native_vex import excluded_finding_ids
        vex_excluded_ids = excluded_finding_ids(db, service.id, now) - exception_ids
        risk_eligible.difference_update(vex_excluded_ids)
        risk_findings.difference_update(vex_excluded_ids)
        risk_findings.difference_update(row.id for row in active_findings if row.poam_covered)
        excepted_count = len(risk_eligible & exception_ids)
        active_count = len(risk_eligible - risk_findings - exception_ids)
        policy_active = policy_by_service.get(service.id, [])
        hardening_overdue_days = max(1, int(cfg.get("hardening_overdue_days", "90")))
        hardening_noncompliant = cfg.get("hardening_noncompliant", "true") == "true"
        policy_due = {row.id: aware(row.episode_started) + timedelta(days=hardening_overdue_days) for row in policy_active}
        policy_excepted_count = sum(row.id in active_policy_exception_ids for row in policy_active)
        policy_noncompliant_count = sum(
            hardening_noncompliant and row.id not in active_policy_exception_ids and not row.poam_covered and now >= policy_due[row.id]
            for row in policy_active
        )
        policy_visible_count = len(policy_active) - policy_excepted_count - policy_noncompliant_count
        latest = latest_by_service.get(service.id)
        raw_payload = latest.raw_payload if latest and isinstance(latest.raw_payload, dict) else {}
        skipped_images = raw_payload.get("skipped_images", []) or []
        skipped_charts = raw_payload.get("skipped_charts", []) or []
        missing = normalize_overview(raw_payload.get("service_overview") or {}, skipped_images=skipped_images,
                                     skipped_charts=skipped_charts, incomplete=bool(latest and not latest.complete))["missing_evidence"]
        incomplete = bool(latest and (not latest.complete or missing))
        evidence_state = "No evidence" if not latest else ("Incomplete" if incomplete else "Complete")
        if skipped_images and evidence_state == "Incomplete":
            evidence_state = f"Incomplete · {len(skipped_images)} skipped"
        if skipped_charts and evidence_state == "Incomplete":
            evidence_state = f"Incomplete · {len(skipped_images)} skipped images, {len(skipped_charts)} skipped charts" if skipped_images else f"Incomplete · {len(skipped_charts)} skipped charts"
        evidence_noncompliant = bool(incomplete and cfg.get("incomplete_noncompliant") == "true")
        compliant = not risk_findings and not policy_noncompliant_count and not evidence_noncompliant
        oldest_dates = [row.episode_started for row in active_findings] + [row.episode_started for row in policy_active]
        oldest_age = max(((now - aware(value)).days for value in oldest_dates), default=None)
        rows.append({
            "service": service,
            "compliant": compliant,
            "version": service.manual_version or (raw_payload.get("service", {}).get("version") if isinstance(raw_payload.get("service"), dict) else None),
            "evidence_state": evidence_state,
            "active": [None] * (active_count + policy_visible_count),
            "policy_findings": [],
            "noncompliant": [None] * len(risk_findings),
            "policy_noncompliant": [None] * policy_noncompliant_count,
            "excepted": [None] * excepted_count,
            "policy_excepted": [None] * policy_excepted_count,
            "oldest_age": oldest_age,
            "archive": archive_by_service.get(service.id) == "archive",
            "poam": poam_counts.get(service.id, {"active": 0, "pending": 0, "overdue": 0}),
            "overdue": [None] * len(overdue_ids),
            "warning_days": warning_days,
        })
    return rows, poam_counts


def _overview_services_and_configurations(db: Session, auth: AuthContext, configuration: dict[str, str], *, projected: bool = False):
    from .sql_sets import member_of
    allowed = auth.accessible_service_ids("service.view")
    if allowed == set():
        raise HTTPException(403, detail="Permission denied")
    columns = (Service.id, Service.name, Service.service_key, Service.owner, Service.poc,
               Service.manual_version, Service.lifecycle_status)
    query = select(*columns) if projected else select(Service)
    query = query.order_by(Service.name, Service.service_key)
    if allowed is not None:
        query = query.where(member_of(Service.id, allowed, numeric=True))
    services = ([SimpleNamespace(**row._mapping) for row in db.execute(query)]
                if projected else list(db.scalars(query)))
    service_ids = [service.id for service in services]
    if db.info.get("topic_intake_filtered"):
        db.info.setdefault("topic_visible_service_ids", set()).update(service_ids)
    groups_by_service: dict[int, list[int]] = {}
    group_ids: set[int] = set()
    if service_ids:
        for row in db.execute(select(ServiceGroup.service_id, ServiceGroup.group_id).where(member_of(ServiceGroup.service_id, service_ids, numeric=True))):
            groups_by_service.setdefault(row.service_id, []).append(row.group_id)
            group_ids.add(row.group_id)
    settings_by_group: dict[int, list[PortalSetting]] = {group_id: [] for group_id in group_ids}
    if group_ids:
        for setting in db.scalars(select(PortalSetting).where(member_of(PortalSetting.group_id, group_ids, numeric=True))):
            settings_by_group.setdefault(setting.group_id, []).append(setting)
    configurations: dict[int, dict[str, str]] = {}
    for service_id in service_ids:
        resolved = dict(configuration)
        for group_id in (groups_by_service.get(service_id, []) if len(groups_by_service.get(service_id, [])) == 1 else []):
            for setting in settings_by_group.get(group_id, []):
                key = setting.key.split(":", 2)[-1]
                if key not in GLOBAL_CONFIGURATION_KEYS:
                    resolved[key] = setting.value
        configurations[service_id] = resolved
    return services, configurations


def _raw_due_groups(configurations: dict[int, dict[str, str]], now: datetime):
    grouped: dict[tuple, list[int]] = {}
    for service_id, cfg in configurations.items():
        overdue_days = max(1, int(cfg.get("overdue_days", "90")))
        try:
            rules = json.loads(cfg.get("raw_due_rules", "[]"))
        except (TypeError, ValueError):
            rules = []
        due_by_severity = tuple(sorted(
            (str(rule.get("severity", "")).lower(), max(1, int(rule.get("days", overdue_days))))
            for rule in rules if isinstance(rule, dict)
        ))
        grouped.setdefault((overdue_days, due_by_severity), []).append(service_id)
    return grouped


def _raw_overdue_expression(model, configurations: dict[int, dict[str, str]], now: datetime):
    from .sql_sets import member_of
    parts = []
    grouped = {}
    for service_id, cfg in configurations.items():
        default_days = max(1, int(cfg.get("overdue_days", "90")))
        due_by_severity = {}
        if cfg.get("compliance_mode") == "raw":
            try:
                rules = json.loads(cfg.get("raw_due_rules", "[]"))
            except (TypeError, ValueError):
                rules = []
            for rule in rules:
                due_by_severity[str(rule.get("severity", "")).lower()] = max(1, int(rule.get("days", default_days)))
        grouped.setdefault((default_days, tuple(sorted(due_by_severity.items()))), []).append(service_id)
    severity_value = func.lower(model.severity)
    for (default_days, due_by_severity), service_ids in grouped.items():
        scope = member_of(model.service_id, service_ids, numeric=True)
        known = []
        for severity, days in due_by_severity:
            known.append(severity)
            parts.append(and_(
                scope, severity_value == severity,
                model.episode_started <= now - timedelta(days=days),
            ))
        parts.append(and_(
            scope,
            (or_(~severity_value.in_(known), model.severity.is_(None)) if known else true()),
            model.episode_started <= now - timedelta(days=default_days),
        ))
    return or_(*parts) if parts else false()


def _hardening_overdue_expression(configurations: dict[int, dict[str, str]], now: datetime):
    from .sql_sets import member_of
    parts = []
    grouped: dict[tuple[int, bool], list[int]] = {}
    for service_id, cfg in configurations.items():
        grouped.setdefault((max(1, int(cfg.get("hardening_overdue_days", "90"))), cfg.get("hardening_noncompliant", "true") == "true"), []).append(service_id)
    for (days, enabled), service_ids in grouped.items():
        if enabled:
            parts.append(and_(member_of(PolicyFinding.service_id, service_ids, numeric=True),
                              PolicyFinding.episode_started <= now - timedelta(days=days)))
    return and_(or_(*parts), ~poam_compliance.covered(PolicyFinding, configurations, now)) if parts else false()


def _risk_finding_expressions(
    db: Session,
    configurations: dict[int, dict[str, str]],
    now: datetime,
    finding_exception,
    *,
    overdue=None,
    native_disposition=True,
    finding_ids=None,
):
    """Build database expressions for risk-based finding summaries.

    The detailed dashboard historically evaluated these rules in Python after
    loading every active finding.  The expressions below keep the same rule
    precedence while allowing the database to count eligible/non-compliant
    rows directly.  Catalog KEV/EPSS data is represented as CVE membership
    predicates; observation evidence remains JSON-native in PostgreSQL and
    SQLite.

    Services sharing an effective configuration share one predicate. All EPSS
    rules read one table of catalog scores scoped to these services' findings.

    ``overdue`` replaces the overdue predicate (for example ``true()``: "would
    be non-compliant once overdue"); every other rule is unchanged.
    """
    from .operating_mode import is_replica
    if is_replica():
        from .replica_findings import predicate
        return predicate(Finding.id, 'eligible'), predicate(Finding.id, 'noncompliant'), False
    override = overdue
    from .risk_sql import current_epss_match, current_kev, evidence_score, evidence_truth, scoped_epss
    from .sql_sets import member_of
    eligible_parts = []
    noncompliant_parts = []
    needs_observations = False
    catalog_kev = kev_cves()
    catalog_epss = scoped_epss(db, configurations, epss_scores(), finding_ids)
    severity_rank = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    severity_value = func.lower(Finding.severity)
    severity_order = case(*((severity_value == name, rank) for name, rank in severity_rank.items()), else_=0)
    cve_key = func.upper(func.trim(Finding.cve))
    evidence = FindingObservation.evidence
    groups: dict[tuple, list[int]] = {}
    for service_id, cfg in configurations.items():
        groups.setdefault(tuple(sorted((str(key), str(value)) for key, value in cfg.items())), []).append(service_id)
    for group_key, service_ids in groups.items():
        cfg = dict(group_key)
        group_configurations = {service_id: configurations[service_id] for service_id in service_ids}
        service_scope = member_of(Finding.service_id, service_ids, numeric=True)
        if cfg.get("compliance_mode", "risk_based") == "raw":
            eligible_parts.append(service_scope)
            noncompliant_parts.append(and_(service_scope, override if override is not None else _raw_overdue_expression(Finding, group_configurations, now)))
            continue
        overdue = override if override is not None else _raw_overdue_expression(Finding, group_configurations, now)
        eligible = []
        noncompliant = []
        minimum = str(cfg.get("minimum_severity", "None")).lower()
        if minimum in severity_rank:
            match = severity_order >= severity_rank[minimum]
            eligible.append(match)
            noncompliant.append(and_(match, overdue))
        if cfg.get("kev_enabled") == "true":
            needs_observations = True
            match = current_kev(cve_key, catalog_kev, evidence_truth(evidence))
            eligible.append(match)
            if cfg.get("kev_noncompliant") == "true":
                noncompliant.append(and_(match, overdue))
        try:
            epss_rules = json.loads(cfg.get("epss_rules", "[]"))
        except (TypeError, ValueError):
            epss_rules = []
        if not epss_rules:
            epss_rules = [{"severity": "Any", "threshold": float(cfg.get("epss_threshold", "0.90")), "noncompliant": True}]
        if cfg.get("epss_enabled") == "true":
            needs_observations = True
            prior_match = false()
            for rule in epss_rules:
                try:
                    threshold = float(rule.get("threshold", 1))
                except (TypeError, ValueError):
                    threshold = 1.0
                severity = str(rule.get("severity", "Any")).lower()
                severity_match = true() if severity == "any" else severity_value == severity
                scan_match = func.coalesce(evidence_score(evidence) >= threshold, false())
                score_match = current_epss_match(cve_key, catalog_epss, threshold, scan_match)
                match = and_(severity_match, score_match, ~prior_match)
                eligible.append(match)
                if bool(rule.get("noncompliant", True)):
                    noncompliant.append(and_(match, overdue))
                prior_match = or_(prior_match, and_(severity_match, score_match))
        if eligible:
            eligible_parts.append(and_(service_scope, or_(*eligible)))
        if noncompliant:
            noncompliant_parts.append(and_(service_scope, or_(*noncompliant)))
    eligible_result = or_(*eligible_parts) if eligible_parts else false()
    noncompliant_result = or_(*noncompliant_parts) if noncompliant_parts else false()
    # The classification writer stores the rule alone, never a short-lived decision.
    if override is None:
        noncompliant_result = and_(noncompliant_result, ~poam_compliance.covered(Finding, configurations, now))
    if native_disposition:
        from .native_vex import finding_excluded
        # Existing exceptions retain their explicit lifecycle status.
        applicable = or_(finding_exception, ~finding_excluded(Finding.id, now))
        eligible_result = and_(eligible_result, applicable)
        noncompliant_result = and_(noncompliant_result, applicable)
    from .imported_services import imported_service_predicate
    from .replica_findings import predicate
    imported = imported_service_predicate(Finding.service_id)
    eligible_result = case((imported, predicate(Finding.id, 'eligible')), else_=eligible_result)
    noncompliant_result = case((imported, predicate(Finding.id, 'noncompliant')), else_=noncompliant_result)
    return eligible_result, noncompliant_result, needs_observations


def _archived_service_ids(db, service_ids):
    from .sql_sets import member_of
    if not service_ids:
        return set()
    latest = select(ServiceArchiveEvent.service_id, ServiceArchiveEvent.action,
        func.row_number().over(partition_by=ServiceArchiveEvent.service_id,
            order_by=(ServiceArchiveEvent.created_at.desc(), ServiceArchiveEvent.id.desc())).label("position")
    ).where(member_of(ServiceArchiveEvent.service_id, service_ids, numeric=True)).subquery()
    return set(db.scalars(select(latest.c.service_id).where(latest.c.position == 1, latest.c.action == "archive")))


def service_overview_rows_aggregated(
    db: Session,
    auth: AuthContext,
    now: datetime,
    configuration: dict[str, str],
    services: list[Service] | None = None,
    configurations: dict[int, dict[str, str]] | None = None,
) -> tuple[list[dict], dict[int, dict[str, int]]]:
    """Summary path that never transfers individual findings to Python.

    PostgreSQL/SQLite perform the counts, exception checks, due-date and
    risk-overlay comparisons, and oldest-finding calculation.  This keeps
    page cost tied to the number of services rather than finding history.
    """
    from .sql_sets import member_of
    from .execution_summaries import CountOnly, load_execution_summaries
    if services is None or configurations is None:
        services, configurations = _overview_services_and_configurations(db, auth, configuration)
    if not services:
        return [], {}
    service_ids = [service.id for service in services]
    latest_execution_time = select(Execution.id, func.row_number().over(
        partition_by=Execution.service_id,
        order_by=(Execution.scanned_at.desc(), Execution.id.desc()),
    ).label("position")).where(member_of(Execution.service_id, service_ids, numeric=True)).subquery()
    latest_by_service = {
        row.service_id: row for row in db.execute(select(
            Execution.id, Execution.service_id, Execution.scanned_at, Execution.complete,
        ).join(latest_execution_time, Execution.id == latest_execution_time.c.id)
        .where(latest_execution_time.c.position == 1))
    }
    execution_summaries = load_execution_summaries(db, [row.id for row in latest_by_service.values()])
    from . import finding_classification as classification
    # Services with current classification rows are counted from them (same
    # predicates, stored); the rest evaluate the classification live.
    classified = sorted(classification.current_services(db, service_ids, configurations, now))
    live_ids = [service_id for service_id in service_ids if service_id not in set(classified)]
    finding_aggregate = {}
    if classified:
        fc = classification.FC
        stored_eligible, stored_excepted, stored_noncompliant = classification.predicates(
            {service_id: configurations[service_id] for service_id in classified}, now)
        finding_aggregate.update({row.service_id: row for row in db.execute(select(
            fc.service_id,
            func.sum(case((stored_eligible, 1), else_=0)).label("total"),
            func.sum(case((and_(stored_eligible, stored_excepted), 1), else_=0)).label("excepted"),
            func.sum(case((and_(stored_noncompliant, ~stored_excepted), 1), else_=0)).label("noncompliant"),
            func.min(fc.episode_started).label("oldest"),
        ).where(member_of(fc.service_id, classified, numeric=True), fc.active.is_(True)).group_by(fc.service_id))})
    if live_ids:
        finding_exception = select(ExceptionRecord.id).where(
            ExceptionRecord.finding_id == Finding.id,
            ExceptionRecord.revoked_at.is_(None), ExceptionRecord.starts_at <= now,
            ExceptionRecord.expires_at > now,
        ).exists()
        finding_eligible, finding_noncompliant, needs_observations = _risk_finding_expressions(
            db, {service_id: configurations[service_id] for service_id in live_ids}, now, finding_exception)
        finding_query = select(
            Finding.service_id,
            func.sum(case((finding_eligible, 1), else_=0)).label("total"),
            func.sum(case((and_(finding_eligible, finding_exception), 1), else_=0)).label("excepted"),
            func.sum(case((and_(finding_noncompliant, ~finding_exception), 1), else_=0)).label("noncompliant"),
            func.min(Finding.episode_started).label("oldest"),
        ).where(member_of(Finding.service_id, live_ids, numeric=True), Finding.active.is_(True)).group_by(Finding.service_id)
        if needs_observations:
            # Only the requested services' active findings need evidence; an
            # unscoped GROUP BY would scan every retained observation globally.
            latest_observation = select(
                FindingObservation.finding_id,
                func.max(FindingObservation.id).label("latest_id"),
            ).join(Finding, Finding.id == FindingObservation.finding_id).where(
                member_of(Finding.service_id, live_ids, numeric=True), Finding.active.is_(True),
            ).group_by(FindingObservation.finding_id).subquery()
            finding_query = finding_query.outerjoin(
                latest_observation, latest_observation.c.finding_id == Finding.id,
            ).outerjoin(
                FindingObservation, FindingObservation.id == latest_observation.c.latest_id,
            )
        finding_aggregate.update({row.service_id: row for row in db.execute(finding_query)})
    policy_exception = select(PolicyExceptionRecord.id).where(
        PolicyExceptionRecord.policy_finding_id == PolicyFinding.id,
        PolicyExceptionRecord.revoked_at.is_(None), PolicyExceptionRecord.starts_at <= now,
        PolicyExceptionRecord.expires_at > now,
    ).exists()
    policy_overdue = _hardening_overdue_expression(configurations, now)
    policy_aggregate = {
        row.service_id: row for row in db.execute(select(
            PolicyFinding.service_id,
            func.count(PolicyFinding.id).label("total"),
            func.sum(case((policy_exception, 1), else_=0)).label("excepted"),
            func.sum(case((and_(policy_overdue, ~policy_exception), 1), else_=0)).label("noncompliant"),
            func.min(PolicyFinding.episode_started).label("oldest"),
        ).where(member_of(PolicyFinding.service_id, service_ids, numeric=True), PolicyFinding.active.is_(True)).group_by(PolicyFinding.service_id))
    }
    archived_ids = _archived_service_ids(db, service_ids)
    poam_counts: dict[int, dict[str, int]] = {}
    for row in db.execute(select(
        PoamEntry.service_id, PoamEntry.status, func.count(PoamEntry.id),
    ).where(member_of(PoamEntry.service_id, service_ids, numeric=True)).group_by(PoamEntry.service_id, PoamEntry.status)):
        counts = poam_counts.setdefault(row.service_id, {"active": 0, "pending": 0, "overdue": 0})
        if row.status == "active":
            counts["active"] += int(row[2] or 0)
        elif row.status == "pending_approval":
            counts["pending"] += int(row[2] or 0)
    for row in db.execute(select(PoamEntry.service_id, func.count(PoamEntry.id)).where(
        member_of(PoamEntry.service_id, service_ids, numeric=True), PoamEntry.status == "active",
        PoamEntry.due_date.is_not(None), PoamEntry.due_date < now,
    ).group_by(PoamEntry.service_id)):
        poam_counts.setdefault(row.service_id, {"active": 0, "pending": 0, "overdue": 0})["overdue"] = int(row[1])
    rows = []
    for service in services:
        cfg = configurations[service.id]
        findings = finding_aggregate.get(service.id)
        policies = policy_aggregate.get(service.id)
        finding_total = int(findings.total or 0) if findings else 0
        finding_excepted = int(findings.excepted or 0) if findings else 0
        finding_noncompliant = int(findings.noncompliant or 0) if findings else 0
        policy_total = int(policies.total or 0) if policies else 0
        policy_excepted = int(policies.excepted or 0) if policies else 0
        policy_noncompliant = int(policies.noncompliant or 0) if policies else 0
        latest = latest_by_service.get(service.id)
        summary = execution_summaries.get(latest.id, {}) if latest else {}
        skipped_images = summary.get("skipped_image_count", 0)
        skipped_charts = summary.get("skipped_chart_count", 0)
        incomplete = bool(latest and (not latest.complete or summary.get("missing_evidence_count", 0)))
        evidence_state = "No evidence" if not latest else ("Incomplete" if incomplete else "Complete")
        if skipped_images and evidence_state == "Incomplete":
            evidence_state = f"Incomplete · {skipped_images} skipped"
        if skipped_charts and evidence_state == "Incomplete":
            evidence_state = f"Incomplete · {skipped_images} skipped images, {skipped_charts} skipped charts" if skipped_images else f"Incomplete · {skipped_charts} skipped charts"
        evidence_noncompliant = bool(incomplete and cfg.get("incomplete_noncompliant") == "true")
        oldest_values = [value for value in ((findings.oldest if findings else None), (policies.oldest if policies else None)) if value is not None]
        oldest_age = max(((now - aware(value)).days for value in oldest_values), default=None)
        rows.append({
            "service": service,
            "compliant": not finding_noncompliant and not policy_noncompliant and not evidence_noncompliant,
            "evidence_noncompliant": evidence_noncompliant,
            "version": service.manual_version or summary.get("raw_version"),
            "evidence_state": evidence_state,
            "active": CountOnly(finding_total - finding_excepted - finding_noncompliant + policy_total - policy_excepted - policy_noncompliant),
            "policy_findings": [],
            "noncompliant": CountOnly(finding_noncompliant),
            "policy_noncompliant": CountOnly(policy_noncompliant),
            "excepted": CountOnly(finding_excepted),
            "policy_excepted": CountOnly(policy_excepted),
            "oldest_age": oldest_age,
            "archive": service.id in archived_ids,
            "poam": poam_counts.get(service.id, {"active": 0, "pending": 0, "overdue": 0}),
            "overdue": CountOnly(finding_noncompliant),
        })
    return rows, poam_counts


def service_overview_rows(db: Session, auth: AuthContext, now: datetime, configuration: dict[str, str]):
    services, configurations = _overview_services_and_configurations(db, auth, configuration)
    if not services:
        return [], {}
    return service_overview_rows_aggregated(db, auth, now, configuration, services, configurations)

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/readyz")
def readiness():
    """Report database readiness without exposing connection diagnostics."""
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse({"status": "unavailable"}, status_code=503,
                            headers={"Cache-Control": "no-store"})
    return JSONResponse({"status": "ready"}, headers={"Cache-Control": "no-store"})


@app.get("/runtime", response_class=HTMLResponse)
def runtime_page(request: Request, auth: AuthContext = Depends(require_permission("runtime.view"))):
    return templates.TemplateResponse(request, "runtime.html", page_context(auth))


@app.get("/admin/replica", response_class=HTMLResponse)
def replica_admin_page(request: Request, auth: AuthContext = Depends(require_user)):
    if not (auth.has("replica.admin") or auth.has("replica.sync")):
        raise HTTPException(403, "Permission denied")
    return templates.TemplateResponse(request, "replica.html", page_context(auth))


@app.get("/imported-releases", response_class=HTMLResponse)
def imported_releases_page(request: Request, auth: AuthContext = Depends(require_user)):
    if auth.accessible_service_ids("service.view") == set():
        raise HTTPException(403, "Service viewing permission required")
    return templates.TemplateResponse(request, "imported_releases.html", page_context(auth))


@app.get("/services/{service_key}/cyber-overrides", response_class=HTMLResponse)
def cyber_override_page(service_key: str, request: Request, db: Session = Depends(get_db),
                        auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if service is None:
        raise HTTPException(404, "Service not found")
    from .imported_services import uses_imported_evidence
    if not uses_imported_evidence(db, service.id):
        raise HTTPException(404, "Local Cyber overrides apply to imported services")
    return templates.TemplateResponse(request, "cyber_overrides.html", page_context(auth, service=service))


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    configuration = get_global_configuration(db)
    mode = configuration.get("identity_mode", os.getenv("CATS_IDENTITY_MODE", "local"))
    return templates.TemplateResponse(request, "login.html", {
        "error": request.query_params.get("error"), "next": request.query_params.get("next", "/"),
        "oidc_available": oidc_enabled(mode), "local_available": mode in {"local", "both"},
        "oidc_provider_name": configured_oidc(configuration).get("provider_name") or "OIDC",
    })


@app.get("/auth/oidc/login")
def oidc_login(request: Request, next: str = "/", db: Session = Depends(get_db)):
    configuration = get_global_configuration(db)
    if not oidc_enabled(configuration.get("identity_mode")):
        raise HTTPException(404, detail="OIDC login is not enabled")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    try:
        oidc_config = parse_json(configuration.get("oidc_configuration"), {})
        if isinstance(oidc_config, dict) and oidc_config.get("client_secret"):
            try: oidc_config["client_secret"] = decrypt_secret(oidc_config["client_secret"])
            except ValueError: raise HTTPException(503, detail="OIDC client secret is unavailable")
        ca_bundle = configured_ca_bundle(configuration)
        location = oidc_authorization_url(state, nonce, oidc_config, ca_bundle)
    except Exception as exc:
        context_token = oidc_correlation_id.set(uuid.uuid4().hex)
        try:
            event = oidc_diagnostic("configuration", oidc_failure_reason("configuration", exc))
        finally:
            oidc_correlation_id.reset(context_token)
        raise HTTPException(503, detail=f"OIDC sign-in could not start. Reference: {event['correlation_id']}") from None
    response = RedirectResponse(location, status_code=303)
    response.set_cookie("cats_oidc_state", state, httponly=True, secure=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true", samesite="lax", max_age=600)
    response.set_cookie("cats_oidc_nonce", nonce, httponly=True, secure=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true", samesite="lax", max_age=600)
    response.set_cookie("cats_oidc_next", next if next.startswith("/") and not next.startswith("//") else "/", httponly=True, secure=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true", samesite="lax", max_age=600)
    return response


@app.get("/auth/oidc/callback")
def oidc_callback(request: Request, db: Session = Depends(get_db)):
    context_token = oidc_correlation_id.set(uuid.uuid4().hex)
    try:
        return _oidc_callback(request, db)
    except Exception as exc:
        db.rollback()
        event = oidc_diagnostic("session_creation", oidc_failure_reason("session_creation", exc))
        return _oidc_failure_response("OIDC login failed", event["correlation_id"])
    finally:
        oidc_correlation_id.reset(context_token)


def _oidc_callback(request: Request, db: Session):
    stage = "state_session"
    try:
        state = request.query_params.get("state")
        expected_state = request.cookies.get("cats_oidc_state")
        if not state or not expected_state or not secrets.compare_digest(state, expected_state):
            raise OidcDiagnosticError("state_missing_or_mismatched")
        nonce = request.cookies.get("cats_oidc_nonce")
        if not nonce:
            raise OidcDiagnosticError("nonce_cookie_missing")
        if request.query_params.get("error"):
            raise OidcDiagnosticError("provider_authorization_denied")
        code = request.query_params.get("code", "")
        if not code:
            raise OidcDiagnosticError("authorization_code_missing")
        stage = "configuration"
        oidc_config = parse_json(get_global_configuration(db).get("oidc_configuration"), {})
        if isinstance(oidc_config, dict) and oidc_config.get("client_secret"):
            oidc_config["client_secret"] = decrypt_secret(oidc_config["client_secret"])
        configuration = get_global_configuration(db)
        ca_bundle = configured_ca_bundle(configuration)
        stage = "token_exchange"
        tokens, discovery = oidc_exchange_code(code, oidc_config, ca_bundle)
        stage = "token_validation"
        id_claims = verify_oidc_id_token(tokens, discovery, nonce, oidc_config, ca_bundle)
        stage = "userinfo"
        access_token = tokens.get("access_token")
        if not access_token:
            raise OidcDiagnosticError("access_token_missing")
        # UserInfo is supplementary. Authorization and identity provisioning use
        # the validated ID token exclusively, including configurable claim paths.
        claims = dict(id_claims)
        endpoint = discovery.get("userinfo_endpoint")
        try:
            if not endpoint:
                oidc_diagnostic(stage, "endpoint_not_advertised", outcome="skipped")
                userinfo = {"sub": id_claims.get("sub")}
            elif ca_bundle:
                userinfo_request = urllib.request.Request(endpoint, headers={"Authorization": f"Bearer {access_token}"})
                import ssl
                context = ssl.create_default_context()
                if "BEGIN CERTIFICATE" in ca_bundle:
                    context.load_verify_locations(cadata=ca_bundle)
                else:
                    context.load_verify_locations(cafile=ca_bundle)
                with urllib.request.urlopen(userinfo_request, timeout=15, context=context) as response:
                    userinfo = json.load(response)
            else:
                userinfo_request = urllib.request.Request(endpoint, headers={"Authorization": f"Bearer {access_token}"})
                with urllib.request.urlopen(userinfo_request, timeout=15) as response:
                    userinfo = json.load(response)
            if not isinstance(userinfo, dict) or userinfo.get("sub") != id_claims.get("sub"):
                raise OidcDiagnosticError("userinfo_subject_mismatch")
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                # UserInfo is supplementary. The ID token has already been
                # signature-, audience-, issuer-, and nonce-validated, so its
                # claims are a safe fallback for providers that do not permit
                # this client to call UserInfo.
                claims = id_claims
                oidc_diagnostic(stage, "userinfo_not_authorized_using_id_token", outcome="fallback")
            else:
                raise
        stage = "account_provisioning"
        user = provision_oidc_user(db, claims, oidc_config)
    except Exception as exc:
        db.rollback()
        event = oidc_diagnostic(stage, oidc_failure_reason(stage, exc))
        # Safe diagnostics also appear in the existing administrator audit UI.
        try:
            record_audit(db, None, "auth.oidc_failed", "authentication", **event)
            db.commit()
        except Exception:
            db.rollback()  # Log diagnostics remain available if the database failed.
        return _oidc_failure_response("OIDC login failed", event["correlation_id"])
    if not user.enabled:
        event = oidc_diagnostic("account_status", "account_disabled")
        record_audit(db, AuthContext(user, None), "auth.oidc_denied_disabled", "user", user.id, **event)
        db.commit()
        return _oidc_failure_response("CATS account is disabled", event["correlation_id"])
    now = utcnow()
    user.last_login_at = now
    raw_token = secrets.token_urlsafe(48)
    session = UserSession(token_hash=token_hash(raw_token), csrf_token=secrets.token_urlsafe(32), user=user,
                          expires_at=now + timedelta(hours=int(os.getenv("SESSION_HOURS", "8"))),
                          user_agent=request.headers.get("user-agent"), source_ip=request.client.host if request.client else None)
    db.add(session)
    auth_context = AuthContext(user, session)
    has_access = access_requests.has_effective_access(auth_context)
    access_requests.register_pending_request(db, auth_context)
    event = oidc_diagnostic("authorization", "access_assigned" if has_access else "no_assigned_access", outcome="success")
    record_audit(db, auth_context, "auth.oidc_login", "user", user.id, **event)
    db.commit()
    next_path = request.cookies.get("cats_oidc_next", "/")
    if not next_path.startswith("/") or next_path.startswith("//") or "\\" in next_path:
        next_path = "/"
    response = RedirectResponse(_setup_destination(db, auth_context, next_path) if has_access else "/account/access", status_code=303)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    # The IdP callback and this redirect form a cross-site navigation. Strict
    # suppresses the new session on the landing request; Lax allows its GET.
    response.set_cookie(SESSION_COOKIE, raw_token, httponly=True, samesite="lax", secure=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true", max_age=int(os.getenv("SESSION_HOURS", "8")) * 3600)
    response.delete_cookie("cats_oidc_state")
    response.delete_cookie("cats_oidc_nonce")
    response.delete_cookie("cats_oidc_next")
    return response


def _oidc_failure_response(message, reference):
    response = RedirectResponse("/login?" + urllib.parse.urlencode({"error": message + ". Reference: " + reference}), status_code=303)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    for cookie in ("cats_oidc_state", "cats_oidc_nonce", "cats_oidc_next"):
        response.delete_cookie(cookie)
    return response


@app.get("/account/access", response_class=HTMLResponse)
def account_access(request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    if access_requests.has_effective_access(auth):
        return RedirectResponse("/", status_code=303)
    if access_requests.supports_group_request(auth.user):
        access_requests.register_pending_request(db, auth)
        db.commit()
    return access_pending_response(request, db, auth)


@app.post("/login")
def login(
    request: Request, username: str = Form(), password: str = Form(),
    next: str = Form(default="/"), db: Session = Depends(get_db),
):
    identity = username.strip().lower()
    user = None
    if len(identity) <= 120 and "\x00" not in identity:
        user = db.scalar(select(User).where(User.username == identity))

    def audit_denial(reason, lockout_applied=False):
        # An unauthenticated submission identifies a target, never an authenticated actor.
        # Unknown input can contain a pasted credential. Retain only a stable fingerprint.
        detail = ({"target_username": "".join(c for c in user.username[:120] if c.isprintable())}
                  if user else {"attempted_identity_sha256": hashlib.sha256(identity.encode()).hexdigest()})
        record_audit(db, None, "auth.login_failed", "authentication", user.id if user else None,
                     reason=reason, outcome="denied", lockout_applied=lockout_applied,
                     client_address=request.client.host[:255] if request.client else None, **detail)
        db.commit()

    now = utcnow()
    configuration = get_global_configuration(db)
    if configuration.get("identity_mode", os.getenv("CATS_IDENTITY_MODE", "local")) not in {"local", "both"}:
        audit_denial("local_login_disabled")
        return templates.TemplateResponse(request, "login.html", {
            "error": "Local account login is disabled. Use the organizational sign-in button.", "next": next,
            "oidc_available": True, "local_available": False,
            "oidc_provider_name": configured_oidc(configuration).get("provider_name") or "OIDC",
        }, status_code=403)
    from .account_models import AccountRetirement
    reason = None
    if user is None:
        reason = "unknown_account"
    elif not user.enabled:
        reason = "account_disabled"
    elif db.get(AccountRetirement, user.id):
        reason = "account_retired"
    elif user.locked_until and aware(user.locked_until) > now:
        reason = "account_locked"
    elif not verify_password(password, user.password_hash):
        reason = "invalid_credentials"
    if reason:
        lockout_applied = False
        if user and user.enabled:
            user.failed_login_count += 1
            if user.failed_login_count >= 5:
                user.locked_until = now + timedelta(minutes=15)
                user.failed_login_count = 0
                lockout_applied = True
        audit_denial(reason, lockout_applied)
        return templates.TemplateResponse(request, "login.html", {
            "error": "Invalid username or password.", "next": next,
            "oidc_available": oidc_enabled(configuration.get("identity_mode")),
            "local_available": configuration.get("identity_mode") in {"local", "both"},
            "oidc_provider_name": configured_oidc(configuration).get("provider_name") or "OIDC",
        }, status_code=401)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    raw_token = secrets.token_urlsafe(48)
    session = UserSession(
        token_hash=token_hash(raw_token), csrf_token=secrets.token_urlsafe(32), user=user,
        expires_at=now + timedelta(hours=int(os.getenv("SESSION_HOURS", "8"))),
        user_agent=request.headers.get("user-agent"),
        source_ip=request.client.host if request.client else None,
    )
    db.add(session)
    auth_context = AuthContext(user, session)
    access_requests.register_pending_request(db, auth_context)
    record_audit(db, auth_context, "auth.login", "user", user.id)
    db.commit()
    destination = "/account/password" if user.must_change_password else (next if next.startswith("/") and not next.startswith("//") else "/")
    if not access_requests.has_effective_access(auth_context):
        destination = "/account/access"
    response = RedirectResponse(_setup_destination(db, auth_context, destination), status_code=303)
    response.set_cookie(
        SESSION_COOKIE, raw_token, httponly=True, samesite="strict",
        secure=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
        max_age=int(os.getenv("SESSION_HOURS", "8")) * 3600,
    )
    return response


@app.post("/logout")
def logout(csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    check_csrf(auth, csrf_token)
    record_audit(db, auth, "auth.logout", "user", auth.user.id)
    db.delete(auth.session)
    db.commit()
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.get("/account/password", response_class=HTMLResponse)
def password_page(request: Request, auth: AuthContext = Depends(require_user)):
    return templates.TemplateResponse(request, "password.html", page_context(auth, error=None))


THEMES = {
    "cats": "CATS Green",
    "blue": "Ocean Blue",
    "red": "Warm Red",
    "gray": "Slate Gray",
    "light": "High-contrast Light",
}


@app.get("/account/appearance", response_class=HTMLResponse)
def appearance_page(request: Request, auth: AuthContext = Depends(require_user)):
    return templates.TemplateResponse(request, "appearance.html", page_context(auth, themes=THEMES, saved=request.query_params.get("saved") == "1" or request.query_params.get("theme_saved") == "1"))


@app.post("/account/appearance")
def save_appearance(
    theme: str = Form(), csrf_token: str = Form(), next_path: str = Form("/"), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    if theme not in THEMES:
        raise HTTPException(422, detail="Unsupported theme")
    auth.user.theme = theme
    record_audit(db, auth, "user.theme_changed", "user", auth.user.id, theme=theme)
    db.commit()
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    separator = "&" if "?" in next_path else "?"
    return RedirectResponse(f"{next_path}{separator}theme_saved=1", status_code=303)


@app.post("/account/password")
def change_password(
    current_password: str = Form(), new_password: str = Form(), confirmation: str = Form(),
    csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    if not verify_password(current_password, auth.user.password_hash):
        raise HTTPException(422, detail="Current password is incorrect")
    if new_password != confirmation:
        raise HTTPException(422, detail="New passwords do not match")
    try:
        auth.user.password_hash = hash_password(new_password)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    auth.user.must_change_password = False
    db.execute(delete(UserSession).where(UserSession.user_id == auth.user.id, UserSession.id != auth.session.id))
    record_audit(db, auth, "user.password_changed", "user", auth.user.id)
    db.commit()
    return RedirectResponse(_setup_destination(db, auth), status_code=303)


def _image_identity(reference: str | None, digest: str | None = None) -> tuple[str, str | None]:
    value = str(reference or "").strip()
    digest_value = str(digest or "").strip() or None
    if "@" in value:
        value, embedded_digest = value.rsplit("@", 1)
        digest_value = digest_value or embedded_digest.strip() or None
    return value, digest_value


def _scanned_scope_image(requested: str, data: dict) -> str:
    """Limit an index scan to the exact platform identified by the scanner."""
    rows = image_index_rows(data.get("service_overview") or {})
    if not rows:
        return requested
    repository, _, index = requested.partition("@")
    row = rows[0]
    digest = row.get("digest")
    if (len(rows) != 1 or row.get("requested_reference") != requested or row["index_digest"] != index
            or digest == index or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or row.get("image") != repository + "@" + digest or data.get("sbom_images") != [row["image"]]):
        raise ValueError("Inconsistent platform image scope")
    return row["image"]


def _ensure_service_image(db: Session, service: Service, reference: str | None, digest: str | None = None) -> ServiceImage | None:
    image_reference, image_digest = _image_identity(reference, digest)
    if not image_reference:
        return None
    # A scan often observes the tag first and learns the manifest digest from
    # a later source.  Reconcile that occurrence in place so the service has
    # one canonical image and remediation cannot patch it twice.
    if image_digest:
        resolved = db.scalar(select(ServiceImage).where(
            ServiceImage.service_id == service.id,
            ServiceImage.image_reference == image_reference,
            ServiceImage.image_digest == image_digest,
        ))
        if resolved:
            stale = db.scalars(select(ServiceImage).where(
                ServiceImage.service_id == service.id,
                ServiceImage.image_reference == image_reference,
                ServiceImage.image_digest.is_(None),
            )).all()
            for occurrence in stale:
                db.delete(occurrence)
            return resolved
        unresolved = db.scalar(select(ServiceImage).where(
            ServiceImage.service_id == service.id,
            ServiceImage.image_reference == image_reference,
            ServiceImage.image_digest.is_(None),
        ))
        if unresolved:
            unresolved.image_digest = image_digest
            unresolved.updated_at = utcnow()
            return unresolved
    else:
        resolved = db.scalar(select(ServiceImage).where(
            ServiceImage.service_id == service.id,
            ServiceImage.image_reference == image_reference,
            ServiceImage.image_digest.is_not(None),
        ))
        if resolved:
            return resolved
    image = db.scalar(select(ServiceImage).where(
        ServiceImage.service_id == service.id,
        ServiceImage.image_reference == image_reference,
        ServiceImage.image_digest == image_digest,
    ))
    if not image:
        image = ServiceImage(service=service, image_reference=image_reference, image_digest=image_digest)
        db.add(image)
        db.flush()
    return image


def _reconcile_image_scope(db: Session, service: Service, target_image: str, observed_cves: set[str], scanned_at: datetime) -> None:
    """Resolve only findings whose evidence belongs to the scanned image."""
    target = target_image.strip()
    if not target:
        return
    other_active_image = select(FindingObservation.id).join(ServiceImage, and_(
        ServiceImage.service_id == service.id,
        # Observations retain the full pin. Inventory stores its digest separately.
        or_(ServiceImage.image_reference == FindingObservation.image,
            ServiceImage.image_reference + "@" + ServiceImage.image_digest == FindingObservation.image),
        ServiceImage.lifecycle_status == "active",
    )).where(FindingObservation.finding_id == Finding.id,
             FindingObservation.image != target).exists()
    for finding in db.scalars(select(Finding).where(
        Finding.service_id == service.id, Finding.active.is_(True), ~other_active_image,
    )):
        if finding.cve in observed_cves:
            continue
        finding.active = False
        finding.resolved_at = scanned_at


def backfill_incomplete_scan_findings() -> None:
    """Surface findings that earlier releases hid until a complete scan arrived.

    Before incomplete scans could make a release current, a service whose
    newest release had only incomplete scans kept those findings inactive
    (shown as resolved) and its images unrecorded. Replay the additive part of
    those ingests. Nothing is resolved here and no evidence is changed.
    """
    with SessionLocal() as db:
        changed = False
        from .imported_services import imported_service_predicate
        for service in db.scalars(select(Service).where(~imported_service_predicate(Service.id)).order_by(Service.id)).all():
            current_latest = db.scalar(select(Execution.scanned_at).where(
                Execution.service_id == service.id,
                Execution.service_version_id == service.current_version_id,
                Execution.scan_scope == "service",
            ).order_by(Execution.scanned_at.desc()).limit(1)) if service.current_version_id else None
            scopes = ("service",) if service.current_version_id else ("service", "image")
            # Evidence is deferred: detection reads scalar columns only, and a
            # payload is loaded only for the rare release that needs repair.
            newest = db.scalar(select(Execution).options(defer(Execution.raw_payload)).where(
                Execution.service_id == service.id, Execution.scan_scope.in_(scopes),
                Execution.service_version_id.is_not(None),
            ).order_by(Execution.scanned_at.desc(), Execution.id.desc()).limit(1))
            if newest is None or newest.service_version_id == service.current_version_id:
                continue
            version_executions = db.scalars(select(Execution).options(defer(Execution.raw_payload)).where(
                Execution.service_id == service.id,
                Execution.service_version_id == newest.service_version_id,
            ).order_by(Execution.scanned_at, Execution.id)).all()
            # Only a release first seen after the current release's newest scan
            # would have become current; an older release stays historical.
            if service.current_version_id and (
                any(execution.complete for execution in version_executions)
                or (current_latest is not None and aware(version_executions[0].scanned_at) <= aware(current_latest))
            ):
                continue
            service.current_version_id = newest.service_version_id
            db.add(AuditEvent(action="service.current_version_changed", target_type="service",
                              target_id=str(service.id),
                              detail={"version_id": newest.service_version_id,
                                      "reason": "incomplete_scan_findings_backfill"}))
            for execution in version_executions:
                observed = select(FindingObservation.finding_id).where(FindingObservation.execution_id == execution.id)
                for finding in db.scalars(select(Finding).where(Finding.id.in_(observed))):
                    if not finding.active:
                        finding.active = True
                        finding.episode_started = execution.scanned_at
                        if finding.resolved_at is not None:
                            finding.resolved_at = None
                            finding.recurrence_count += 1
                    if finding.last_seen is None or aware(execution.scanned_at) > aware(finding.last_seen):
                        finding.last_seen = execution.scanned_at
                for image, digest in db.execute(select(FindingObservation.image, FindingObservation.image_digest)
                                                .where(FindingObservation.execution_id == execution.id).distinct()):
                    _ensure_service_image(db, service, image, digest)
                raw = execution.raw_payload if isinstance(execution.raw_payload, dict) else {}
                for reference, digest in overview_image_references(raw.get("service_overview")):
                    _ensure_service_image(db, service, reference, digest)
                if raw.get("policy_findings"):
                    sync_policy_findings(db, service, raw["policy_findings"], execution.scanned_at, complete=False)
            changed = True
            db.flush()
        if changed:
            db.commit()



@pipeline_router.post("/api/v1/amendment-assessments/{proposal_id}", status_code=201,
                      operation_id="submitAmendmentAssessment", response_model=AmendmentReceipt,
                      openapi_extra={"x-required-project-scopes": ["evidence.write"]})
def ingest_amendment_assessment(proposal_id: int, payload: ExecutionPayload, db: Session = Depends(get_db),
                                project: Annotated[project_credentials.ProjectCredential | None, Depends(require_pipeline)] = None):
    payload = bound_project_payload(payload, project)
    try:
        row = proposal_assessments.retain(db, proposal_id, payload, require_dispatched_version=project is not None)
        if project is not None:
            project_credentials.audit_project_use(db, project, "evidence.amendment", target_type="proposal_assessment", target_id=row.id)
        db.commit()
    except ValueError as exc:
        db.rollback()
        raise HTTPException(409, str(exc)) from None
    return {"accepted": True, "proposal_id": proposal_id, "assessment_id": row.id,
            "active_release_changed": False}


@pipeline_router.post("/api/v1/pipeline-results", status_code=201,
                      operation_id="submitPipelineResults", response_model=PipelineReceipt,
                      response_model_exclude_unset=True, openapi_extra={"x-required-project-scopes": ["evidence.write"]})
def ingest(payload: ExecutionPayload, db: Session = Depends(get_db), background_tasks: BackgroundTasks = None,
           project: Annotated[project_credentials.ProjectCredential | None, Depends(require_pipeline)] = None):
    payload = bound_project_payload(payload, project)
    if project is not None and payload.execution_id.startswith(("public:", "proposal:")):
        raise HTTPException(409, "Use a producer execution ID outside the reserved CATS scan namespaces")
    if payload.scan_scope == "distribution":
        raise HTTPException(422, "Submit distribution results through the scan bound to the saved selection")
    result = ingest_payload(payload, db, project_credential=project)
    if background_tasks is not None and isinstance(result, dict) and result.get("accepted") and not result.get("duplicate"):
        queue_dependency_projection(db, background_tasks, result.get("execution_id"))
    return result


app.include_router(pipeline_router)
app.include_router(artifact_submissions.router)
app.add_api_route("/api/v1/pipeline/openapi.json", pipeline_openapi, methods=["GET"],
                  tags=["API discovery"], summary="Download the pipeline integration contract")


def _ingest_projection_enabled() -> bool:
    configured = os.getenv("CATS_DEPENDENCY_PROJECTION_ON_INGEST", "").strip().lower()
    if configured:
        return configured in {"1", "true", "yes"}
    # Disposable in-memory databases (tests) share one connection; build on demand there.
    return not (engine.url.get_backend_name() == "sqlite" and engine.url.database in (None, "", ":memory:"))


def queue_dependency_projection(db: Session, background_tasks: BackgroundTasks, execution_id) -> dict | None:
    """Prepare the newly ingested scan's dependency read model after the commit.

    The projection is claimed with a durable token and built on the bounded
    projection executor after the response is sent, so the first Dependencies
    view no longer pays for (or writes) it.  Failures never affect ingestion;
    the Dependencies tab still requests the projection on demand.
    """
    if execution_id is None or not _ingest_projection_enabled():
        return None
    try:
        from .dependency_queries import request_current_projection, schedule_projection
        execution = db.scalar(select(Execution).options(defer(Execution.raw_payload)).where(Execution.id == execution_id))
        if execution is None:
            return None
        state = request_current_projection(db, execution, risk_metadata)
        if state and state["status"] == "pending":
            background_tasks.add_task(schedule_projection, db.get_bind(), execution.id, state["build_token"], risk_metadata)
        return state
    except Exception as exc:
        capture_failure(exc, component="Artifact ingestion", operation="queue dependency projection",
            resource={"execution_id": execution_id})
        logging.getLogger("cats.dependencies").exception(
            "Dependency projection could not be queued after ingest", extra={"execution_id": execution_id})
        return None


def ingest_payload(payload: ExecutionPayload, db: Session, *, commit: bool = True, project_credential=None, topic_revision_id=None):
    from .imported_services import require_local_service
    from .helm_coverage import coverage_gaps, record_handoff
    target = db.execute(select(Service.id, Service.lifecycle_status).where(Service.service_key == payload.service.id)
                        .execution_options(include_topic_intake=True)).first()
    if target is not None:
        require_local_service(db, target.id)
        if target.lifecycle_status == "unclaimed" or topic_revision_id is not None:
            from .topic_intake_models import TopicProject, TopicRevision
            scan_id = db.scalar(select(TopicRevision.scan_job_id).join(TopicProject, TopicProject.id == TopicRevision.project_id)
                .where(TopicRevision.id == topic_revision_id, TopicProject.latest_revision_id == TopicRevision.id,
                       TopicProject.service_id == target.id, TopicRevision.commit_sha == payload.commit_sha))
            if not scan_id or payload.execution_id != "public:" + scan_id:
                raise HTTPException(409, "Unclaimed service ingestion requires the bound Discovery scan")
    record_handoff(payload.service_overview, payload.sbom_images)
    if coverage_gaps(payload.service_overview):
        payload.complete = False
    if not payload.fixable_only:
        raise HTTPException(status_code=422, detail="Portal accepts fixable-only assessments")
    existing = db.scalar(select(Execution).where(Execution.execution_key == payload.execution_id))
    if existing:
        if project_credential is not None:
            version = existing.service_version
            expected_version = "Unversioned" if payload.service.version.lower() == "unknown" else payload.service.version
            if (existing.service_id != project_credential.service_id or version is None
                    or version.service_id != existing.service_id or version.version != expected_version):
                raise HTTPException(409, "Execution ID is bound to another service or version")
        incoming_payload = payload.model_dump(mode="json")
        def evidence_identity(value: dict) -> dict:
            normalized = dict(value)
            normalized.setdefault("evidence_documents", [])
            normalized.setdefault("evidence_unavailable", [])
            service_value = normalized.get("service") if isinstance(normalized.get("service"), dict) else {}
            # Display metadata is authoritative on Service and can legitimately
            # change during staged -> active promotion. The stable service key
            # remains part of the immutable execution identity.
            normalized["service"] = {"id": service_value.get("id")}
            if project_credential is not None:
                normalized["service"]["version"] = service_value.get("version")
            return normalized
        if evidence_identity(existing.raw_payload) != evidence_identity(incoming_payload):
            raise HTTPException(status_code=409, detail="Execution ID already exists with different evidence")
        if project_credential is not None:
            project_credentials.audit_project_use(db, project_credential, "evidence.replayed", target_type="execution", target_id=existing.id)
            if commit:
                db.commit()
        return {"accepted": True, "duplicate": True, "execution_id": existing.id}

    service = db.scalar(select(Service).where(Service.service_key == payload.service.id))
    from .service_ownership import create_owned_service, ingest_owner
    try:
        owning_group = ingest_owner(db, service, payload.service.groups)
    except ValueError as exc:
        failure = HTTPException(409 if service else 422, detail=str(exc))
        failure.diagnostic_resource = {"service_key": payload.service.id, **({"service_id": service.id} if service else {})}
        failure.diagnostic_context = {"failed_stage": "Service ownership validation"}
        raise failure from exc
    if not service:
        service = create_owned_service(db, payload.service.id, payload.service.name, owning_group)
    elif archive_state(service):
        raise HTTPException(status_code=409, detail="Service is archived; restore it before accepting new evidence")
    staged_name_before_ingest = service.name
    service.name = payload.service.name
    if payload.service.description is not None:
        service.description = payload.service.description
    service.owner = payload.service.owner
    service.poc = payload.service.poc
    promoted_from_staged = service_lifecycle(service) == "staged"
    if promoted_from_staged:
        restore_generated_staging_name(service)
        service.lifecycle_status = "active"
    known_service_image_ids = set(db.scalars(select(ServiceImage.id).where(ServiceImage.service_id == service.id)).all())
    scan_scope = payload.scan_scope or "service"
    scope_image = (payload.scope_image or "").strip() or None
    finding_images = {str(item.image).strip() for item in payload.findings if str(item.image).strip()}
    if scan_scope == "image" and not scope_image:
        if len(finding_images) == 1:
            scope_image = next(iter(finding_images))
        else:
            raise HTTPException(status_code=422, detail="Image-scoped scans must identify exactly one image")
    configuration = configuration_for_service(db, service)
    effective_complete = payload.complete and not (
        (bool(payload.skipped_images)
         and configuration.get("skipped_images_incomplete", "true") == "true")
        or bool(payload.skipped_charts)
    )
    incoming_version = payload.service.version.strip()
    version_label = incoming_version if incoming_version.lower() != "unknown" else "Unversioned"
    service_version = db.scalar(select(ServiceVersion).where(
        ServiceVersion.service_id == service.id, ServiceVersion.version == version_label,
    ))
    if service_version is None:
        service_version = ServiceVersion(service_id=service.id, version=version_label)
        db.add(service_version)
        db.flush()
        db.add(AuditEvent(action="service.version_created", target_type="service_version",
                          target_id=str(service_version.id),
                          detail={"service_id": service.id, "version": version_label}))
    previous_current_version_id = service.current_version_id
    current_version_execution = db.scalar(select(Execution).where(
        Execution.service_id == service.id,
        Execution.service_version_id == previous_current_version_id,
        Execution.complete.is_(True),
        Execution.scan_scope == "service",
    ).order_by(Execution.scanned_at.desc(), Execution.id.desc()).limit(1)) if previous_current_version_id else None
    # Incomplete scans can make a release current too, so release ordering is
    # judged against the newest service scan of the current release, complete
    # or not.
    latest_current_execution = db.scalar(select(Execution).where(
        Execution.service_id == service.id,
        Execution.service_version_id == previous_current_version_id,
        Execution.scan_scope == "service",
    ).order_by(Execution.scanned_at.desc(), Execution.id.desc()).limit(1)) if previous_current_version_id else None
    # A delayed upload of an older release is historical evidence, even when
    # that release has never been seen before. A newer service scan can also
    # reactivate a previously retained version; first-seen order is not release order.
    may_promote = scan_scope != "distribution" and (
        previous_current_version_id is None
        or previous_current_version_id == service_version.id
        or (scan_scope == "service" and (
            latest_current_execution is None
            or aware(payload.scanned_at) > aware(latest_current_execution.scanned_at)
        ))
    )
    # Vulnerability findings are visible from any scan of the current release.
    # Completeness only governs resolution: an incomplete scan adds and updates
    # findings but never resolves the ones it did not observe.
    if may_promote:
        service.current_version_id = service_version.id
        if previous_current_version_id != service_version.id:
            db.add(AuditEvent(action="service.current_version_changed", target_type="service",
                              target_id=str(service.id), detail={"previous_version_id": previous_current_version_id,
                                                                "version_id": service_version.id,
                                                                "version": version_label}))
    # Keep an out-of-order scan as evidence without rolling back the current
    # release's reconciled posture. This applies within a version as well as
    # across versions.
    current_ingest = (
        scan_scope != "distribution" and service.current_version_id == service_version.id
        and (current_version_execution is None
             or aware(payload.scanned_at) >= aware(current_version_execution.scanned_at))
    )
    if effective_complete and scan_scope == "service" and current_ingest:
        service.assessment_status = "assessed"
    if isinstance(payload.service_overview, dict):
        _enrich_rendered_resource_lineage({"service_overview": payload.service_overview,
            "policy_findings": [item.model_dump(mode="json") for item in payload.policy_findings]})
    if payload.helm_source_files and isinstance(payload.service_overview, dict):
        _enrich_values_source_mappings({"service_overview": payload.service_overview}, payload.helm_source_files)
    execution = Execution(
        execution_key=payload.execution_id, service=service, service_version=service_version,
        scanned_at=payload.scanned_at,
        complete=effective_complete, scan_scope=scan_scope, scope_image=scope_image,
        pipeline_url=payload.pipeline_url,
        commit_sha=payload.commit_sha, scanner_db_built_at=payload.scanner_db_built_at,
        raw_payload=payload.model_dump(mode="json"),
    )
    db.add(execution)
    db.flush()
    from .sbom_components import retain_components
    retain_components(db, execution.id, payload.sbom_components)
    from .settings_worker import fence_ingestion
    fence_ingestion(db)
    reconcile_watchlist_matches(db, execution)
    observed = set()
    finding_by_cve: dict[str, Finding] = {}
    requested_cves = sorted({item.cve for item in payload.findings})
    # Keep each IN clause comfortably below SQLite's common bind limit while
    # avoiding one SELECT (and often one flush) per observation in production.
    for offset in range(0, len(requested_cves), 500):
        for finding in db.scalars(select(Finding).where(
            Finding.service_id == service.id,
            Finding.cve.in_(requested_cves[offset:offset + 500]),
        )):
            finding_by_cve[finding.cve] = finding
    image_cache: dict[tuple[str, str | None], ServiceImage | None] = {}

    def ensure_ingest_image(reference: str | None, digest: str | None = None) -> ServiceImage | None:
        if not current_ingest:
            return None
        identity = _image_identity(reference, digest)
        if identity not in image_cache:
            image_cache[identity] = _ensure_service_image(db, service, reference, digest)
        return image_cache[identity]

    for item in payload.findings:
        observed.add(item.cve)
        finding = finding_by_cve.get(item.cve)
        if not finding:
            finding = Finding(service=service, cve=item.cve, severity=item.severity,
                              first_seen=payload.scanned_at, episode_started=payload.scanned_at,
                              last_seen=payload.scanned_at, active=current_ingest)
            db.add(finding)
            finding_by_cve[item.cve] = finding
        elif current_ingest and not finding.active:
            finding.active = True
            finding.episode_started = payload.scanned_at
            finding.resolved_at = None
            finding.recurrence_count += 1
        if current_ingest:
            finding.last_seen = payload.scanned_at
            finding.severity = item.severity
        evidence = dict(item.evidence or {})
        evidence.setdefault("kev", item.kev)
        if item.epss is not None:
            evidence.setdefault("epss", item.epss)
        db.add(FindingObservation(
            finding=finding, execution_id=execution.id, image=item.image,
            image_digest=item.image_digest, package=item.package,
            installed_version=item.installed_version, fixed_version=item.fixed_version,
            evidence=evidence,
        ))
        ensure_ingest_image(item.image, item.image_digest)
    for reference, digest in overview_image_references(payload.service_overview):
        ensure_ingest_image(reference, digest)
    if effective_complete and current_ingest:
        if scan_scope == "image":
            ensure_ingest_image(scope_image)
            _reconcile_image_scope(db, service, scope_image or "", observed, payload.scanned_at)
        elif scan_scope == "service":
            for finding in db.scalars(select(Finding).where(Finding.service_id == service.id, Finding.active.is_(True))):
                if finding.cve not in observed:
                    finding.active = False
                    finding.resolved_at = payload.scanned_at
    if current_ingest:
        # Policy findings cover the service configuration. Only a whole-service
        # scan can resolve an omitted policy finding by absence.
        sync_policy_findings(db, service, payload.policy_findings, payload.scanned_at,
                             complete=effective_complete and scan_scope == "service")
    for image in db.scalars(select(ServiceImage).where(ServiceImage.service_id == service.id)).all():
        if image.id not in known_service_image_ids:
            db.add(AuditEvent(
                action="image_added", target_type="service_image", target_id=str(image.id),
                detail={"service_id": service.id, "image": image.image_reference, "digest": image.image_digest},
            ))
    db.add(AuditEvent(
        action="scan.ingested", target_type="execution", target_id=str(execution.id),
        detail={"service_id": service.id, "scan_scope": scan_scope, "scope_image": scope_image,
                "complete": effective_complete},
    ))
    if promoted_from_staged:
        db.add(AuditEvent(
            action="service.promoted", target_type="service", target_id=str(service.id),
            detail={"service_id": service.id, "execution_id": execution.id, "reason": "ingested_evidence",
                    "previous_name": staged_name_before_ingest, "name": service.name},
        ))
    record_reingestion_provenance(db, execution, payload.model_dump(mode="json"))
    if project_credential is not None:
        project_credentials.audit_project_use(db, project_credential, "evidence.submitted", target_type="execution", target_id=execution.id)
    should_record_validation = payload.artifact_type == "helm" and scan_scope == "service"
    service_id, execution_id = service.id, execution.id
    if not commit:
        db.flush()
        return {"accepted": True, "duplicate": False, "execution_id": execution_id}
    db.commit()
    if posture.background_enabled(engine):
        # Warm the posture row so the first portfolio view after a scan is
        # already current; readers recompute on demand if this has not run.
        posture.schedule(engine, [service_id])
        # Normalize the new scan's Service Overview off the request path, so
        # the first Overview visit after a scan reads it instead of parsing
        # the retained payload.
        from .evidence_reads import schedule_overview
        from .database import background_bind
        schedule_overview(background_bind(engine), [execution_id])
    validation_run_id = None
    schedule_validation = False
    if should_record_validation:
        try:
            with SessionLocal() as validation_db:
                validation_service = validation_db.get(Service, service_id)
                validation_execution = validation_db.get(Execution, execution_id)
                if validation_service and validation_execution:
                    validation_run, schedule_validation = _new_validation_run(validation_db, validation_service, validation_execution)
                    validation_db.commit()
                    validation_run_id = validation_run.id
        except Exception as exc:
            # Deployment Validation is optional evidence. Its persistence can
            # never roll back or change the already-committed static scan.
            capture_failure(exc, component="Artifact ingestion", operation="create validation record",
                resource={"service_id": service_id, "execution_id": execution_id})
            logging.getLogger("cats.deployment_validation").exception(
                "Deployment Validation record could not be created", extra={"execution_id": execution_id})
    if schedule_validation and validation_run_id:
        _submit_validation_run(validation_run_id)
    return {"accepted": True, "duplicate": False, "execution_id": execution_id,
            "deployment_validation_run_id": validation_run_id}


@app.get("/home", response_class=HTMLResponse)
def public_home(request: Request, auth: AuthContext | None = Depends(optional_user)):
    if auth:
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(request, "home.html", {
        "current_user": auth.user if auth else None,
        "csrf_token": auth.csrf_token if auth else "",
        "can": auth.has if auth else (lambda _permission: False),
        "themes": THEMES,
        "pending_request_count": 0,
        "pending_poam_count": 0,
    })


def _check_public_job_access(job: dict, auth: AuthContext | None, request: Request) -> None:
    from .scan_access import authorize_job
    service_id = job.get("ingest_service_db_id")
    if service_id is None and job.get("ingest_service_id"):
        with SessionLocal() as access_db:
            service_id = access_db.scalar(select(Service.id).where(Service.service_key == job["ingest_service_id"]))
    authorize_job(job, auth, request, service_id=service_id)


def _authorized_public_job(job_id: str, auth: AuthContext | None, request: Request) -> dict:
    with PUBLIC_JOB_LOCK:
        job = dict(PUBLIC_JOBS.get(job_id, {}))
    if not job:
        raise HTTPException(status_code=404, detail="Job not found or expired")
    _check_public_job_access(job, auth, request)
    return job


def _public_job_projection(job: dict) -> dict:
    from .scan_access import public_projection
    provenance = {}
    path = PUBLIC_JOB_ROOT / job["job_id"] / "output" / "worker-provenance.json"
    try:
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 4 * 1024 * 1024:
            provenance = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return public_projection(job, provenance)


def self_service_context(request: Request, mode: str, image_list: str = "", chart_url: str = "", status_message: str | None = None, job_id: str | None = None, auth: AuthContext | None = None, services: list[Service] | None = None, ingest_service_id: str = "", archive_names: list[str] | None = None, sbom_formats: list[str] | None = None, cyclonedx_spec_version: str = "1.5", ingest_service_version: str = "", ingest_scope: str = "auto"):
    with PUBLIC_JOB_LOCK:
        job_snapshot = dict(PUBLIC_JOBS.get(job_id, {})) if job_id else {}
    if job_snapshot:
        from .scan_access import public_projection
        _check_public_job_access(job_snapshot, auth, request)
        job_snapshot = _public_job_projection(job_snapshot)
    descriptions = {
        "scan": "Review public container images without creating a persistent service record.",
        "sbom": "Generate one or more standard SBOM documents from a single image inventory.",
        "patch": "Request patched image outputs for public container images without changing a persistent service record.",
    }
    progress_phases = (
        [("prepare_inputs", "Prepare"), ("generate_sboms", "Generate")]
        if mode == "sbom"
        else [("prepare_inputs", "Prepare"), ("compose_discovery", "Compose"), ("generate_sboms", "SBOM"), ("scan_sboms", "Scan"), ("configuration_scan", "Configuration"), ("report_results", "Report")]
    )
    return templates.TemplateResponse(request, "self_service.html", {
        "current_user": auth.user if auth else None, "csrf_token": auth.csrf_token if auth else "", "can": auth.has if auth else (lambda _permission: False),
        "themes": THEMES, "pending_request_count": 0, "pending_poam_count": 0,
        "mode": mode, "description": descriptions[mode], "image_list": image_list, "chart_url": chart_url,
        "archive_names": archive_names or [],
        "authenticated_services": services or [], "authenticated_ingest": bool(auth and auth.accessible_service_ids("scan.ingest") != set()),
        "service_version_options": {service.service_key: [version.version for version in service.versions]
                                    for service in (services or [])},
        "ingest_service_id": ingest_service_id,
        "ingest_service_version": ingest_service_version,
        "ingest_scope": ingest_scope,
        "status_message": status_message, "job_id": job_id, "job": job_snapshot,
        "sbom_output_formats": SBOM_OUTPUT_FORMATS,
        "selected_sbom_formats": sbom_formats or ["cyclonedx-json"],
        "cyclonedx_spec_versions": CYCLONEDX_SPEC_VERSIONS,
        "cyclonedx_spec_version": cyclonedx_spec_version,
        "progress_phases": progress_phases,
        "progress_order": ["queued", *(phase for phase, _label in progress_phases)],
    })


def _stamp_job_transition(current: dict, values: dict, terminal_statuses: set[str]) -> None:
    """Attach stable lifecycle timestamps without persisting elapsed counters."""
    next_status = str(values.get("status") or current.get("status") or "").lower()
    timestamp = utcnow().isoformat()
    if next_status == "running" and not (values.get("started_at") or current.get("started_at")):
        values["started_at"] = timestamp
    if next_status in terminal_statuses and not (values.get("finished_at") or current.get("finished_at")):
        values["finished_at"] = timestamp


def _public_job_update(job_id: str, **values):
    with PUBLIC_JOB_LOCK:
        if job_id in PUBLIC_JOBS:
            _stamp_job_transition(
                PUBLIC_JOBS[job_id], values,
                {"complete", "incomplete", "error", "cancelled"},
            )
            if hasattr(PUBLIC_JOBS, "update_job"):
                PUBLIC_JOBS.update_job(job_id, values)
            else:
                PUBLIC_JOBS[job_id].update(values)


def _safe_chart_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    return bool(normalized) and not normalized.startswith("/") and ".." not in normalized.split("/")


def _stage_public_chart(input_dir: Path, archive: bytes, filename: str, *, close_archive: bool = True) -> None:
    """Extract one uploaded Helm archive into the ephemeral charts directory."""
    try:
        extract_chart(archive, filename or "chart.tgz", input_dir / "charts")
    except ValueError as exc:
        raise HTTPException(status_code=413 if "exceeds configured" in str(exc) else 400, detail=str(exc)) from exc
    finally:
        if close_archive and isinstance(archive, DownloadedChart):
            archive.close()


from .scan_acquisition import (_helm_request_detail, _helm_index_url, _fetch_public_stream,
                               _fetch_public_url, _download_oci_chart, _download_public_chart)


def _discover_helm_repository(url: str, certificates: list[dict] | None = None) -> dict:
    """Fetch repository metadata only; chart packages are materialized separately."""
    raw_url = str(url or "").strip()
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(422, detail="Helm repository URL must use http or https")
    index_url = _helm_index_url(raw_url)
    data, final_url = _fetch_public_url(index_url, certificates)
    try:
        index = yaml.safe_load(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, yaml.YAMLError):
        index = None
    if not isinstance(index, dict) or not isinstance(index.get("entries"), dict):
        raise HTTPException(400, detail=f"Malformed Helm index: repository does not provide a valid index.yaml [{_helm_request_detail('repository index retrieval', index_url, final_url)}]")
    charts = []
    for chart_name, raw_versions in sorted(index["entries"].items(), key=lambda item: str(item[0])):
        versions = []
        for item in raw_versions if isinstance(raw_versions, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("urls"), list) or not item["urls"] or not isinstance(item["urls"][0], str):
                continue
            versions.append({
                "version": str(item.get("version") or ""),
                "app_version": str(item.get("appVersion") or ""),
                "created": str(item.get("created") or ""),
                "digest": str(item.get("digest") or ""),
                "url": urllib.parse.urljoin(final_url, item["urls"][0]),
            })
        if versions:
            charts.append({"name": str(chart_name), "versions": versions, "latest": versions[0]})
    if not charts:
        raise HTTPException(400, detail=f"Helm repository index contains no chart versions [{_helm_request_detail('chart selection', index_url, final_url)}]")
    return {
        "repository_url": _safe_artifact_source_reference(raw_url, "repository"),
        "index_url": _safe_artifact_source_reference(final_url, "repository"),
        "api_version": str(index.get("apiVersion") or ""),
        "generated": str(index.get("generated") or ""),
        "charts": charts,
    }


def _primary_chart_markers(source: dict[str, str]) -> list[str]:
    """Exclude chart dependencies nested below another chart root."""
    markers = {PurePosixPath(name) for name in source if PurePosixPath(name).name == "Chart.yaml"}
    return sorted(str(marker) for marker in markers if not any(
        parent / "Chart.yaml" in markers for parent in marker.parent.parents
    ))


def _chart_identity(source: dict[str, str]) -> tuple[str, str]:
    markers = _primary_chart_markers(source)
    if len(markers) != 1:
        raise HTTPException(422, detail="A Helm Chart artifact must contain exactly one chart root")
    try:
        metadata = yaml.safe_load(source[markers[0]]) or {}
    except yaml.YAMLError as exc:
        raise HTTPException(422, detail="Helm Chart.yaml is invalid") from exc
    name, version = str(metadata.get("name") or "").strip(), str(metadata.get("version") or "").strip()
    if not name or not version:
        raise HTTPException(422, detail="Helm Chart.yaml must declare name and version")
    return name, version


def _run_public_scan(job_id: str, image_list: str):
    """Reject obsolete in-process scanner calls, including historical test hooks."""
    raise RuntimeError("Portal scanner execution is disabled; use the dedicated scan-worker")


def _public_chart_skip_entry(source: str, error: object) -> str:
    """Return a compact, human-readable missing-evidence entry.

    The value is deliberately stored as one line because the same file is
    consumed by the GitLab report-to-portal script and by the standalone
    worker.  Keep the source first so it remains useful even when the error
    text is abbreviated.
    """
    from .oci_diagnostics import OciPullFailure

    source = str(source).replace("\r", " ").replace("\n", " ")
    if "://" in source:
        source = _helm_request_detail("source", source).split("requested=", 1)[1]
    if isinstance(error, OciPullFailure):
        diagnostic = error.diagnostic
        exit_code = diagnostic["helm_exit_code"]
        exit_detail = f"; Helm exit {exit_code}" if exit_code is not None else ""
        reference_detail = _helm_request_detail('oci_acquisition', diagnostic['attempted_reference']).replace(
            '; requested=', '; reference=', 1)
        detail = (f"{error.detail} [category={diagnostic['failure_category']}"
                  f"{exit_detail}; {reference_detail}]")
        return f"{source} :: {detail}"
    detail = str(getattr(error, "detail", error)).strip().replace("\r", " ").replace("\n", " ")
    return f"{source} :: {detail[-500:] or 'chart could not be retrieved'}"


def _retained_helm_sources(archives: list[tuple[bytes, str]], *, preserve_archives: bool = False, assessment_profile: dict | None = None) -> tuple[dict[str, str], int]:
    """Use the scanner's guarded archive staging to produce one retained snapshot."""
    if not archives:
        raise HTTPException(status_code=422, detail="No Helm chart archives were supplied")
    with ExitStack() as cleanup, tempfile.TemporaryDirectory(prefix="cats-artifact-helm-") as temporary:
        if not preserve_archives:
            cleanup.callback(close_downloads, archives)
        root = Path(temporary)
        if assessment_profile is not None and len(archives) != 1:
            raise HTTPException(422, 'Choose one chart archive when saving assessment values')
        for archive, filename in archives:
            _stage_public_chart(root, archive, filename, close_archive=not preserve_archives and assessment_profile is None)
        charts_dir = root / "charts"
        source = _collect_helm_source_files(charts_dir)
        if not source:
            raise HTTPException(status_code=422, detail="Helm source could not be retained within the configured source-size policy")
        if assessment_profile is not None:
            # Editable revisions retain bounded text only. Other chart files must be supplied again in the exact original archive.
            complete = all(path.relative_to(charts_dir).as_posix() in source and
                           path.read_bytes() == source[path.relative_to(charts_dir).as_posix()].encode('utf-8')
                           for path in charts_dir.rglob('*') if path.is_file())
            assessment_profile['required_archive_digest'] = None if complete else archive_digest(archives[0][0])
        chart_count = len(_primary_chart_markers(source))
        return source, chart_count


def _safe_artifact_source_reference(value: str, source_method: str) -> str:
    """Persist useful provenance without retaining URL credentials or tokens."""
    raw = str(value or "").strip()
    if source_method == "upload":
        return "upload"
    parsed = urllib.parse.urlsplit(raw)
    hostname = parsed.hostname or ""
    if parsed.port:
        hostname = f"{hostname}:{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, hostname, parsed.path, "", ""))[:240]


def _persist_uploaded_artifact(
    db: Session, auth: AuthContext, service: Service, artifact_type: str,
    source: dict[str, str], *, source_reference: str, artifact_name: str,
    source_type: str | None = None, chart_name: str | None = None,
    chart_version: str | None = None, parent_repository_id: int | None = None,
    source_metadata: dict | None = None,
) -> ServiceArtifact:
    artifact = ServiceArtifact(
        service_id=service.id, artifact_type=artifact_type,
        artifact_name=artifact_name[:240], source_reference=source_reference[:240],
        source_type=source_type, chart_name=chart_name, chart_version=chart_version,
        parent_repository_id=parent_repository_id, source_metadata=source_metadata or {},
    )
    db.add(artifact)
    db.flush()
    db.add(_artifact_revision(source, artifact_id=artifact.id, number=1, label="ORIGINAL", user_id=auth.user.id,
                              source_metadata=source_metadata))
    record_audit(
        db, auth, "artifact.uploaded", "service_artifact", artifact.id,
        service_id=service.id, artifact_type=artifact_type,
        source_reference=source_reference, file_count=len(source), revision=1,
    )
    return artifact


def _reconcile_repository_catalog(db: Session, auth: AuthContext, service: Service,
                                  repository: ServiceArtifact, catalog: dict) -> list[ServiceArtifact]:
    existing = {item.chart_name: item for item in db.scalars(select(ServiceArtifact).where(
        ServiceArtifact.service_id == service.id,
        ServiceArtifact.parent_repository_id == repository.id,
        ServiceArtifact.artifact_type == "helm_chart",
    )).all()}
    discovered = []
    for item in catalog.get("charts") or []:
        name = str(item.get("name") or "")
        latest = item.get("latest") or {}
        chart = existing.get(name)
        if not chart:
            chart = ServiceArtifact(
                service_id=service.id, artifact_type="helm_chart",
                artifact_name=f"repo-{repository.id}:{name}"[:240], chart_name=name,
                chart_version=str(latest.get("version") or ""), source_type="repository",
                source_reference=repository.source_reference,
                parent_repository_id=repository.id, source_metadata=item,
            )
            db.add(chart)
        else:
            chart.chart_version = str(latest.get("version") or chart.chart_version or "")
            chart.source_metadata = item
            chart.updated_at = utcnow()
            chart.lifecycle_status = "active"
        discovered.append(chart)
    repository.source_metadata = {
        key: value for key, value in catalog.items() if key != "charts"
    } | {"chart_count": len(discovered)}
    repository.last_refreshed_at = utcnow()
    repository.updated_at = utcnow()
    record_audit(db, auth, "artifact.repository_refreshed", "service_artifact", repository.id,
                 service_id=service.id, chart_count=len(discovered))
    return discovered


def _save_chart_assessment(db, artifact_id, documents, profile):
    if documents:
        db.add(ServiceChartAssessmentValues(artifact_id=artifact_id, **profile,
            ciphertext=sealed_values(f'artifact:{artifact_id}', documents)))


def _materialize_repository_chart(db: Session, auth: AuthContext, chart: ServiceArtifact,
                                  certificates: list[dict], version: str = "", documents=None) -> ServiceArtifactRevision:
    if chart.artifact_type != "helm_chart" or chart.source_type != "repository":
        raise HTTPException(422, detail="Only a discovered repository chart can be materialized this way")
    versions = (chart.source_metadata or {}).get("versions") or []
    selected = next((item for item in versions if not version or str(item.get("version")) == version), None)
    if not selected or not selected.get("url"):
        raise HTTPException(404, detail="The selected chart version is not present in the retained repository catalog")
    if documents and chart.revisions:
        raise HTTPException(409, "Assessment values can be saved when materializing the original chart")
    archives = _download_public_chart(str(selected["url"]), certificates)
    profile = {} if documents else None
    source, _count = _retained_helm_sources(archives, assessment_profile=profile)
    actual_name, actual_version = _chart_identity(source)
    if actual_name != chart.chart_name or actual_version != str(selected.get("version") or ""):
        raise HTTPException(422, detail="Materialized chart identity does not match repository metadata")
    latest = max(chart.revisions, key=lambda item: item.revision_number, default=None)
    provenance = {
        "source_type": "repository", "repository_id": chart.parent_repository_id,
        "repository_url": chart.source_reference, "chart_name": actual_name,
        "chart_version": actual_version, "package_url": str(selected["url"]),
        "digest": str(selected.get("digest") or ""),
    }
    revision = _artifact_revision(
        source, artifact_id=chart.id, number=(latest.revision_number if latest else 0) + 1,
        label="ORIGINAL" if not latest else "SOURCE_REFRESH", user_id=auth.user.id,
        source_metadata=provenance,
    )
    db.add(revision)
    _save_chart_assessment(db, chart.id, documents, profile)
    chart.chart_version = actual_version
    chart.updated_at = utcnow()
    record_audit(db, auth, "artifact.chart_materialized", "service_artifact", chart.id,
                 service_id=chart.service_id, chart_name=actual_name, chart_version=actual_version,
                 repository_id=chart.parent_repository_id, revision=revision.revision_number)
    return revision


def _enrich_rendered_resource_lineage(data: dict) -> None:
    """Join affirmative scanner identities to unique retained rendered objects.

    Release namespaces are applied only when the scanner recorded their Helm
    origin. Conflicting chart/document identities remain unresolved.
    """
    overview = data.get("service_overview") if isinstance(data.get("service_overview"), dict) else {}
    resources = overview.get("rendered_resources") or data.get("rendered_resources") or []
    resources = [item for item in resources if isinstance(item, dict)]
    def same_source(left: dict, right: dict) -> bool:
        return bool(left.get("chart_instance_id") and left.get("source_template") and
                    left.get("chart_instance_id") == right.get("chart_instance_id") and
                    str(left["source_template"]).replace("\\", "/") ==
                    str(right.get("source_template") or "").replace("\\", "/"))

    matches_by_resource = {}
    for finding in data.get("policy_findings") or []:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") or {}
        if not isinstance(evidence, dict):
            continue
        lineages = [evidence.get("resource_lineage"), *(evidence.get("candidate_resources") or [])]
        for lineage in lineages:
            if not isinstance(lineage, dict) or not lineage.get("kind") or not lineage.get("name"):
                continue
            matched = []
            for index, resource in enumerate(resources):
                metadata = resource.get("metadata") or {}
                if (resource.get("kind") != lineage["kind"] or metadata.get("name") != lineage["name"] or
                        resource.get("apiVersion", "") != lineage.get("api_version", "")):
                    continue
                namespace = metadata.get("namespace")
                if namespace and namespace != lineage.get("namespace", ""):
                    continue
                if not namespace and lineage.get("namespace") and lineage.get("namespace_source") != "helm-release":
                    continue
                source = str(resource.get("_cats_source_file") or resource.get("source_file") or "").replace("\\", "/")
                template = str(lineage.get("source_template") or "").replace("\\", "/")
                if source and template and not (source == template or source.endswith("/" + template) or template.endswith("/" + source)):
                    continue
                existing = resource.get("_cats_resource_lineage") or resource.get("_cats_lineage") or {}
                if any(key in existing and key in lineage and existing[key] != lineage[key]
                       for key in ("chart_instance_id", "chart_id", "execution_id", "execution_key", "source_execution_id")):
                    continue
                if (existing.get("rendered_artifact") != lineage.get("rendered_artifact") and
                        existing.get("rendered_artifact") and not same_source(existing, lineage)):
                    continue
                if (existing.get("rendered_artifact") == lineage.get("rendered_artifact") and
                        "document_index" in existing and "document_index" in lineage and
                        existing["document_index"] != lineage["document_index"]):
                    continue
                matched.append(index)
            if len(matched) != 1:
                continue
            document = {key: value for key, value in lineage.items() if key not in {
                "container_type", "container_name", "yaml_path", "start_line", "end_line", "containers"}}
            matches_by_resource.setdefault(matched[0], {})[json.dumps(document, sort_keys=True)] = document
    for index, candidates in matches_by_resource.items():
        documents = list(candidates.values())
        lineage = documents[0]
        identity_keys = ("api_version", "kind", "name", "namespace", "namespace_source", "chart_id",
                         "execution_id", "execution_key", "source_execution_id")
        if any(not same_source(lineage, other) or
               any(lineage.get(key) != other.get(key) for key in identity_keys) or
               (lineage.get("rendered_artifact") == other.get("rendered_artifact") and
                lineage.get("document_index") != other.get("document_index"))
               for other in documents[1:]):
            continue
        resource = resources[index]
        resource["_cats_resource_lineage_evidence"] = documents
        resource["_cats_resource_lineage"] = lineage
        if lineage.get("namespace_source") == "helm-release" and lineage.get("namespace"):
            resource.setdefault("metadata", {}).setdefault("namespace", lineage["namespace"])
        if lineage.get("source_template"):
            resource.setdefault("_cats_source_file", lineage["source_template"])


def _enrich_values_source_mappings(data: dict, source_files: dict[str, str]) -> None:
    """Prove simple template-to-values mappings without guessing composites."""
    overview = data.get("service_overview") if isinstance(data.get("service_overview"), dict) else {}
    resources = overview.get("rendered_resources") if isinstance(overview.get("rendered_resources"), list) else []

    def value_exists(document: object, dotted: str) -> bool:
        cursor = document
        for key in dotted.split("."):
            if not isinstance(cursor, dict) or key not in cursor:
                return False
            cursor = cursor[key]
        return True

    for resource in resources:
        if not isinstance(resource, dict):
            continue
        from .remediation_sources import retained_source_paths
        template_paths = retained_source_paths(resource.get("_cats_source_file"), source_files)
        template_path = template_paths[0] if len(template_paths) == 1 else None
        if not template_path or "/templates/" not in "/" + template_path:
            continue
        prefix = template_path.rsplit("/templates/", 1)[0] if "/templates/" in template_path else ""
        values_path = f"{prefix}/values.yaml" if prefix else "values.yaml"
        if values_path not in source_files:
            continue
        try:
            values_document = yaml.safe_load(source_files[values_path]) or {}
        except yaml.YAMLError:
            continue
        template = source_files[template_path]
        mappings = [item for item in (resource.get("_cats_source_mappings") or []) if isinstance(item, dict)]
        from .remediation_sources import container_entries
        # A whole-template expression cannot identify one of multiple containers.
        if len(container_entries(resource)) != 1:
            continue
        # An image value is proved by evidence rather than template shape: exactly
        # one `image: {{ .Values.<key> }}` line in the template, and the value at
        # that key equals the image this container actually rendered. Conditionals
        # or other documents in the same template cannot change that proof.
        image_pattern = r"(?m)^\s*image\s*:\s*['\"]?\s*{{-?\s*\.Values\.([A-Za-z0-9_.]+)(?:\s*\|\s*(?:quote|squote))*\s*-?}}\s*['\"]?\s*$"
        image_matches = re.findall(image_pattern, template)
        rendered_image = container_entries(resource)[0][1].get("image")

        def values_value(dotted):
            cursor = values_document
            for key in dotted.split("."):
                cursor = cursor.get(key) if isinstance(cursor, dict) else None
            return cursor
        simple = not (len(re.findall(r"(?m)^kind\s*:", template)) > 1 or re.search(r"{{-?\s*(?:range|if|with)\b", template))
        # Several image lines (sidecars, CronJobs, several workloads per template)
        # are resolved only when exactly one distinct values key holds this
        # container's rendered image; reuse of that key by other workloads renders
        # the same original image, so rewriting it remains exact.
        proven = sorted({key for key in image_matches if value_exists(values_document, key)
                         and isinstance(values_value(key), str) and values_value(key) == rendered_image})
        if simple and len(image_matches) == 1 and value_exists(values_document, image_matches[0]):
            proven = [image_matches[0]]
        if len(proven) == 1:
            image_matches = proven
            if not any(
                    item.get("field_path") == "spec.template.spec.containers[].image" for item in mappings):
                mappings.append({"field_path": "spec.template.spec.containers[].image", "template": template_path,
                                 "values_file": values_path, "values_key": f".Values.{image_matches[0]}", "ambiguous": False})
                resource["_cats_source_mappings"] = mappings
        if (len(re.findall(r"(?m)^kind\s*:", template)) > 1 or
                re.search(r"{{-?\s*(?:range|if|with)\b", template)):
            continue
        for yaml_key, field_path in (
            ("allowPrivilegeEscalation", "securityContext.allowPrivilegeEscalation"),
            ("privileged", "securityContext.privileged"),
            ("readOnlyRootFilesystem", "securityContext.readOnlyRootFilesystem"),
            ("runAsNonRoot", "securityContext.runAsNonRoot"),
        ):
            pattern = rf"(?m)^\s*{re.escape(yaml_key)}\s*:\s*['\"]?\s*{{{{-?\s*\.Values\.([A-Za-z0-9_.]+)(?:\s*\|\s*(?:quote|squote))*\s*-?}}}}\s*['\"]?\s*$"
            matches = re.findall(pattern, template)
            if len(matches) == 1 and value_exists(values_document, matches[0]) and not any(
                    item.get("field_path") == field_path for item in mappings):
                mappings.append({"field_path": field_path, "template": template_path, "values_file": values_path,
                                 "values_key": f".Values.{matches[0]}", "ambiguous": False})
        for object_key, fields in (
            ("securityContext", ("allowPrivilegeEscalation", "privileged", "readOnlyRootFilesystem",
                                 "runAsNonRoot", "runAsUser", "capabilities.drop")),
            ("resources", ("requests.cpu", "requests.memory", "limits.cpu", "limits.memory")),
        ):
            # Support only a direct object expansion immediately below its key.
            pattern = (rf"(?m)^([ \t]*){object_key}\s*:\s*\n[ \t]*{{{{-?\s*toYaml\s+"
                       r"\.Values\.([A-Za-z0-9_.]+)\s*\|\s*(?:nindent|indent)\s+\d+\s*-?}}[ \t]*$")
            object_matches = list(re.finditer(pattern, template))
            if len(object_matches) != 1:
                continue
            match = object_matches[0]
            container_name = container_entries(resource)[0][1].get("name")
            preceding = template[:match.start()].splitlines()
            # Reject pod-level objects and expansions inside loops/conditionals.
            if any(re.search(r"{{-?\s*(?:range|if|with)\b", line) for line in preceding):
                continue
            parent = next((line for line in reversed(preceding) if line.strip() and
                           len(line) - len(line.lstrip()) < len(match.group(1))), "")
            if not re.fullmatch(r"\s*-\s*name:\s*" + re.escape(str(container_name)) + r"\s*", parent):
                continue
            dotted = match.group(2)
            cursor = values_document
            for key in dotted.split("."):
                cursor = cursor.get(key) if isinstance(cursor, dict) else None
            if not isinstance(cursor, dict):
                continue
            for leaf in fields:
                field_path = f"{object_key}.{leaf}"
                if not any(item.get("field_path") == field_path for item in mappings):
                    mappings.append({"field_path": field_path, "template": template_path,
                                     "values_file": values_path, "values_key": f".Values.{dotted}.{leaf}",
                                     "ambiguous": False})
        resource["_cats_source_mappings"] = mappings


from concurrent.futures import ThreadPoolExecutor as _PreparationPool
_SCAN_PREPARATION_POOL = _PreparationPool(max_workers=2, thread_name_prefix="scan-prepare")
_SCAN_PREPARATION_SLOTS = threading.BoundedSemaphore(2)


@contextmanager
def _scan_preparation_slot():
    if not _SCAN_PREPARATION_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Scan preparation is busy; retry shortly")
    try:
        yield
    finally:
        _SCAN_PREPARATION_SLOTS.release()


async def _prepare_public_scan(*args, **kwargs):
    with _scan_preparation_slot():
        import functools
        future = asyncio.get_running_loop().run_in_executor(
            _SCAN_PREPARATION_POOL, functools.partial(_start_public_scan, *args, **kwargs))
        try:
            return await asyncio.shield(future)
        except asyncio.CancelledError:
            # Keep uploaded streams alive and retain the preparation slot until
            # the bounded background operation has finished.
            await asyncio.shield(future)
            raise


def _stage_scan_inputs(directory, job_id, lines, chart_archives, image_archive, compose_uploads,
                       compose_variables, trusted_ca_certificates, definition_skipped, *, project_submission=False):
    from .compose_ingestion import ComposeInputError
    job_input = prepare_scan_input(directory, trusted_ca_certificates)
    skipped_charts: list[str] = list(definition_skipped or [])
    for archive, filename in chart_archives:
        try:
            _stage_public_chart(job_input, archive, filename)
        except Exception as exc:
            if project_submission:
                raise
            skipped_charts.append(_public_chart_skip_entry(filename or "uploaded chart", exc))
    if skipped_charts:
        (job_input / "skipped_charts.txt").write_text("\n".join(skipped_charts) + "\n", encoding="utf-8")
    if image_archive:
        image_dir = job_input / "image-archives"
        image_dir.mkdir(parents=True, exist_ok=True)
        image_bytes, image_filename = image_archive
        max_bytes = int(os.getenv("CATS_PUBLIC_MAX_IMAGE_ARCHIVE_BYTES", str(2 * 1024 * 1024 * 1024)))
        safe_name = Path(image_filename or "images.tar").name
        if not safe_name.lower().endswith((".tar", ".tar.gz", ".tgz")):
            raise HTTPException(status_code=400, detail="Docker image upload must be a .tar, .tar.gz, or .tgz archive")
        source = image_bytes if hasattr(image_bytes, "read") else __import__("io").BytesIO(image_bytes)
        source.seek(0)
        size = 0
        with (image_dir / safe_name).open("wb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(413, "Docker image archive is too large")
                if shutil.disk_usage(job_input).free < len(chunk) + 64 * 1024**2:
                    raise HTTPException(507, "Insufficient scan staging capacity")
                target.write(chunk)
    if compose_uploads:
        from .compose_ingestion import stage_uploads
        try:
            stage_uploads(job_input, compose_uploads)
            if project_submission:
                from .compose_ingestion import compose_candidates, default_compose_order, discover
                compose_root = job_input / ".cats-compose"
                selected = default_compose_order(compose_candidates(compose_root))
                if not selected or not discover(compose_root, selected).get("services"):
                    raise HTTPException(422, "Upload one Compose document or a conventional base/override bundle defining services")
        except ComposeInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        if compose_variables:
            from .compose_scan import COMPOSE_VARIABLES_FILE
            # Keep values in the private input envelope, never public job metadata.
            (job_input / COMPOSE_VARIABLES_FILE).write_text(json.dumps(compose_variables, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    checksum = pack_scan_input(job_input, job_id, lines)
    # The checked envelope now owns uploaded image and Compose bytes. Retain only small
    # request metadata and immutable chart sources for subsequent ingestion.
    if (job_input / "image-archives").exists():
        shutil.rmtree(job_input / "image-archives")
    compose_root = job_input / ".cats-compose"
    if compose_root.exists():
        # stage_uploads creates this fixed child inside the checked input directory.
        if not compose_root.resolve().is_relative_to(job_input.resolve()):
            raise HTTPException(422, "Invalid Compose staging directory")
        shutil.rmtree(compose_root)
    if compose_variables:
        (job_input / COMPOSE_VARIABLES_FILE).unlink(missing_ok=True)
    return skipped_charts, checksum


def _start_public_scan(image_list: str, chart_archives: list[tuple[bytes, str]] | None = None, chart_urls: list[str] | None = None, image_archive: tuple[bytes, str] | None = None, ingest_service_id: str | None = None, job_kind: str = "scan", sbom_formats: list[str] | None = None, cyclonedx_spec_version: str = "1.5", trusted_ca_certificates: list[dict] | None = None, definition_context: dict | None = None, definition_sources: list[str] | None = None, definition_skipped: list[str] | None = None, definition_summary: dict | None = None, ingest_service_version: str = "", definition_component: dict | None = None, definition_components: list[dict] | None = None, owner_user_id: int | None = None, capability_token: str | None = None, ingest_scope: str = "auto", compose_uploads: list[tuple[Any, str]] | None = None, compose_files: list[str] | None = None, compose_profiles: list[str] | None = None, compose_preview: bool = False, proposal_context: dict | None = None, schedule_context: dict | None = None, compose_variables: dict[str, str] | None = None, helm_values: list[str] | None = None, reassessment_event_id: str | None = None) -> str:
    from .compose_ingestion import ComposeInputError, validate_variables
    try:
        compose_variables = validate_variables({} if compose_variables is None else compose_variables)
    except ComposeInputError as exc:
        raise HTTPException(422, str(exc)) from None
    lines = [line.strip() for line in image_list.splitlines() if line.strip()]
    chart_archives = chart_archives or []
    compose_uploads = compose_uploads or []
    compose_files = [name.strip() for name in (compose_files or []) if name.strip()]
    compose_profiles = [name.strip() for name in (compose_profiles or []) if name.strip()]
    if compose_preview:
        ingest_service_id = None
        ingest_service_version = ""
    chart_urls = [url.strip() for url in (chart_urls or []) if url.strip()]
    definition_sources = [url.strip() for url in (definition_sources or []) if url.strip()]
    helm_values = checked_values(helm_values if helm_values is not None else [])
    if helm_values and (job_kind != "scan" or compose_preview or not (
            chart_archives or chart_urls or definition_component or definition_components)):
        raise HTTPException(422, "Assessment values require a Helm chart scan")
    if job_kind not in {"scan", "sbom"}:
        raise HTTPException(status_code=400, detail="Unsupported analysis job type")
    format_values = sbom_formats if sbom_formats is not None else (["cyclonedx-json"] if job_kind == "sbom" else ["syft-json"])
    requested_sbom_formats = list(dict.fromkeys(format_values))
    if any(format_name not in SBOM_OUTPUT_FORMATS for format_name in requested_sbom_formats):
        raise HTTPException(status_code=400, detail="Select only supported SBOM formats")
    if job_kind == "sbom" and not requested_sbom_formats:
        raise HTTPException(status_code=400, detail="Select at least one SBOM format")
    if cyclonedx_spec_version not in CYCLONEDX_SPEC_VERSIONS:
        raise HTTPException(status_code=400, detail="Unsupported CycloneDX specification version")
    if job_kind == "sbom" and (chart_archives or chart_urls or compose_uploads or compose_files or compose_profiles or compose_preview or compose_variables):
        raise HTTPException(status_code=400, detail="SBOM generation accepts container images or image archives")
    if compose_preview and not compose_uploads:
        raise HTTPException(status_code=400, detail="Upload Compose files or a bundle to preview")
    if (compose_files or compose_profiles or compose_variables) and not compose_uploads:
        raise HTTPException(status_code=400, detail="Upload Compose files or a bundle to use Compose options")
    if not lines and not chart_archives and not chart_urls and not image_archive and not definition_sources and not definition_component and not definition_components and not compose_uploads:
        detail = "Provide an image reference or image archive" if job_kind == "sbom" else "Provide an image reference, image archive, Helm chart, or Compose files"
        raise HTTPException(status_code=400, detail=detail)
    if len(lines) > int(os.getenv("CATS_PUBLIC_MAX_IMAGES", "50")):
        raise HTTPException(status_code=413, detail="Too many image references")
    service_db_id = None
    if ingest_service_id:
        with SessionLocal() as identity_db:
            selected = identity_db.scalar(select(Service).where(Service.service_key == ingest_service_id))
            if selected is None:
                raise HTTPException(404, detail="Service not found")
            service_db_id = selected.id
            current = identity_db.get(ServiceVersion, selected.current_version_id) if selected.current_version_id else None
            if not ingest_service_version:
                ingest_service_version = current.version if current else (selected.manual_version or "Unversioned")
    job_id = schedule_context["job_id"] if schedule_context else uuid.uuid4().hex
    from .scan_access import admission_policy
    security = admission_policy(owner_user_id, service_db_id)
    skipped_charts = list(definition_skipped or [])
    payload = {"job_id": job_id, "job_kind": job_kind, "status": "preparing", "phase": "prepare", "summary": {}, "skipped_charts": skipped_charts, "ingest_service_id": ingest_service_id or "", "ingest_service_version": ingest_service_version, "ingest_scope": ingest_scope, "image_list": "\n".join(lines), "chart_url": "\n".join(chart_urls), "chart_names": [name for _, name in chart_archives], "archive_names": [name for _, name in chart_archives] + ([image_archive[1]] if image_archive else []) + [name for _, name in compose_uploads], "compose_enabled": bool(compose_uploads), "compose_files": compose_files, "compose_profiles": compose_profiles, "compose_preview": compose_preview, "sbom_formats": requested_sbom_formats, "cyclonedx_spec_version": cyclonedx_spec_version, "definition_context": definition_context or {}, "definition_component": definition_component or {}, "definition_components": definition_components or [], "owner_user_id": owner_user_id, "definition_summary": definition_summary or {}, "created_at": utcnow().isoformat(), "input_digest": ""}
    if chart_archives or chart_urls or definition_component or definition_components:
        payload["helm_assessment_required"] = True
    if helm_values:
        payload["helm_values_configured"] = True
    payload["proposal_context"] = proposal_context or {}
    if reassessment_event_id:
        payload["reassessment_event_id"] = reassessment_event_id
    if schedule_context:
        payload["schedule_context"] = schedule_context
    payload.update(security)
    if owner_user_id is None:
        if not capability_token:
            raise HTTPException(401, "Anonymous scans require a private access capability")
        import hashlib
        payload["access_token_hash"] = hashlib.sha256(capability_token.encode()).hexdigest()
    # Reserve durable capacity before creating any staged files.
    with PUBLIC_JOB_LOCK:
        PUBLIC_JOBS[job_id] = payload
    job_input = PUBLIC_JOB_ROOT / job_id / "input"
    try:
        skipped_charts, input_digest = _stage_scan_inputs(job_input.parent, job_id, lines, chart_archives,
            image_archive, compose_uploads, compose_variables, trusted_ca_certificates, definition_skipped)
        save_job_values(job_input.parent, job_id, helm_values)
        _public_job_update(job_id, status="queued", phase="queued", skipped_charts=skipped_charts, input_digest=input_digest)
    except BaseException:
        if job_input.parent.exists(): shutil.rmtree(job_input.parent)
        _public_job_update(job_id, status="error", phase="prepare", error="Submission preparation failed", finished_at=utcnow().isoformat())
        raise
    return job_id


@app.get("/scan", response_class=HTMLResponse)
def public_scan(request: Request, job_id: str | None = None, db: Session = Depends(get_db), auth: AuthContext | None = Depends(optional_user)):
    image_list = ""
    chart_url = ""
    archive_names: list[str] = []
    ingest_service_id = ""
    ingest_service_version = ""
    ingest_scope = "auto"
    if job_id:
        _authorized_public_job(job_id, auth, request)
        job_input = PUBLIC_JOB_ROOT / job_id / "input" / "images.txt"
        if job_input.exists():
            try:
                image_list = job_input.read_text(encoding="utf-8")
            except OSError:
                image_list = ""
        with PUBLIC_JOB_LOCK:
            job = PUBLIC_JOBS.get(job_id, {})
            image_list = str(job.get("image_list") or image_list)
            chart_url = str(job.get("chart_url") or "")
            archive_names = [str(name) for name in (job.get("archive_names") or [])]
            ingest_service_id = str(job.get("ingest_service_id") or "")
            ingest_service_version = str(job.get("ingest_service_version") or "")
            ingest_scope = str(job.get("ingest_scope") or "auto")
    services = []
    if auth and auth.accessible_service_ids("scan.ingest") != set():
        scoped = auth.accessible_service_ids("scan.ingest")
        from .imported_services import imported_service_predicate
        query = select(Service).where(~imported_service_predicate(Service.id)).order_by(Service.name)
        services = list(db.scalars(query))
        if scoped is not None:
            services = [service for service in services if service.id in scoped]
    return self_service_context(request, "scan", image_list=image_list, chart_url=chart_url, archive_names=archive_names, job_id=job_id, auth=auth, services=services, ingest_service_id=ingest_service_id, ingest_service_version=ingest_service_version, ingest_scope=ingest_scope)


def _parse_compose_variables(raw: Any) -> dict[str, str]:
    from .compose_ingestion import ComposeInputError, MAX_VARIABLE_BYTES, validate_variables
    try:
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_VARIABLE_BYTES:
            raise ComposeInputError("Limit total size to 64 KiB.")
        return validate_variables(json.loads(raw))
    except ComposeInputError as exc:
        raise HTTPException(422, str(exc)) from None
    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(422, "Use a JSON object of text values.") from None


async def _compose_inspection_files(request: Request) -> str | None:
    # Form defaults collapse an explicit empty selection into an omitted field.
    # Keep that distinction so skipping all documents does not select them again.
    value = (await request.form()).get("compose_files")
    if value is not None and not isinstance(value, str):
        raise HTTPException(422, "Compose file order must contain text paths.")
    return value


@app.post("/api/public/compose/files")
def inspect_compose_uploads(compose_uploads: list[UploadFile] = File(...), compose_files: str | None = Depends(_compose_inspection_files),
                            compose_profiles: str = Form(""), compose_variables: str = Form("{}")):
    """Inspect temporary uploads; no job, images, or source contents are retained."""
    from .compose_ingestion import ComposeInputError, compose_candidates, default_compose_order, discover, stage_uploads
    variables = _parse_compose_variables(compose_variables)
    try:
        with tempfile.TemporaryDirectory(prefix="cats-compose-inspect-") as temporary:
            staged = stage_uploads(Path(temporary), [(upload.file, upload.filename or "")
                                                     for upload in compose_uploads])
            candidates = compose_candidates(staged["root"])
            defaults = default_compose_order(candidates)
            selected = defaults if compose_files is None else [name.strip() for name in compose_files.splitlines() if name.strip()]
            if len(selected) != len(set(selected)) or any(name not in candidates for name in selected):
                raise ComposeInputError("Select each detected Compose document at most once.")
            profiles = [name.strip() for name in re.split(r"[,\r\n]+", compose_profiles) if name.strip()]
            missing = discover(staged["root"], selected, profiles, variables=variables)["missing_variables"] if selected else []
            return JSONResponse({"files": candidates, "default_files": defaults, "missing_variables": missing},
                                headers={"Cache-Control": "no-store"})
    except ComposeInputError as exc:
        raise HTTPException(422, str(exc)) from None


@app.post("/scan", response_class=HTMLResponse)
async def public_scan_submit(request: Request, image_list: str = Form(""), chart_url: str = Form(""), chart_archive: UploadFile | None = File(None), ingest_service_id: str = Form(""), ingest_service_version: str = Form(""), ingest_scope: str = Form("auto"), db: Session = Depends(get_db), auth: AuthContext | None = Depends(optional_user)):
    import secrets
    ingest_scope = ingest_scope if isinstance(ingest_scope, str) else "auto"
    capability_token = secrets.token_urlsafe(32) if auth is None else None
    chart_archives = []
    compose_uploads = []
    compose_files = []
    compose_profiles = []
    compose_preview = False
    try:
        if ingest_scope not in {"auto", "service"}:
            raise HTTPException(422, "Choose automatic scope or a full service assessment")
        chart_uploads = [chart_archive] if chart_archive and chart_archive.filename else []
        # FastAPI accepts repeated chart_archive fields as a list; inspect the
        # request form as well so the HTML multi-file input remains compatible
        # with clients that submit multiple parts.
        form = await request.form()
        compose_uploads = [(upload.file, upload.filename) for upload in form.getlist("compose_uploads")
                           if hasattr(upload, "file") and getattr(upload, "filename", None)]
        compose_files = [line.strip() for line in str(form.get("compose_files") or "").splitlines() if line.strip()]
        compose_profiles = [name.strip() for name in re.split(r"[,\r\n]+", str(form.get("compose_profiles") or "")) if name.strip()]
        compose_variables = _parse_compose_variables(form.get("compose_variables") or "{}")
        compose_preview = str(form.get("compose_preview") or "").lower() in {"true", "1", "on"}
        if compose_preview:
            ingest_service_id = ""
            ingest_service_version = ""
        helm_values = submitted_values(form.get("values"), form.getlist("values_files"))
        chart_uploads = [value for value in form.getlist("chart_archives") if hasattr(value, "read") and getattr(value, "filename", None)] or chart_uploads
        # Starlette already spools multipart files to disk. Keep that seekable
        # stream through synchronous staging instead of allocating another copy.
        chart_archives = [(upload.file, upload.filename or "chart.tgz") for upload in chart_uploads]
        image_upload = form.get("image_archive")
        image_archive = None
        if hasattr(image_upload, "read") and getattr(image_upload, "filename", None):
            image_archive = (image_upload.file, image_upload.filename)
        definition_components: list[dict] = []
        definition_sources: list[str] = []
        definition_skipped: list[str] = []
        definition_summary: dict = {}
        definition_upload = form.get("service_definition")
        if hasattr(definition_upload, "read") and getattr(definition_upload, "filename", None):
            from .service_definitions import DefinitionError, _limit, parse_definition
            filename = (definition_upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
            if not filename.lower().endswith((".yaml", ".yml")) or len(filename) > 240:
                raise HTTPException(status_code=422, detail="Upload a YAML or YML service definition")
            try:
                limit = _limit("BYTES", 10 * 1024 * 1024)
            except DefinitionError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None
            raw = await definition_upload.read(limit + 1)
            if len(raw) > limit:
                raise HTTPException(status_code=413, detail="Service definition exceeds byte limit")
            try:
                parsed = parse_definition(raw.decode("utf-8-sig"), "auto")
            except UnicodeDecodeError:
                raise HTTPException(status_code=422, detail="Service definition must be UTF-8") from None
            except DefinitionError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from None
            definition_summary = {"filename": filename, "adapter": parsed["adapter"], "counts": parsed["counts"]}
        if ingest_service_id:
            if not auth or auth.accessible_service_ids("scan.ingest") == set():
                raise HTTPException(status_code=403, detail="Sign in with scan-ingest permission to select a service")
            service = db.scalar(select(Service).where(Service.service_key == ingest_service_id))
            if not service:
                raise HTTPException(status_code=404, detail="Selected service was not found")
            if not auth.has("scan.ingest", service.id):
                raise HTTPException(status_code=403, detail="Selected service is outside your scope")
            ingest_service_version = ingest_service_version.strip()
            if not ingest_service_version:
                current = db.get(ServiceVersion, service.current_version_id) if service.current_version_id else None
                ingest_service_version = current.version if current else (service.manual_version or "").strip()
            if not ingest_service_version or len(ingest_service_version) > 120 or any(ord(char) < 32 or ord(char) == 127 for char in ingest_service_version):
                raise HTTPException(status_code=422, detail="Choose or enter a valid service version before ingesting")
        trusted_cas = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
        trusted_cas = trusted_cas if isinstance(trusted_cas, list) else []
        if definition_summary:
            for component in parsed["components"]:
                if component["status"] != "normalized":
                    definition_skipped.append(_public_chart_skip_entry(component["logical_name"], component["reason"]))
                    continue
                definition_components.append(component)
            if not definition_components and not image_list.strip() and not image_archive and not chart_archives and not chart_url.strip() and not compose_uploads:
                failures = "; ".join(definition_skipped[:3])
                if len(definition_skipped) > 3:
                    failures += f"; and {len(definition_skipped) - 3} more"
                raise HTTPException(status_code=422, detail=f"No service-definition components could be acquired. {failures}")
        job_id = await _prepare_public_scan(image_list, chart_archives, chart_url.splitlines(), image_archive, ingest_service_id or None,
                                    trusted_ca_certificates=trusted_cas, definition_sources=definition_sources, definition_components=definition_components,
                                    owner_user_id=auth.user.id if auth else None,
                                    definition_skipped=definition_skipped, definition_summary=definition_summary,
                                    ingest_service_version=ingest_service_version, capability_token=capability_token, ingest_scope=ingest_scope,
                                    compose_uploads=compose_uploads, compose_files=compose_files, compose_profiles=compose_profiles, compose_preview=compose_preview,
                                    compose_variables=compose_variables, helm_values=helm_values)
    except HTTPException as exc:
        scoped = auth.accessible_service_ids("scan.ingest") if auth else set()
        services = list(db.scalars(select(Service).order_by(Service.name))) if scoped != set() else []
        if scoped is not None:
            services = [service for service in services if service.id in scoped]
        return self_service_context(request, "scan", image_list, chart_url, str(exc.detail), auth=auth,
                                    services=services, ingest_service_id=ingest_service_id,
                                    ingest_service_version=ingest_service_version, ingest_scope=ingest_scope)
    finally:
        close_downloads(chart_archives)
        close_downloads(compose_uploads)
    # Redirect after a successful submission so refreshing the browser only
    # reloads the existing job rather than replaying the POST and starting a
    # second scan.
    response = RedirectResponse(url=f"/scan?job_id={urllib.parse.quote(job_id)}", status_code=303)
    if capability_token:
        from .scan_access import cookie_name
        response.set_cookie(cookie_name(job_id), capability_token, httponly=True, samesite="lax", secure=request.url.scheme == "https", max_age=86400)
    return response


@app.get("/sbom", response_class=HTMLResponse)
def public_sbom(request: Request, job_id: str | None = None, auth: AuthContext | None = Depends(optional_user)):
    image_list = ""
    archive_names: list[str] = []
    formats = ["cyclonedx-json"]
    spec_version = "1.5"
    if job_id:
        _authorized_public_job(job_id, auth, request)
        with PUBLIC_JOB_LOCK:
            job = dict(PUBLIC_JOBS.get(job_id, {}))
        image_list = str(job.get("image_list") or "")
        archive_names = [str(name) for name in (job.get("archive_names") or [])]
        formats = [str(value) for value in (job.get("sbom_formats") or formats)]
        spec_version = str(job.get("cyclonedx_spec_version") or spec_version)
    return self_service_context(
        request, "sbom", image_list=image_list, archive_names=archive_names,
        job_id=job_id, auth=auth, sbom_formats=formats,
        cyclonedx_spec_version=spec_version,
    )


@app.post("/sbom", response_class=HTMLResponse)
async def public_sbom_submit(
    request: Request,
    image_list: str = Form(""),
    auth: AuthContext | None = Depends(optional_user),
    db: Session = Depends(get_db),
):
    import secrets
    capability_token = secrets.token_urlsafe(32) if auth is None else None
    form = await request.form()
    formats = [str(value).strip() for value in form.getlist("sbom_formats") if str(value).strip()]
    spec_version = str(form.get("cyclonedx_spec_version") or "1.5").strip()
    image_upload = form.get("image_archive")
    image_archive = None
    if hasattr(image_upload, "read") and getattr(image_upload, "filename", None):
        image_archive = (image_upload.file, image_upload.filename)
    trusted_cas = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
    try:
        job_id = await _prepare_public_scan(
            image_list,
            image_archive=image_archive,
            job_kind="sbom",
            capability_token=capability_token,
            owner_user_id=auth.user.id if auth else None,
            trusted_ca_certificates=trusted_cas if isinstance(trusted_cas, list) else [],
            sbom_formats=formats,
            cyclonedx_spec_version=spec_version,
        )
    except HTTPException as exc:
        return self_service_context(
            request, "sbom", image_list=image_list, status_message=str(exc.detail),
            auth=auth, sbom_formats=formats, cyclonedx_spec_version=spec_version,
        )
    response = RedirectResponse(url=f"/sbom?job_id={urllib.parse.quote(job_id)}", status_code=303)
    if capability_token:
        from .scan_access import cookie_name
        response.set_cookie(cookie_name(job_id), capability_token, httponly=True, samesite="lax", secure=request.url.scheme == "https", max_age=86400)
    return response


@app.post("/api/public/jobs")
def create_public_scan_job(payload: dict, request: Request, db: Session = Depends(get_db), auth: AuthContext | None = Depends(optional_user)):
    from .scan_access import admission_policy
    admission_policy(auth)
    capability_token = secrets.token_urlsafe(32) if auth is None else None
    chart_urls = payload.get("chart_urls") or ([payload.get("chart_url")] if payload.get("chart_url") else [])
    trusted_cas = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
    job_id = _start_public_scan(str(payload.get("images", "")), chart_urls=[str(value) for value in chart_urls],
                                trusted_ca_certificates=trusted_cas if isinstance(trusted_cas, list) else [],
                                owner_user_id=auth.user.id if auth else None, capability_token=capability_token,
                                helm_values=submitted_values(payload.get("values")))
    result = {"job_id": job_id, "status_url": f"/api/public/jobs/{job_id}", "results_url": f"/api/public/jobs/{job_id}/results"}
    if capability_token:
        result["access_token"] = capability_token
    return result


@app.get("/api/public/jobs/{job_id}")
def public_scan_job_status(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    return _public_job_projection(_authorized_public_job(job_id, auth, request))


@app.post("/api/public/jobs/{job_id}/cancel")
def cancel_public_scan_job(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        job = PUBLIC_JOBS.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found or expired")
        if job.get("status") in {"complete", "incomplete", "error", "cancelled"}:
            return {"job_id": job_id, "status": job.get("status")}
    _public_job_update(job_id, status="cancelled", phase="cancelled")
    return {"job_id": job_id, "status": PUBLIC_JOBS.get(job_id, {}).get("status", "cancelled")}


@app.get("/api/public/jobs/{job_id}/results")
def public_scan_job_results(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    job = _authorized_public_job(job_id, auth, request)
    summary_path = PUBLIC_JOB_ROOT / job_id / "output" / "scan-summary.json"
    if summary_path.exists():
        try:
            return _public_job_projection({**job, "summary": json.loads(summary_path.read_text(encoding="utf-8"))})
        except (ValueError, OSError):
            pass
    return _public_job_projection(job)


@app.get("/api/public/jobs/{job_id}/results/view", response_class=HTMLResponse)
def public_scan_job_results_view(request: Request, job_id: str, auth: AuthContext | None = Depends(optional_user)):
    """Render ephemeral results in a read-only, portal-style view.

    Public scans intentionally bypass the authenticated service view: there is
    no service record, policy gating, exception state, or action endpoint to
    mutate.  The page therefore displays the raw vulnerability payload and
    configuration findings without Request Exception/POA&M/Mitigation buttons.
    """
    from .scan_access import public_projection
    with PUBLIC_JOB_LOCK:
        job = dict(PUBLIC_JOBS.get(job_id, {}))
    if not job:
        raise HTTPException(status_code=404, detail="Job not found or expired")
    _check_public_job_access(job, auth, request)
    output_dir = PUBLIC_JOB_ROOT / job_id / "output"
    result_path = output_dir / "portal-result.json"
    if not result_path.exists():
        raise HTTPException(status_code=409, detail="Scan results are not available yet")
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=500, detail="Scan results are invalid") from exc
    # Public jobs can be interrupted between result fragments.  Treat a
    # malformed fragment as an empty section so the human-readable view stays
    # usable and never turns a partial scan into an unhandled 500.
    if not isinstance(payload, dict):
        payload = {}
    service = payload.get("service") if isinstance(payload.get("service"), dict) else {}
    overview_data = dict(payload.get("service_overview") or {})
    overview_path = output_dir / "service-overview.json"
    if overview_path.exists():
        try:
            candidate = json.loads(overview_path.read_text(encoding="utf-8"))
            if isinstance(candidate, dict):
                overview_data.update(candidate)
        except (OSError, ValueError):
            pass
    vulnerabilities = [item for item in (payload.get("findings") or []) if isinstance(item, dict)]
    configurations = [item for item in (payload.get("policy_findings") or []) if isinstance(item, dict)]
    skipped_images = payload.get("skipped_images") or []
    skipped_charts = payload.get("skipped_charts") or []
    if not isinstance(skipped_images, list):
        skipped_images = [skipped_images]
    if not isinstance(skipped_charts, list):
        skipped_charts = [skipped_charts]
    overview_data.setdefault("source", "Helm rendered manifests" if overview_data else "Submitted scan evidence")
    overview_data.setdefault("description", service.get("description"))
    from .helm_coverage import bind_job_handoff, coverage_gaps
    bind_job_handoff(overview_data, job, payload.get("sbom_images") or [])
    if coverage_gaps(overview_data):
        payload["complete"] = False
    overview_data = normalize_overview(
        overview_data,
        skipped_images=skipped_images,
        skipped_charts=skipped_charts,
        findings_images=[{"image": item.get("image"), "digest": item.get("image_digest"), "discovered_from": item.get("discovered_from") or "Submitted"} for item in vulnerabilities if item.get("image")],
        submitted_charts=job.get("chart_names") or [],
        incomplete=job.get("status") == "incomplete",
        # Rendering must remain read-only and fast.  Digest enrichment is
        # performed by scan processing and persisted in service-overview.json;
        # never invoke Docker/registry lookups from this request path.
        digest_resolver=None,
    )
    rows = []
    for item in vulnerabilities:
        rows.append({
            "type": "Vulnerability", "finding": item.get("cve") or item.get("finding") or "Unknown",
            "title": "", "severity": item.get("severity") or "Unknown", "state": "Raw",
            "scanner": item.get("scanner") or "Grype",
            "image": item.get("image") or "—", "target": item.get("package") or "—",
            "details": (item.get("evidence") or {}).get("description") or "",
            "remediation": item.get("fixed_version") or "—",
            "kev": "Yes" if item.get("kev") else "No", "epss": item.get("epss"),
        })
    for item in configurations:
        rows.append({
            "type": "Configuration", "finding": item.get("finding") or "Unknown",
            "title": item.get("title") or "", "severity": item.get("severity") or "Unknown", "state": "Raw",
            "scanner": item.get("scanner") or ("Dockle" if str(item.get("framework") or "").lower().startswith("docker") else "Trivy"),
            "image": item.get("target") or "—", "target": item.get("framework") or "—",
            "details": item.get("description") or "", "remediation": item.get("remediation") or "—",
            "kev": "—", "epss": "—",
        })
    grouped = {}
    simplified_rows = []
    for index, item in enumerate(rows):
        key = (item["type"], item["image"], item["severity"], item["remediation"], item["scanner"])
        if key not in grouped:
            grouped[key] = {**item, "finding_ids": [item["finding"]], "finding_indices": [index], "count": 1}
            simplified_rows.append(grouped[key])
        else:
            # A CVE can occur in several packages/images. Show it once in the
            # simplified row while retaining the first detail record for the
            # clickable finding link.
            if item["finding"] not in grouped[key]["finding_ids"]:
                grouped[key]["finding_ids"].append(item["finding"])
                grouped[key]["finding_indices"].append(index)
                grouped[key]["count"] += 1
    return templates.TemplateResponse(request, "public_results.html", {
        "current_user": None, "csrf_token": "", "can": lambda *_permission: False,
        "themes": THEMES, "pending_request_count": 0, "pending_poam_count": 0,
        "job": _public_job_projection(job), "service": service, "view": {"service": {"id": None, "service_key": ""}},
        "service_images": [], "rows": rows, "simplified_rows": simplified_rows,
        "vulnerability_count": len(vulnerabilities), "configuration_count": len(configurations),
        "overview_data": overview_data, "skipped_images": skipped_images, "skipped_charts": skipped_charts,
    })


@app.get("/api/public/jobs/{job_id}/logs", response_class=PlainTextResponse)
def public_scan_job_logs(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        if job_id not in PUBLIC_JOBS:
            raise HTTPException(status_code=404, detail="Job not found or expired")
    log_path = PUBLIC_JOB_ROOT / job_id / "output" / "worker.log"
    if not log_path.exists():
        return PUBLIC_JOBS.get(job_id, {}).get("log_tail") or "The worker has not produced a log yet."
    return log_path.read_text(encoding="utf-8", errors="replace")


def _write_public_scan_workbook(output_dir: Path, workbook_path: Path) -> None:
    """Create an Excel export for an ephemeral scan using portal-style sheets."""
    result_path = output_dir / "portal-result.json"
    payload = {}
    if result_path.exists():
        try:
            payload = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            payload = {}
    findings = [item for item in (payload.get("findings") or []) if isinstance(item, dict)]
    policy_findings = [item for item in (payload.get("policy_findings") or []) if isinstance(item, dict)]
    service = payload.get("service") if isinstance(payload.get("service"), dict) else {}
    workbook = Workbook()
    summary = workbook.active
    summary.title = "Summary"
    summary.append(["Field", "Value"])
    summary_rows = [
        ("Service ID", service.get("id") or "Standalone scan"),
        ("Service", service.get("name") or "Standalone scan"),
        ("Version", service.get("version") or "Not provided"),
        ("Owner", service.get("owner") or "Not provided"),
        ("Active Findings", len(findings) + len(policy_findings)),
        ("Vulnerability Findings", len(findings)),
        ("Configuration Findings", len(policy_findings)),
        ("Evidence", "Complete" if payload.get("complete") else "Incomplete"),
        ("Exported At", excel_datetime(utcnow())),
    ]
    for row in summary_rows:
        summary.append(list(row))
    format_sheet(summary)

    vuln = workbook.create_sheet("Findings")
    vuln.append(["Finding", "Severity", "Image", "Package", "Installed Version", "Fixed Version", "Description", "References"])
    for item in findings:
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        vuln.append([
            item.get("cve") or item.get("finding"), item.get("severity"), item.get("image"),
            item.get("package"), item.get("installed_version"), item.get("fixed_version"),
            evidence.get("description"), "\n".join(evidence.get("urls") or []),
        ])
    format_sheet(vuln)

    config = workbook.create_sheet("Configuration Findings")
    config.append(["Finding", "Title", "Severity", "Framework", "Target", "Namespace", "Description", "Remediation"])
    for item in policy_findings:
        config.append([
            item.get("finding"), item.get("title"), item.get("severity"), item.get("framework"),
            item.get("target"), item.get("namespace"), item.get("description"), item.get("remediation"),
        ])
    format_sheet(config)

    overview = payload.get("service_overview") or {}
    compose = overview.get("compose") if isinstance(overview, dict) else None
    if isinstance(compose, dict):
        def safe_cell(value):
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
                return "'" + value
            return value

        def compose_sheet(title, headers, rows):
            sheet = workbook.create_sheet(title)
            sheet.append(headers)
            for row in rows:
                sheet.append([safe_cell(value) for value in row])
            format_sheet(sheet)

        compose_sheet("Compose Services", ["Service", "Image", "Status", "Image Scan", "Source Files", "Configuration"], (
            [item.get("name"), item.get("image"), item.get("status"), item.get("image_scan"),
             "\n".join(item.get("source_files") or []), item.get("configuration")]
            for item in compose.get("services") or [] if isinstance(item, dict)
        ))
        coverage = compose.get("coverage") if isinstance(compose.get("coverage"), dict) else {}
        compose_sheet("Compose Coverage", ["Field", "Value"], [
            ["Discovery complete", bool(compose.get("complete"))],
            ["Unique images", compose.get("images") or []],
            *([key, value] for key, value in coverage.items()),
        ])
        compose_sheet("Compose Issues", ["Code", "Message", "Service", "Source", "Blocking"], (
            [item.get("code"), item.get("message"), item.get("service"), item.get("source"), item.get("blocking")]
            for item in compose.get("issues") or [] if isinstance(item, dict)
        ))
    workbook.save(workbook_path)


def _write_public_scan_html(output_dir: Path, report_path: Path, job: dict) -> None:
    payload = {}
    result_path = output_dir / "portal-result.json"
    if result_path.exists():
        try:
            candidate = json.loads(result_path.read_text(encoding="utf-8"))
            if isinstance(candidate, dict):
                payload = candidate
        except (OSError, ValueError):
            payload = {}
    output_root = output_dir.resolve()
    report_target = report_path.resolve()
    artifacts = []
    for path in sorted(output_dir.rglob("*")):
        try:
            resolved = path.resolve()
            if not path.is_file() or resolved == report_target or not resolved.is_relative_to(output_root):
                continue
            artifacts.append({
                "path": resolved.relative_to(output_root).as_posix(),
                "size": resolved.stat().st_size,
            })
        except OSError:
            continue
    report_path.write_text(build_public_scan_report(payload, job, artifacts), encoding="utf-8")


@app.get("/api/public/jobs/{job_id}/overview.html", response_class=HTMLResponse)
def public_scan_job_html_overview(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        job = dict(PUBLIC_JOBS.get(job_id, {}))
    if not job:
        raise HTTPException(status_code=404, detail="Job not found or expired")
    output_dir = PUBLIC_JOB_ROOT / job_id / "output"
    if not (output_dir / "portal-result.json").exists():
        raise HTTPException(status_code=409, detail="Scan results are not available yet")
    _write_public_scan_workbook(output_dir, output_dir / "scan-results.xlsx")
    report_path = output_dir / "scan-overview.html"
    _write_public_scan_html(output_dir, report_path, job)
    return HTMLResponse(report_path.read_text(encoding="utf-8"))


@app.get("/api/public/jobs/{job_id}/artifacts")
def public_scan_job_artifacts(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        job = dict(PUBLIC_JOBS.get(job_id, {}))
        if not job:
            raise HTTPException(status_code=404, detail="Job not found or expired")
    output_dir = PUBLIC_JOB_ROOT / job_id / "output"
    if not output_dir.exists():
        raise HTTPException(status_code=409, detail="Job has not produced results yet")
    # Keep the self-service download useful even without a persistent service:
    # materialize the same workbook-style export used by the authenticated UI.
    _write_public_scan_workbook(output_dir, output_dir / "scan-results.xlsx")
    _write_public_scan_html(output_dir, output_dir / "scan-overview.html", job)
    archive = PUBLIC_JOB_ROOT / f"{job_id}.zip"
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        for path in output_dir.rglob("*"):
            if path.is_file():
                bundle.write(path, path.relative_to(output_dir))
    return StreamingResponse(open(archive, "rb"), media_type="application/zip", headers={"Content-Disposition": f"attachment; filename={job_id}-results.zip"})


@app.get("/api/public/jobs/{job_id}/sboms")
def public_sbom_job_artifacts(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    """Download only the SBOM formats recorded by the serializer manifest."""
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        if job_id not in PUBLIC_JOBS:
            raise HTTPException(status_code=404, detail="Job not found or expired")
    output_dir = PUBLIC_JOB_ROOT / job_id / "output"
    manifest_path = output_dir / "sboms" / "formats" / "manifest.json"
    if not manifest_path.exists():
        raise HTTPException(status_code=409, detail="SBOM documents are not available yet")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="SBOM manifest is invalid") from exc
    reports = manifest.get("reports") if isinstance(manifest, dict) else None
    if not isinstance(reports, list) or not reports:
        raise HTTPException(status_code=409, detail="No SBOM documents were generated")

    output_root = output_dir.resolve()
    archive = PUBLIC_JOB_ROOT / f"{job_id}-sboms.zip"
    written: set[str] = set()
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        bundle.write(manifest_path, "manifest.json")
        for report in reports:
            if not isinstance(report, dict) or not report.get("path"):
                continue
            relative = Path(str(report["path"]).replace("\\", "/"))
            if relative.is_absolute() or ".." in relative.parts:
                continue
            candidate = (output_dir / relative).resolve()
            if not candidate.is_relative_to(output_root) or not candidate.is_file():
                continue
            archive_name = candidate.relative_to(output_root).as_posix()
            if archive_name not in written:
                bundle.write(candidate, archive_name)
                written.add(archive_name)
    if not written:
        archive.unlink(missing_ok=True)
        raise HTTPException(status_code=409, detail="Generated SBOM documents are missing")
    return FileResponse(archive, media_type="application/zip", filename=f"{job_id}-sboms.zip")


@app.get("/api/public/jobs/{job_id}/export.xlsx")
def public_scan_job_export(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        if job_id not in PUBLIC_JOBS:
            raise HTTPException(status_code=404, detail="Job not found or expired")
    output_dir = PUBLIC_JOB_ROOT / job_id / "output"
    if not output_dir.exists():
        raise HTTPException(status_code=409, detail="Job has not produced results yet")
    workbook_path = output_dir / "scan-results.xlsx"
    _write_public_scan_workbook(output_dir, workbook_path)
    return FileResponse(
        workbook_path,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        filename=f"{job_id}-scan-results.xlsx",
    )


@app.get("/api/public/jobs/{job_id}/results-export")
def public_scan_job_results_export(job_id: str, request: Request, auth: AuthContext | None = Depends(optional_user)):
    """Download the native scanner JSON bundle for manual ingestion."""
    _authorized_public_job(job_id, auth, request)
    with PUBLIC_JOB_LOCK:
        if job_id not in PUBLIC_JOBS:
            raise HTTPException(status_code=404, detail="Job not found or expired")
    archive = PUBLIC_JOB_ROOT / job_id / "output" / "results-export.tar.gz"
    if not archive.exists():
        raise HTTPException(status_code=409, detail="Scanner results export is not available yet")
    return FileResponse(archive, media_type="application/gzip", filename=f"{job_id}-results.tar.gz")


@app.post("/api/public/jobs/{job_id}/ingest")
def ingest_public_scan(
    job_id: str,
    service_id: str,
    request: Request,
    scan_scope: str | None = None,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user),
    service_version: str | None = None,
):
    """Attach an ephemeral scan to an existing service after login.

    A service selection before scanning invokes this endpoint automatically.
    Completed temporary results can also be attached with an explicit version
    and scope selected afterward. Both paths require an
    authenticated service administrator and an existing in-scope service, so
    a public request cannot create or overwrite portal scope by itself.
    """
    if auth.accessible_service_ids("scan.ingest") == set():
        raise HTTPException(status_code=403, detail="Scan ingest permission is required")
    job = _authorized_public_job(job_id, auth, request)
    if request is not None:
        # The automatic coordinator already holds the row lock. For a manual
        # attachment, re-read after any concurrent cleanup and keep the lock
        # through the commit that makes the execution reference visible.
        row = scan_coordination.lock_scan_workspace(db, job_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Job not found or expired")
        if job != row.payload:
            job = dict(row.payload)
            _check_public_job_access(job, auth, request)
        if job.get("files_expired") or job.get("history_only"):
            raise HTTPException(409, "The scan files have expired. Restore the workspace or run another scan.")
    from .oci_lifecycle import guard_reassessment_ingest
    guard_reassessment_ingest(db, job_id, job=job, service_key=service_id,
                              service_version=service_version, scan_scope=scan_scope)
    if job.get("proposal_context"):
        raise HTTPException(409, "Proposed inventory scans cannot be ingested into active service evidence")
    topic_job = bool(job.get("topic_intake"))
    if topic_job and (request is not None or service_id != job.get("ingest_service_id")
                      or service_version is not None or scan_scope is not None):
        raise HTTPException(409, "GitLab topic scans are automatically ingested into their bound revision")
    project_job = bool(job.get("pipeline_input_kind"))
    if project_job and (request is not None or job.get("ingest_service_id") != service_id or service_version is not None or scan_scope is not None):
        raise HTTPException(409, "Project scans are automatically ingested into their bound service and version")
    if job.get("schedule_context") and job.get("ingest_service_id") != service_id:
        raise HTTPException(409, "A scheduled scan belongs to its configured service")
    if job.get("compose_preview"):
        raise HTTPException(status_code=409, detail="Compose previews cannot be ingested; start a scan first")
    result_path = PUBLIC_JOB_ROOT / job_id / "output" / "portal-result.json"
    if (result_path.parent / "scan-failure.json").exists():
        raise HTTPException(status_code=409, detail="A required scanner phase failed; this scan cannot be ingested. Review the retained scan logs.")
    if not result_path.exists():
        raise HTTPException(status_code=409, detail="The scan has not produced a portal result")
    service_query = select(Service).where(Service.service_key == service_id)
    service = db.scalar(service_query.with_for_update() if project_job else service_query)
    if not service:
        raise HTTPException(status_code=404, detail="Service not found")
    if topic_job:
        from .topic_intake_processing import bind_result, verify_scan
        topic_revision = verify_scan(db, job_id, job, service)
    if project_job:
        from .pipeline_scan_dispatch import active_owner_id
        if (service.id != job.get("ingest_service_db_id") or not job.get("pipeline_owning_group_id")
                or active_owner_id(db, service.id, lock=True) != job["pipeline_owning_group_id"]):
            raise HTTPException(409, "The bound project service or its owning group changed")
    if not auth.has("scan.ingest", service.id):
        raise HTTPException(status_code=403, detail="The service is outside your scope")
    selected_scope = scan_scope or str(job.get("ingest_scope") or "auto")
    chart_assessment = not project_job and job.get("helm_values_configured") and job.get("ingest_scope") == "evidence"
    if chart_assessment and (service.id != job.get("ingest_service_db_id") or service_id != job.get("ingest_service_id")
            or selected_scope != "evidence" or (service_version is not None and service_version != job.get("ingest_service_version"))):
        raise HTTPException(409, "The chart assessment belongs to its original service, version and evidence scope")
    distribution_job = job.get("ingest_scope") == "distribution"
    if distribution_job and (job.get("ingest_service_id") != service_id or selected_scope != "distribution"):
        raise HTTPException(409, "A distribution scan belongs to its saved service and component selection")
    if distribution_job:
        from .discovery_models import DiscoveryDistribution, DiscoveryDistributionScan
        selection = db.scalar(select(DiscoveryDistribution).join(DiscoveryDistributionScan).where(
            DiscoveryDistributionScan.scan_job_id == job_id, DiscoveryDistribution.service_id == service.id))
        context = job.get("definition_context") or {}
        if not selection or (selection.id, selection.selection_digest) != (context.get("distribution_id"), context.get("selection_digest")):
            raise HTTPException(409, "Distribution scan does not match its saved selection")
    if selected_scope not in {"auto", "service"} and not distribution_job and not ((project_job or chart_assessment) and selected_scope == "evidence"):
        raise HTTPException(422, "Choose automatic scope or a full service assessment")
    if service_version is not None:
        service_version = service_version.strip()
        if not service_version or len(service_version) > 120 or any(ord(char) < 32 or ord(char) == 127 for char in service_version):
            raise HTTPException(422, "Choose or enter a valid service version before ingesting")
        if (distribution_job or job.get("schedule_context") or job.get("definition_context")) and service_version != job.get("ingest_service_version"):
            raise HTTPException(409, "This scan belongs to its saved service version")
        existing = db.scalar(select(Execution).where(Execution.execution_key == f"public:{job_id}"))
        if existing and existing.service_version and existing.service_version.version != service_version:
            raise HTTPException(409, "This scan is already ingested into another version; start a new scan for a different version")
    ingest_started = time.perf_counter()
    stage_started = ingest_started
    ingest_stage = "read_result"
    stage_timings: dict[str, float] = {}
    ingest_logger = logging.getLogger("cats.public_ingest")
    try:
        data = json.loads(result_path.read_text(encoding="utf-8"))
        # Use the same overview source as the Scan results page. Keep all
        # embedded sections when the companion file only supplies some fields.
        overview_path = result_path.parent / "service-overview.json"
        if overview_path.exists():
            overview = json.loads(overview_path.read_text(encoding="utf-8"))
            if isinstance(overview, dict):
                data["service_overview"] = {**(data.get("service_overview") or {}), **overview}
        stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
        ingest_stage = "normalize_result"; stage_started = time.perf_counter()
        # Public scans may include raw (non-fixable) vulnerabilities for
        # display, but the authenticated portal ingest contract stores only
        # actionable findings. Keep skipped evidence and policy findings
        # intact while normalizing the vulnerability list for ingest.
        data["findings"] = [
            item
            for item in (data.get("findings") or [])
            if isinstance(item, dict)
            and str(item.get("fixed_version") or "").strip() not in {"", "—", "-"}
        ]
        data["fixable_only"] = True
        data["execution_id"] = f"public:{job_id}"
        definition_context = dict(job.get("definition_context") or {})
        if definition_context:
            data["scan_scope"] = "distribution" if distribution_job else "evidence"
            if not distribution_job:
                data["complete"] = False
            overview = data.get("service_overview") if isinstance(data.get("service_overview"), dict) else {}
            overview["definition_provenance"] = {k: v for k, v in definition_context.items() if k != "helm_assessments"}
            data["service_overview"] = overview
        from .helm_coverage import bind_job_handoff
        bind_job_handoff(data.setdefault("service_overview", {}), job, data.get("sbom_images") or [])
        stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
        ingest_stage = "collect_helm_sources"; stage_started = time.perf_counter()
        source_files = _collect_helm_source_files(PUBLIC_JOB_ROOT / job_id / "input" / ("worker-charts" if job.get("worker_sources") else "charts"))
        _enrich_rendered_resource_lineage(data)
        if source_files:
            data["artifact_type"] = "helm"
            data["helm_source_files"] = source_files
            _enrich_values_source_mappings(data, source_files)
        stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
        ingest_stage = "bind_service"; stage_started = time.perf_counter()
        job_input_images = [line.strip() for line in str(job.get("image_list") or "").splitlines() if line.strip()]
        selected_service_version = service_version if service_version is not None else str(job.get("ingest_service_version") or "").strip()
        # Only an explicitly image-only job can infer image scope. A chart
        # scan remains service evidence even when only one image has findings.
        if not distribution_job and data.get("scan_scope") not in {"service", "image", "evidence"}:
            data["scan_scope"] = "service"
        image_only_job = bool(job_input_images) and not (
            source_files or job.get("chart_url") or job.get("chart_names")
            or job.get("archive_names") or job.get("compose_enabled") or data.get("artifact_type") == "helm"
        )
        if (selected_scope == "service" or job.get("compose_enabled")) and not definition_context:
            data["scan_scope"] = "service"
            data.pop("scope_image", None)
        if selected_scope != "service" and data.get("scan_scope") == "service" and image_only_job and len(set(job_input_images)) == 1 and not data.get("skipped_images") and not data.get("skipped_charts"):
            data["scan_scope"] = "image"
            data["scope_image"] = _scanned_scope_image(job_input_images[0], data)
        if job.get("schedule_context"):
            # Registry inventory covers only part of a service's artifacts. Retain
            # findings without resolving unseen CVEs or configuration findings.
            data["scan_scope"], data["complete"] = "evidence", False
            data.pop("scope_image", None)
        if chart_assessment:
            data["scan_scope"] = "evidence"
            data.pop("scope_image", None)
        if project_job:
            # Each build submits one artifact. Completeness describes that artifact only.
            # Evidence scope adds observations without resolving absent service/image findings.
            data["scan_scope"] = "distribution" if job.get("runtime_candidate_artifact") else "evidence"
            data.pop("scope_image", None)
            summary = json.loads((result_path.parent / "scan-summary.json").read_text(encoding="utf-8"))
            data["complete"] = (data.get("complete") is True and job.get("returncode") == 0
                                and summary.get("status") == "complete" and not summary.get("skipped_images")
                                and not summary.get("skipped_charts") and not data.get("skipped_images")
                                and not data.get("skipped_charts"))
        if topic_job:
            summary = json.loads((result_path.parent / "scan-summary.json").read_text(encoding="utf-8"))
            bind_result(data, job, summary)
        data["service"] = {
            **({"description": service.description} if topic_job or project_job else data.get("service", {})),
            "id": service.service_key,
            "name": service.name,
            "version": (
                selected_service_version
                or (service.current_version.version if service.current_version else "")
                or service.manual_version
                or data.get("service", {}).get("version")
                or "Unversioned"
            ),
            "owner": service.owner,
            "poc": service.poc,
            "groups": [group.name for group in service.groups],
        }
        stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
        ingest_stage = "validate_payload"; stage_started = time.perf_counter()
        payload = ExecutionPayload.model_validate(data)
        stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
    except ValidationError as exc:
        db.rollback()
        error = exc.errors(include_url=False, include_input=False)[0] if exc.errors() else {}
        location = ".".join(str(part) for part in error.get("loc", ())) or "payload"
        detail = {
            "code": "PUBLIC_INGEST_VALIDATION_ERROR", "stage": ingest_stage,
            "error_type": str(error.get("type") or "validation_error"),
            "record": location, "message": str(error.get("msg") or "Invalid scan result"),
        }
        ingest_logger.warning("public_scan_ingest_failed job_id=%s service_id=%s stage=%s code=%s type=%s record=%s elapsed_ms=%.2f",
            job_id, service_id, ingest_stage, detail["code"], detail["error_type"], location,
            round((time.perf_counter() - ingest_started) * 1000, 2), extra={
            "job_id": job_id, "service_id": service_id, "ingest_stage": ingest_stage,
            "error_code": detail["code"], "error_type": detail["error_type"],
            "record_identifier": location, "elapsed_ms": round((time.perf_counter() - ingest_started) * 1000, 2),
            "stage_timings_ms": stage_timings,
        })
        raise HTTPException(status_code=422, detail=detail) from exc
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        db.rollback()
        detail = {"code": "PUBLIC_INGEST_INVALID_RESULT", "stage": ingest_stage,
                  "error_type": type(exc).__name__, "record": str(result_path.name),
                  "message": "The completed scan result could not be read safely."}
        ingest_logger.warning("public_scan_ingest_failed job_id=%s service_id=%s stage=%s code=%s type=%s record=%s elapsed_ms=%.2f",
            job_id, service_id, ingest_stage, detail["code"], type(exc).__name__, result_path.name,
            round((time.perf_counter() - ingest_started) * 1000, 2), extra={
            "job_id": job_id, "service_id": service_id, "ingest_stage": ingest_stage,
            "error_code": detail["code"], "error_type": type(exc).__name__,
            "record_identifier": str(result_path.name), "elapsed_ms": round((time.perf_counter() - ingest_started) * 1000, 2),
            "stage_timings_ms": stage_timings,
        })
        raise HTTPException(status_code=422, detail=detail) from exc
    ingest_stage = "database_ingest"; stage_started = time.perf_counter()
    try:
        if topic_job:
            response = ingest_payload(payload, db, commit=False, topic_revision_id=topic_revision.id)
        elif project_job:
            response = ingest_payload(payload, db, commit=False)
        else:
            response = ingest_payload(payload, db) if distribution_job else ingest(payload, db)
    except Exception as exc:
        db.rollback()
        code = f"HTTP_{exc.status_code}" if isinstance(exc, HTTPException) else "PUBLIC_INGEST_DATABASE_ERROR"
        ingest_logger.exception("public_scan_ingest_failed job_id=%s service_id=%s stage=%s code=%s type=%s record=%s elapsed_ms=%.2f",
            job_id, service_id, ingest_stage, code, type(exc).__name__, payload.execution_id,
            round((time.perf_counter() - ingest_started) * 1000, 2), extra={
            "job_id": job_id, "service_id": service_id, "ingest_stage": ingest_stage,
            "error_code": code, "error_type": type(exc).__name__,
            "record_identifier": payload.execution_id,
            "elapsed_ms": round((time.perf_counter() - ingest_started) * 1000, 2), "stage_timings_ms": stage_timings,
        })
        raise
    stage_timings[ingest_stage] = round((time.perf_counter() - stage_started) * 1000, 2)
    stage_timings["total"] = round((time.perf_counter() - ingest_started) * 1000, 2)
    ingest_logger.info("public_scan_ingest_complete job_id=%s service_id=%s stage=complete record=%s elapsed_ms=%.2f findings=%d policy=%d helm_sources=%d",
        job_id, service_id, payload.execution_id, stage_timings["total"], len(payload.findings),
        len(payload.policy_findings), len(payload.helm_source_files), extra={
        "job_id": job_id, "service_id": service_id, "ingest_stage": "complete",
        "error_code": None, "error_type": None, "record_identifier": payload.execution_id,
        "elapsed_ms": stage_timings["total"], "stage_timings_ms": stage_timings,
        "finding_count": len(payload.findings), "policy_finding_count": len(payload.policy_findings),
        "helm_source_file_count": len(payload.helm_source_files),
    })
    return {**response, "ingest_timings_ms": stage_timings}


def _enforce_required_signature(current: dict, values: dict) -> None:
    if current.get("signing_enabled") and values.get("status") == "complete":
        result = values.get("result") if "result" in values else current.get("result")
        if result is None and "result" not in values:
            # Completion and the result can arrive in separate polls.
            values.update(status="running", phase="signing_image")
        else:
            result = result if isinstance(result, dict) else {}
            signature = result.get("signature")
            signature = signature if isinstance(signature, dict) else {}
            verified = result.get("signature_status") == "verified"
            verified = verified and signature.get("image") == result.get("immutable_destination") and bool(signature.get("image"))
            verified = verified and signature.get("key_fingerprint") == current.get("signing_fingerprint")
            if not verified:
                message = "Required signature verification was not reported by the patch worker. Upgrade both portal and worker and check signing configuration."
                values.update(status="failed", phase="signing_image", error=message,
                              failed_stage="signing_image",
                              stages=advance_patch_stages(values.get("stages") or current.get("stages"), "signing_image", "failed", "push"),
                              result={**result, "status": "failed", "delivery_status": "failed", "delivery_error": message, "signature_status": "failed"})


def _patch_job_update(job_id: str, **values):
    snapshot = None
    with PATCH_JOB_LOCK:
        if job_id in PATCH_JOBS:
            current = PATCH_JOBS[job_id]
            _enforce_required_signature(current, values)
            _stamp_job_transition(current, values, {"complete", "failed", "cancelled"})
            phase = values.get("phase") or current.get("phase")
            status = values.get("status") or current.get("status")
            if phase in PATCH_PHASES and status in {"running", "complete", "failed"}:
                values["stages"] = advance_patch_stages(
                    values.get("stages") or current.get("stages"), phase, status,
                    values.get("output_mode") or current.get("output_mode") or "download",
                )
                if status == "failed":
                    values.setdefault("failed_stage", phase)
            PATCH_JOBS[job_id].update(values)
            snapshot = dict(PATCH_JOBS[job_id])
    if snapshot:
        job_root = PATCH_JOB_ROOT / job_id
        job_root.mkdir(parents=True, exist_ok=True)
        temp = job_root / "public-job.json.tmp"
        temp.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        temp.replace(job_root / "public-job.json")
    if snapshot and snapshot.get("patch_execution_id"):
        with SessionLocal() as db:
            record = db.get(PatchExecution, int(snapshot["patch_execution_id"]))
            if record:
                record.status = str(snapshot.get("status") or record.status)
                record.phase = str(snapshot.get("phase") or record.phase)
                record.error = str(snapshot.get("error"))[:4000] if snapshot.get("error") else None
                result = snapshot.get("result") or {}
                summary = result if isinstance(result, dict) else {}
                record.summary = {
                    key: value for key, value in summary.items()
                    if key in {
                        "vulnerabilities_before", "vulnerabilities_after",
                        "vulnerabilities_removed", "vulnerabilities_remaining",
                        "could_not_be_patched", "patched_image", "destination_image",
                        "patch_status", "reason", "image_changed", "delivery_status", "delivery_error",
                        "immutable_destination", "signature_status", "signature", "artifact_sha256",
                        "stages", "failed_stage", "artifact_receipt", "artifact_validation", "validated_source", "scan_evidence",
                    }
                }
                if summary:
                    # Only this authenticated worker result path creates durable evidence.
                    receipt_keys = {"status", "source_image", "immutable_destination", "patch_status",
                        "delivery_status", "signature_status", "signature", "artifact_validation",
                        "validated_source", "vulnerabilities_before", "vulnerabilities_after",
                        "media_type", "platform", "source_media_type", "source_platform", "consumed_inputs",
                        "artifact_sha256", "scan_evidence"}
                    record.summary["artifact_receipt"] = {key: value for key, value in summary.items() if key in receipt_keys}
                if record.status == "complete" and summary:
                    from .artifact_catalog import register_patch_artifacts
                    receipt = record.summary.get("artifact_receipt") or {}
                    diagnostic = None
                    metadata = {key: receipt.get(key) for key in ("media_type", "platform", "source_media_type", "source_platform")}
                    if not all(isinstance(value, str) and value.strip() and value != "unknown" for value in metadata.values()):
                        diagnostic = "Exact source and output OCI metadata unavailable"
                    else:
                        try:
                            # Flush the successful execution before the savepoint. A bad
                            # catalog import must never roll back its retained result.
                            with db.begin_nested():
                                register_patch_artifacts(db, patch_execution_id=record.id, **metadata)
                        except Exception as exc:
                            capture_failure(exc, component="Artifact catalog", operation="register patched artifact",
                                resource={"service_id": record.service_id, "job_id": job_id})
                            diagnostic = "Worker artifact identity could not be catalogued"
                    if diagnostic and not db.scalar(select(AuditEvent.id).where(
                        AuditEvent.action == "artifact.catalog.import_skipped", AuditEvent.target_type == "patch_execution",
                        AuditEvent.target_id == str(record.id))):
                        db.add(AuditEvent(actor_user_id=record.requested_by_id, action="artifact.catalog.import_skipped",
                            target_type="patch_execution", target_id=str(record.id),
                            detail={"service_id": record.service_id, "reason": diagnostic}))
                if snapshot.get("stages"):
                    record.summary["stages"] = snapshot["stages"]
                if snapshot.get("failed_stage"):
                    record.summary["failed_stage"] = snapshot["failed_stage"]
                if result and record.status == "complete" and str(result.get("patch_status") or "") in {"PATCHED", "PARTIALLY_PATCHED", "NO_APPLICABLE_FIXES"}:
                    associated_ref = str(result.get("immutable_destination") or result.get("destination_image") or result.get("patched_image") or "").strip()
                    service = db.get(Service, record.service_id)
                    if service and associated_ref:
                        # Campaigns replace working inventory only when their durable
                        # job successfully finishes, under its cancellation lock.
                        if not db.scalar(select(patch_campaigns.PatchCampaignItem.id).where(
                                patch_campaigns.PatchCampaignItem.patch_execution_id == record.id).limit(1)):
                            _ensure_service_image(db, service, associated_ref)
                        existing_audit = db.scalar(select(func.count(AuditEvent.id)).where(
                            AuditEvent.action == "patch.completed", AuditEvent.target_id == str(record.id)
                        ))
                        if not existing_audit:
                            db.add(AuditEvent(actor_user_id=record.requested_by_id, action="patch.completed", target_type="patch_execution", target_id=str(record.id), detail={"service_id": record.service_id, "image": associated_ref, "patch_status": result.get("patch_status")}))
                audit_action = None
                if record.status == "failed":
                    audit_action = "patch.failed"
                elif result and record.status == "complete":
                    patch_status = str(result.get("patch_status") or "")
                    audit_action = {
                        "FAILED": "patch.failed",
                        "UNSUPPORTED": "patch.unsupported",
                    }.get(patch_status)
                if audit_action:
                    existing_audit = db.scalar(select(func.count(AuditEvent.id)).where(
                        AuditEvent.action == audit_action, AuditEvent.target_id == str(record.id)
                    ))
                    if not existing_audit:
                        db.add(AuditEvent(
                            actor_user_id=record.requested_by_id, action=audit_action,
                            target_type="patch_execution", target_id=str(record.id),
                            detail={"service_id": record.service_id, "reason": (result or {}).get("reason") or record.error},
                        ))
                if result and record.status == "complete" and str(result.get("output_mode") or "") == "push":
                    delivery_status = str(result.get("delivery_status") or "")
                    delivery_action = {
                        "delivered": "oci.publication.succeeded",
                        "failed": "oci.publication.failed",
                    }.get(delivery_status)
                    if delivery_action:
                        existing_audit = db.scalar(select(func.count(AuditEvent.id)).where(
                            AuditEvent.action == delivery_action, AuditEvent.target_id == str(record.id)
                        ))
                        if not existing_audit:
                            db.add(AuditEvent(
                                actor_user_id=record.requested_by_id, action=delivery_action,
                                target_type="patch_execution", target_id=str(record.id),
                                detail={"service_id": record.service_id, "destination_image": result.get("destination_image"),
                                        "error": result.get("delivery_error")},
                            ))
                record.updated_at = utcnow()
                if record.status in {"complete", "failed", "cancelled"} and not record.completed_at:
                    record.completed_at = utcnow()
                db.commit()


    if snapshot and (snapshot.get("status") in {"failed", "cancelled"} or (snapshot.get("status") == "complete" and snapshot.get("result"))):
        with SessionLocal() as db:
            requested = db.scalar(select(AuditEvent).where(AuditEvent.action == "signing.requested", AuditEvent.target_type == "patch_job", AuditEvent.target_id == job_id))
            if requested:
                result = snapshot.get("result") or {}
                action = "signing.verified" if result.get("signature_status") == "verified" else "signing.failed"
                exists = db.scalar(select(AuditEvent.id).where(AuditEvent.action.in_(["signing.verified", "signing.failed"]), AuditEvent.target_type == "patch_job", AuditEvent.target_id == job_id))
                if not exists:
                    db.add(AuditEvent(actor_user_id=requested.actor_user_id, action=action, target_type="patch_job", target_id=job_id,
                                      detail={"image": result.get("immutable_destination"), "signature": result.get("signature"),
                                              "key_fingerprint": requested.detail.get("key_fingerprint"), "job_status": snapshot.get("status")}))
                    db.commit()


def _portal_signing_material(db: Session, auth: AuthContext | None, output_mode: str, service: Service | None = None):
    settings = get_global_configuration(db)
    try:
        if output_mode == "push" and signing.configuration(settings).get("enabled") is True:
            if not auth or not auth.user.enabled or not auth.has("artifact.sign", service.id if service else None):
                raise HTTPException(status_code=403, detail="Sign in with image-signing permission to publish using the configured key")
        return signing.job_material(settings, output_mode)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _audit_signing_request(db: Session, job_id: str, actor_id: int, config: dict):
    if config.get("signing_enabled"):
        db.add(AuditEvent(actor_user_id=actor_id, action="signing.requested", target_type="patch_job", target_id=job_id,
                          detail={"destination": config.get("destination_image"), "key_fingerprint": config["signing_fingerprint"]}))
        db.commit()


def _load_patch_job(job_id: str) -> dict:
    """Load a nonsensitive patch snapshot from memory and durable job files."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(job_id or "")):
        return {}
    job_root = PATCH_JOB_ROOT / job_id
    snapshot = {}
    with PATCH_JOB_LOCK:
        snapshot.update(PATCH_JOBS.get(job_id, {}))
    for path in (job_root / "public-job.json", job_root / "output" / "patch-state.json"):
        if path.exists():
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(value, dict):
                    snapshot.update(value)
            except (OSError, ValueError):
                pass
    result_path = job_root / "output" / "patch-result.json"
    if result_path.exists():
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
            if isinstance(result, dict):
                snapshot["result"] = result
        except (OSError, ValueError):
            pass
    if snapshot:
        _enforce_required_signature(snapshot, snapshot)
        snapshot.setdefault("job_id", job_id)
        with PATCH_JOB_LOCK:
            PATCH_JOBS[job_id] = dict(snapshot)
    return snapshot


def _patch_worker_values(state: dict) -> tuple[dict, object | None]:
    """Normalize worker responses before forwarding them to the job store.

    The worker status endpoint includes its path identifier as ``job_id``.
    That identifier is already supplied positionally to ``_patch_job_update``;
    forwarding it again via ``**state`` raises Python's duplicate-argument
    error and leaves the UI stuck in a failed job state.
    """
    values = dict(state or {})
    values.pop("job_id", None)
    result = values.pop("result", None)
    return values, result


def _patch_worker_request(path: str, *, method: str = "GET", payload: dict | None = None, timeout: int = 15) -> dict:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if PATCH_WORKER_TOKEN:
        headers["X-CATS-Worker-Token"] = PATCH_WORKER_TOKEN
    request = urllib.request.Request(f"{PATCH_WORKER_URL}{path}", data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Internal patch worker is unavailable") from exc


def patch_recipe_identity(config: dict) -> dict | None:
    """Prepare actual worker inputs before a campaign claims a canonical recipe."""
    if "execution_binding" in config:
        raise ValueError("Patch input binding must be issued by the trusted worker")
    if PATCH_WORKER_URL:
        if not PATCH_WORKER_TOKEN:
            return None
        result = _patch_worker_request("/internal/patch-bindings/prepare", method="POST",
                                       payload={"config": safe_job_config(config)}, timeout=900)
        prepared = result.get("prepared")
    else:
        from .patch_inputs import prepare_binding, default_binding_root
        prepared = prepare_binding(safe_job_config(config), default_binding_root())
    if prepared is None:
        return None
    if (not isinstance(prepared, dict) or set(prepared) != {"binding_id", "identity"} or
            not isinstance(prepared["binding_id"], str) or
            not re.fullmatch(r"[0-9a-f]{32}", prepared["binding_id"]) or
            not isinstance(prepared["identity"], dict)):
        raise RuntimeError("Trusted worker returned an invalid input binding")
    config["execution_binding"] = prepared["binding_id"]
    return prepared["identity"]


def release_patch_recipe_binding(config: dict) -> None:
    handle = config.get("execution_binding")
    if handle is None:
        return
    if PATCH_WORKER_URL:
        _patch_worker_request("/internal/patch-bindings/" + handle, method="DELETE")
    else:
        from .patch_inputs import release_binding, default_binding_root
        release_binding(handle, default_binding_root())
    config.pop("execution_binding", None)


def _patch_page_context(
    request: Request, auth: AuthContext | None, db: Session,
    job_id: str = "", error: str = "", selected_service_id: str = "",
):
    job = _load_patch_job(job_id) if job_id else {}
    services = []
    configuration = get_global_configuration(db)
    if auth and auth.accessible_service_ids("scan.ingest") != set():
        scoped = auth.accessible_service_ids("scan.ingest")
        from .imported_services import imported_service_predicate
        services = list(db.scalars(select(Service).where(~imported_service_predicate(Service.id)).order_by(Service.name)))
        if scoped is not None:
            services = [service for service in services if service.id in scoped]
    return templates.TemplateResponse(request, "patch.html", {
        "current_user": auth.user if auth else None,
        "csrf_token": auth.csrf_token if auth else "",
        "can": auth.has if auth else (lambda _permission: False),
        "themes": THEMES,
        "pending_request_count": 0,
        "pending_poam_count": 0,
        "job_id": job_id,
        "job": job,
        "error": error,
        "patch_phases": PATCH_PHASES,
        "authenticated_services": services,
        "selected_service_id": selected_service_id,
        "configured_registries": configured_registries(configuration),
        "signing": signing.public_metadata(configuration),
    })


def _stop_local_patch_job(process: subprocess.Popen, output_dir: Path) -> None:
    """Let the worker reap its active tool before releasing execution ownership.

    Tool commands own separate process groups, so killing only the Python worker
    (or its group) can leave an in-flight registry publication running.
    """
    (output_dir / "cancel.requested").touch(exist_ok=True)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            # Windows terminate() bypasses Python signal handlers. Kill the
            # still-owned tree, including the virtualenv launcher and tools.
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10)
            process.wait(timeout=10)
        else:
            # SIGTERM invokes the worker's cancellation handler, which reaps
            # independently grouped tools. Never SIGKILL it before that cleanup.
            process.terminate()
            process.wait(timeout=10)


def _run_patch_job(job_id: str, credential_env: dict[str, str]) -> None:
    from .remediation_jobs import check_worker
    from .durable_jobs import JobCancelled, LeaseLost
    check_worker()
    job_root = PATCH_JOB_ROOT / job_id
    output_dir = job_root / "output"
    state_path = output_dir / "patch-state.json"
    result_path = output_dir / "patch-result.json"
    process: subprocess.Popen | None = None
    timeout = int(os.getenv("CATS_PATCH_JOB_TIMEOUT", "3600"))
    started = time.monotonic()
    _patch_job_update(job_id, status="running", phase="queued")
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        if PATCH_WORKER_URL:
            config = json.loads((job_root / "job-config.json").read_text(encoding="utf-8"))
            _patch_worker_request(
                f"/internal/patch-jobs/{job_id}", method="POST",
                payload={"config": config, "credentials": credential_env},
            )
            credential_env.clear()
            while True:
                check_worker()
                with PATCH_JOB_LOCK:
                    cancelled = PATCH_JOBS.get(job_id, {}).get("status") == "cancelled"
                if cancelled:
                    _patch_worker_request(f"/internal/patch-jobs/{job_id}/cancel", method="POST")
                    return
                if time.monotonic() - started > timeout:
                    _patch_worker_request(f"/internal/patch-jobs/{job_id}/cancel", method="POST")
                    raise TimeoutError("Patch job exceeded its configured time limit")
                state = _patch_worker_request(f"/internal/patch-jobs/{job_id}")
                check_worker()
                state, result = _patch_worker_values(state)
                _patch_job_update(job_id, **state, **({"result": result} if isinstance(result, dict) else {}))
                if state.get("status") == "complete":
                    _patch_job_update(job_id, status="complete", phase="completed", result=result or {}, error=None)
                    return
                if state.get("status") in {"failed", "cancelled"}:
                    return
                time.sleep(0.5)

        env = dict(os.environ)
        env.update(credential_env)
        process = subprocess.Popen(
            [sys.executable, "-m", "app.patch_worker", str(job_root / "job-config.json"), str(output_dir)],
            env=env, cwd=str(root.parent), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with PATCH_JOB_LOCK:
            PATCH_PROCESSES[job_id] = process
        last_state = None
        while process.poll() is None:
            check_worker()
            with PATCH_JOB_LOCK:
                cancelled = PATCH_JOBS.get(job_id, {}).get("status") == "cancelled"
            if cancelled:
                _stop_local_patch_job(process, output_dir)
                return
            if time.monotonic() - started > timeout:
                _stop_local_patch_job(process, output_dir)
                raise TimeoutError("Patch job exceeded its configured time limit")
            if state_path.exists():
                try:
                    state = json.loads(state_path.read_text(encoding="utf-8"))
                    if state != last_state:
                        last_state = state
                        _patch_job_update(job_id, **state)
                except (OSError, ValueError):
                    pass
            time.sleep(0.5)
        check_worker()
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding="utf-8"))
            _patch_job_update(job_id, **state)
        if process.returncode == 0 and result_path.exists():
            result = json.loads(result_path.read_text(encoding="utf-8"))
            _patch_job_update(job_id, status="complete", phase="completed", result=result, error=None)
        else:
            with PATCH_JOB_LOCK:
                cancelled = PATCH_JOBS.get(job_id, {}).get("status") == "cancelled"
            if cancelled:
                return
            state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
            if state.get("status") in {"failed", "cancelled"}:
                if result_path.exists():
                    _patch_job_update(job_id, result=json.loads(result_path.read_text(encoding="utf-8")))
                _patch_job_update(job_id, **state)
                return
            raise RuntimeError(state.get("error") or "Patch worker failed")
    except (JobCancelled, LeaseLost):
        # Stop execution when durable ownership is lost; never publish a stale result.
        if process is not None and process.poll() is None:
            _stop_local_patch_job(process, output_dir)
        if PATCH_WORKER_URL:
            try:
                _patch_worker_request(f"/internal/patch-jobs/{job_id}/cancel", method="POST")
            except Exception:
                pass
        raise
    except Exception as exc:
        with PATCH_JOB_LOCK:
            existing = dict(PATCH_JOBS.get(job_id, {}))
        diagnostic = capture_failure(exc, component="Patch worker", operation="patch artifact",
            resource={"job_id": job_id}, correlation_id=existing.get("correlation_id"),
            context={"failed_stage": existing.get("phase") or "queued"})
        _patch_job_update(
            job_id, status="failed", phase=existing.get("phase") or "queued",
            stages=existing.get("stages"), failed_stage=existing.get("phase") or "queued",
            error=redact(exc), diagnostic=diagnostic,
        )
    finally:
        credential_env.clear()
        shutil.rmtree(job_root / "input", ignore_errors=True)
        (job_root / "job-config.json").unlink(missing_ok=True)
        with PATCH_JOB_LOCK:
            PATCH_PROCESSES.pop(job_id, None)


@app.get("/patch", response_class=HTMLResponse)
def public_patch(
    request: Request, job_id: str = "", db: Session = Depends(get_db),
    auth: AuthContext | None = Depends(optional_user),
):
    return _patch_page_context(request, auth, db, job_id)


@app.post("/patch")
def public_patch_submit(
    request: Request,
    csrf_token: str = Form(""),
    source_mode: str = Form("oci"),
    source_image: str = Form(""),
    source_registry_id: str = Form(""),
    source_username: str = Form(""),
    source_password: str = Form(""),
    source_archive: UploadFile | None = File(None),
    output_mode: str = Form("download"),
    destination_image: str = Form(""),
    destination_registry_id: str = Form(""),
    destination_username: str = Form(""),
    destination_password: str = Form(""),
    reuse_source_credentials: bool = Form(False),
    service_id: str = Form(""),
    db: Session = Depends(get_db),
    auth: AuthContext | None = Depends(optional_user),
):
    storage_policy.guard_admission(db)
    source_mode = source_mode.strip().lower()
    output_mode = output_mode.strip().lower()
    # Registry credentials are administrator-managed. Ignore legacy form
    # fields so a Patch workspace submission can never override them.
    source_username = source_password = ""
    destination_username = destination_password = ""
    source_registry_id = source_registry_id.strip()
    destination_registry_id = destination_registry_id.strip()
    registry_rows = parse_json(get_global_configuration(db).get("oci_registries"), [])
    registry_map = {str(row.get("id")): row for row in registry_rows if isinstance(row, dict) and row.get("id")}
    selected_source_registry = registry_map.get(source_registry_id) if source_registry_id else None
    selected_destination_registry = registry_map.get(destination_registry_id) if destination_registry_id else None
    def resolve_registry_image(image: str, registry: dict | None) -> str:
        image = image.strip()
        if not registry or not image:
            return image
        endpoint = str(registry.get("endpoint") or "").strip().rstrip("/")
        host = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}").netloc
        prefix = str(registry.get("namespace") or "").strip().strip("/")
        first = image.split("/", 1)[0]
        already_qualified = "/" in image and ("." in first or ":" in first or first == "localhost")
        return image if already_qualified else "/".join(part for part in (host, prefix, image.lstrip("/")) if part)
    if source_registry_id and not selected_source_registry:
        return _patch_page_context(request, auth, db, error="Selected source registry is not configured.", selected_service_id=service_id)
    if destination_registry_id and not selected_destination_registry:
        return _patch_page_context(request, auth, db, error="Selected destination registry is not configured.", selected_service_id=service_id)
    if source_mode == "oci" and not selected_source_registry:
        selected_source_registry = _configured_registry_for_image(source_image, list(registry_map.values()))
    def apply_registry_credentials(registry: dict | None, username: str, password: str) -> tuple[str, str]:
        if not registry:
            return username, password
        username = username or str(registry.get("username") or "")
        if not password and registry.get("password"):
            try:
                password = decrypt_secret(str(registry.get("password")))
            except Exception as exc:
                raise ValueError("Configured registry secret could not be decrypted.") from exc
        return username, password
    try:
        if source_mode == "oci":
            source_username, source_password = apply_registry_credentials(selected_source_registry, source_username, source_password)
        if output_mode == "push":
            destination_username, destination_password = apply_registry_credentials(selected_destination_registry, destination_username, destination_password)
    except ValueError as exc:
        return _patch_page_context(request, auth, db, error=str(exc), selected_service_id=service_id)
    if source_mode == "oci" and selected_source_registry:
        source_image = resolve_registry_image(source_image, selected_source_registry)
    if output_mode == "push" and selected_destination_registry:
        try:
            destination_image = resolve_destination(destination_image, selected_destination_registry)
        except ValueError as exc:
            return _patch_page_context(request, auth, db, error=str(exc), selected_service_id=service_id)
    if source_mode not in {"oci", "upload"} or output_mode not in {"download", "push"}:
        return _patch_page_context(request, auth, db, error="Choose a valid image source and output mode.", selected_service_id=service_id)
    if source_mode == "oci" and not source_image.strip():
        return _patch_page_context(request, auth, db, error="Image URI is required for an OCI registry source.", selected_service_id=service_id)
    if source_mode == "upload" and (not source_archive or not source_archive.filename):
        return _patch_page_context(request, auth, db, error="Choose a Docker or OCI image .tar archive.", selected_service_id=service_id)
    if output_mode == "push" and not destination_image.strip():
        return _patch_page_context(request, auth, db, error="Destination image / repository / tag is required for OCI push.", selected_service_id=service_id)
    if output_mode == "push" and not selected_destination_registry:
        return _patch_page_context(request, auth, db, error="Failed to upload, OCI registry not configured. Please contact Cybersecurity.", selected_service_id=service_id)
    if bool(source_username) != bool(source_password):
        return _patch_page_context(request, auth, db, error="Provide both source registry username and password/token.", selected_service_id=service_id)
    if bool(destination_username) != bool(destination_password):
        return _patch_page_context(request, auth, db, error="Provide both destination registry username and password/token.", selected_service_id=service_id)

    selected_service = None
    if service_id:
        if not auth or auth.accessible_service_ids("scan.ingest") == set():
            raise HTTPException(status_code=403, detail="Sign in with scan-ingest permission to retain patch history")
        selected_service = db.scalar(select(Service).where(Service.service_key == service_id))
        if not selected_service:
            raise HTTPException(status_code=404, detail="Selected service was not found")
        if not auth.has("scan.ingest", selected_service.id):
            raise HTTPException(status_code=403, detail="Selected service is outside your scope")

    signing_config, signing_credentials = _portal_signing_material(db, auth, output_mode, selected_service)
    if signing_config:
        check_csrf(auth, csrf_token)
    job_id = uuid.uuid4().hex
    job_root = PATCH_JOB_ROOT / job_id
    input_dir = job_root / "input"
    input_dir.mkdir(parents=True, exist_ok=False)
    policy_configuration = configuration_for_service(db, selected_service) if selected_service else get_configuration(db)
    config = {
        "job_id": job_id,
        **signing_config,
        "source_mode": source_mode,
        "source_image": source_image.strip() if source_mode == "oci" else None,
        "output_mode": output_mode,
        "destination_image": destination_image.strip() if output_mode == "push" else None,
        "reuse_source_credentials": bool(reuse_source_credentials),
        # Non-secret administrative policy is copied into the isolated worker
        # job. Credentials continue to arrive only through its environment.
        "trusted_ca_certificates": parse_json(policy_configuration.get("trusted_ca_certificates"), []),
        "repository_policies": parse_json(policy_configuration.get("repository_policies"), {}),
        "os_definitions": parse_json(policy_configuration.get("os_definitions"), {}),
    }
    if source_mode == "upload":
        max_bytes = int(os.getenv("CATS_PATCH_MAX_UPLOAD_BYTES", str(4 * 1024 * 1024 * 1024)))
        archive_path = input_dir / "source-image.tar"
        total = 0
        with archive_path.open("wb") as target:
            while chunk := source_archive.file.read(1024 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    shutil.rmtree(job_root, ignore_errors=True)
                    return _patch_page_context(request, auth, db, error="Uploaded image archive is too large.", selected_service_id=service_id)
                target.write(chunk)
        config["archive_path"] = str(archive_path)
    (job_root / "job-config.json").write_text(json.dumps(safe_job_config(config), indent=2), encoding="utf-8")
    public = {
        "job_id": job_id,
        "signing_enabled": bool(signing_config),
        "signing_fingerprint": signing_config.get("signing_fingerprint"),
        "status": "queued",
        "phase": "queued",
        "stages": initial_patch_stages(output_mode),
        "source_mode": source_mode,
        "source_image": source_image.strip() if source_mode == "oci" else "Uploaded image archive",
        "output_mode": output_mode,
        "destination_image": destination_image.strip() if output_mode == "push" else None,
        "created_at": utcnow().isoformat(),
    }
    if selected_service:
        record = PatchExecution(
            job_key=job_id, service_id=selected_service.id, requested_by_id=auth.user.id,
            source_mode=source_mode,
            source_image=source_image.strip() if source_mode == "oci" else None,
            output_mode=output_mode,
            destination_image=destination_image.strip() if output_mode == "push" else None,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        db.add(AuditEvent(actor_user_id=auth.user.id, action="patch.started", target_type="patch_execution", target_id=str(record.id), detail={"service_id": selected_service.id, "source_image": source_image.strip() if source_mode == "oci" else None, "output_mode": output_mode}))
        db.commit()
        public["patch_execution_id"] = record.id
        public["service_id"] = selected_service.service_key
    with PATCH_JOB_LOCK:
        PATCH_JOBS[job_id] = public
    _patch_job_update(job_id)
    credentials = {
        **signing_credentials,
        "CATS_PATCH_SOURCE_USERNAME": source_username,
        "CATS_PATCH_SOURCE_PASSWORD": source_password,
        "CATS_PATCH_DEST_USERNAME": destination_username,
        "CATS_PATCH_DEST_PASSWORD": destination_password,
    }
    _audit_signing_request(db, job_id, auth.user.id if auth else None, config)
    PUBLIC_WORKERS.submit(_run_patch_job, job_id, credentials)
    return RedirectResponse(f"/patch?job_id={job_id}", status_code=303)


@app.get("/api/public/patch-jobs/{job_id}")
def public_patch_job(job_id: str):
    job = _load_patch_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")
    return job


@app.post("/api/public/patch-jobs/{job_id}/cancel")
def cancel_public_patch_job(job_id: str):
    _load_patch_job(job_id)
    with PATCH_JOB_LOCK:
        job = PATCH_JOBS.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Patch job not found")
        if job.get("status") not in {"complete", "failed", "cancelled"}:
            job.update(status="cancelled", phase="cancelled", error=None)
    _patch_job_update(job_id)
    if PATCH_WORKER_URL:
        try:
            _patch_worker_request(f"/internal/patch-jobs/{job_id}/cancel", method="POST")
        except RuntimeError:
            pass
    with PATCH_JOB_LOCK:
        return {"job_id": job_id, "status": PATCH_JOBS[job_id]["status"]}


@app.get("/api/public/patch-jobs/{job_id}/logs", response_class=PlainTextResponse)
def public_patch_logs(job_id: str):
    if not _load_patch_job(job_id):
        raise HTTPException(status_code=404, detail="Patch job not found")
    path = PATCH_JOB_ROOT / job_id / "output" / "patch.log"
    return path.read_text(encoding="utf-8") if path.exists() else "Patch worker has not produced logs yet.\n"


@app.get("/api/public/patch-jobs/{job_id}/results", response_class=HTMLResponse)
def public_patch_results(request: Request, job_id: str, auth: AuthContext | None = Depends(optional_user)):
    job = _load_patch_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Patch job not found")
    if job.get("status") not in {"complete", "failed"} or not isinstance(job.get("result"), dict):
        raise HTTPException(status_code=409, detail="Patch job is not complete")
    return templates.TemplateResponse(request, "patch_results.html", {
        "current_user": auth.user if auth else None, "csrf_token": auth.csrf_token if auth else "",
        "can": auth.has if auth else (lambda _permission: False), "themes": THEMES,
        "pending_request_count": 0, "pending_poam_count": 0, "job": job, "result": job["result"],
    })


@app.get("/api/public/patch-jobs/{job_id}/patched-image.tar")
def download_patched_image(job_id: str):
    job = _load_patch_job(job_id)
    path = PATCH_JOB_ROOT / job_id / "output" / "patched-image.tar"
    result = job.get("result") if isinstance(job, dict) else {}
    if not job or job.get("status") not in {"complete", "failed"} or not path.exists() or not (result or {}).get("artifact_available"):
        raise HTTPException(status_code=404, detail="Patched image archive is not available")
    return FileResponse(path, media_type="application/x-tar", filename=f"cats-patched-{job_id[:12]}.tar")


def _candidate_worker_verification(candidate_dir: Path, payload: dict, plan: dict, validation: dict) -> dict:
    """Submit exact retained sources to the authenticated remediation worker."""
    from .candidate_worker import request_digest, validate_request
    files = {path.relative_to(candidate_dir).as_posix(): path.read_text(encoding="utf-8")
             for path in candidate_dir.rglob("*") if path.is_file() and not path.name.startswith(".cats-")}
    attempt_id = uuid.uuid4().hex
    request_payload = {"attempt_id": attempt_id, "remediation_job_id": candidate_dir.parent.name,
                       "files": files, "helm_values_files": payload.get("helm_values_files", []),
                       "render_settings": payload.get("render_settings"),
                       "service_overview": {"helm_render_settings": (payload.get("service_overview") or {}).get("helm_render_settings")},
                       "render_only": bool(payload.get("render_only")), "plan": plan, "validation": validation}
    validate_request(request_payload)
    if not PATCH_WORKER_URL or not PATCH_WORKER_TOKEN:
        raise RuntimeError("Authenticated remediation verification worker is not configured")
    digest = request_digest(request_payload)
    try:
        _patch_worker_request(f"/internal/candidate-verifications/{attempt_id}", method="POST", payload=request_payload)
        deadline = time.monotonic() + int(os.getenv("CATS_REMEDIATION_VERIFICATION_TIMEOUT", "3600"))
        while time.monotonic() < deadline:
            result = _patch_worker_request(f"/internal/candidate-verifications/{attempt_id}")
            if result.get("status") == "running":
                time.sleep(1)
                continue
            if (result.get("status") != "complete" or result.get("attempt_id") != attempt_id
                    or result.get("remediation_job_id") != request_payload["remediation_job_id"]
                    or result.get("input_digest") != digest or not isinstance(result.get("validation"), dict)):
                raise RuntimeError("Candidate verification failed or returned mismatched evidence")
            return result
        raise RuntimeError("Candidate verification worker timed out")
    finally:
        try:
            _patch_worker_request(f"/internal/candidate-verifications/{attempt_id}", method="DELETE")
        except RuntimeError:
            pass


def _validate_materialized_candidate(candidate_dir: Path, payload: dict, plan: dict, validation: dict) -> dict:
    """Orchestrate worker verification; never execute scanners in the Portal."""
    result = _candidate_worker_verification(candidate_dir, payload, plan, validation)
    plan.setdefault("after", {}).update(result["after"])
    for name, content in ((".cats-rendered.yaml", result["rendered"]), (".cats-config-scan.json", result["config_scan"])):
        if content:
            (candidate_dir / name).write_text(content, encoding="utf-8")
    return result["validation"]


def _run_remediation_image_patches(db: Session, record: RemediationExecution, service: Service, plan: dict) -> None:
    """Run the existing patch worker for each distinct service image."""
    remediation_jobs.check_worker()
    if remediation_jobs.worker_context.get() is not None and not PATCH_WORKER_URL:
        raise ValueError("Configure CATS_PATCH_WORKER_URL; remediation-worker requires the existing patch-worker service")
    configuration = get_global_configuration(db)
    registries = [item for item in parse_json(configuration.get("oci_registries"), []) if isinstance(item, dict)]
    staging = [item for item in registries if item.get("use_for_remediation") is True]
    if len(staging) != 1 and record.output_mode != "bundle":
        reason = "Configure exactly one OCI registry as the remediation target or staging registry."
        for image in plan.get("images", []):
            if not image.get("candidate"):
                image["reason"] = reason
                image["patch_status"] = "BLOCKED"
        return
    requester = db.get(User, record.requested_by_id) if record.requested_by_id else None
    patch_mode = "push" if record.output_mode == "publish" else "download"
    signing_config, signing_credentials = _portal_signing_material(db, AuthContext(requester, None) if requester else None, patch_mode, service)
    destination_registry = staging[0] if len(staging) == 1 else {"endpoint": "https://candidate.invalid", "namespace": "retained"}
    endpoint = str(destination_registry.get("endpoint") or "").strip().rstrip("/")
    destination_host = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}").netloc
    destination_prefix = str(destination_registry.get("namespace") or "").strip("/")
    policy = configuration_for_service(db, service)
    repository_policies = parse_json(policy.get("repository_policies"), {})

    def credentials(registry: dict | None) -> tuple[str, str]:
        if not registry:
            return "", ""
        username = str(registry.get("username") or "")
        password = decrypt_secret(str(registry.get("password"))) if registry.get("password") else ""
        return username, password

    patched_by_source: dict[str, dict] = {}
    for image in plan.get("images", []):
        if image.get("candidate"):
            continue
        source = str(image.get("original") or "")
        if source in patched_by_source:
            image.update(patched_by_source[source])
            continue
        try:
            _validate_image_reference(source)
        except HTTPException:
            image.update(classification="NOT REMEDIABLE", patch_status="BLOCKED", reason="Discovered image reference is not a safe OCI reference")
            patched_by_source[source] = {"classification": image["classification"], "reason": image["reason"], "patch_status": "BLOCKED"}
            continue
        source_registry = _configured_registry_for_image(source, registries)
        # Match standalone Patch: configured connections supply credentials,
        # but an unconfigured source is pulled anonymously by the same worker.
        # Pull/authentication/network failures remain real worker failures; do
        # not rewrite the source or silently substitute a different registry.
        source_path = source.rsplit("@", 1)[0]
        last_slash, last_colon = source_path.rfind("/"), source_path.rfind(":")
        tag = source_path[last_colon + 1:] if last_colon > last_slash else "latest"
        repository = source_path[:last_colon] if last_colon > last_slash else source_path
        first, separator, remainder = repository.partition("/")
        if separator and ("." in first or ":" in first or first == "localhost"):
            repository = remainder
        destination = "/".join(part for part in (destination_host, destination_prefix, repository) if part) + f":{tag}-cats-{record.job_key.lower()}"
        patch_key = uuid.uuid4().hex
        patch_root = PATCH_JOB_ROOT / patch_key
        (patch_root / "input").mkdir(parents=True, exist_ok=False)
        config = {"job_id": patch_key, "source_mode": "oci", "source_image": source, "output_mode": patch_mode,
                  **signing_config,
                  "remediation_evidence": True,
                  # Default policies intentionally use repositories defined in the image.
                  "require_repository_policy": False,
                  "destination_image": destination, "reuse_source_credentials": False,
                  "trusted_ca_certificates": parse_json(policy.get("trusted_ca_certificates"), []),
                  "repository_policies": repository_policies,
                  "os_definitions": parse_json(policy.get("os_definitions"), {})}
        (patch_root / "job-config.json").write_text(json.dumps(safe_job_config(config), indent=2), encoding="utf-8")
        patch_record = PatchExecution(job_key=patch_key, service_id=service.id, requested_by_id=record.requested_by_id,
                                      source_mode="oci", source_image=source, output_mode=patch_mode,
                                      destination_image=destination, status="queued", phase="queued", summary={})
        db.add(patch_record); db.flush()
        public = {"job_id": patch_key, "patch_execution_id": patch_record.id, "status": "queued", "phase": "queued",
                  "signing_enabled": bool(signing_config), "signing_fingerprint": signing_config.get("signing_fingerprint"),
                  "stages": initial_patch_stages(patch_mode), "source_mode": "oci", "source_image": source,
                  "output_mode": patch_mode, "destination_image": destination, "created_at": utcnow().isoformat()}
        with PATCH_JOB_LOCK:
            PATCH_JOBS[patch_key] = public
        db.commit()
        source_user, source_password = credentials(source_registry)
        destination_user, destination_password = credentials(destination_registry) if patch_mode == "push" else ("", "")
        _audit_signing_request(db, patch_key, record.requested_by_id, config)
        try:
            remediation_jobs.check_worker()
            _run_patch_job(patch_key, {**signing_credentials, "CATS_PATCH_SOURCE_USERNAME": source_user, "CATS_PATCH_SOURCE_PASSWORD": source_password,
                                       "CATS_PATCH_DEST_USERNAME": destination_user, "CATS_PATCH_DEST_PASSWORD": destination_password})
        except Exception as exc:
            image["diagnostic"] = capture_failure(exc, component="Remediation worker", operation="patch image",
                resource={"service_id": record.service_id, "job_id": patch_key}, context={"failed_stage": "image_patching"})
            image.update(classification="REVIEW REQUIRED", patch_job_id=patch_key, patch_status="FAILED",
                         reason=f"Image patch worker failed: {type(exc).__name__}")
            patched_by_source[source] = {"classification": image["classification"], "reason": image["reason"],
                                         "patch_job_id": patch_key, "patch_status": "FAILED"}
            continue
        patch_job = _load_patch_job(patch_key)
        result = (patch_job.get("result") or {})
        image["remediation_evidence"] = result.get("remediation_evidence") or {}
        image["scan_evidence"] = result.get("scan_evidence") or {}
        image["artifact_sha256"] = result.get("artifact_sha256")
        image["vulnerabilities_before"] = result.get("vulnerabilities_before")
        image["vulnerabilities_after"] = result.get("vulnerabilities_after")
        immutable = result.get("immutable_destination")
        if result.get("delivery_status") == "delivered" and immutable:
            image.update(candidate=immutable, digest=str(immutable).split("@", 1)[-1], patch_status=result.get("patch_status"),
                         signature_status=result.get("signature_status", "not_configured"), patch_job_id=patch_key)
            mapping = image.get("source_mapping") or {}
            source_files = plan.get("_source_files") or {}
            editable = plan.get("_image_only", False) or (not mapping.get("ambiguous", True) and (mapping.get("values_file") or "") in source_files)
            image["classification"] = "AUTO-REMEDIABLE" if editable else "REVIEW REQUIRED"
            image["reason"] = ("Image artifact published and digest-qualified; no deployment source requires rewriting." if plan.get("_image_only") else
                               "Published and digest-qualified; source mapping is exact." if editable else "Published and digest-qualified, but deployment source mapping needs review.")
        elif patch_mode == "download" and result.get("delivery_status") == "download" and result.get("artifact_available"):
            image.update(candidate=destination, digest=result.get("artifact_sha256"), patch_status=result.get("patch_status"),
                         signature_status="not_applicable", patch_job_id=patch_key, delivery_status="bundled")
            mapping = image.get("source_mapping") or {}
            editable = plan.get("_image_only", False) or (not mapping.get("ambiguous", True) and (mapping.get("values_file") or "") in (plan.get("_source_files") or {}))
            image["classification"] = "AUTO-REMEDIABLE" if editable else "REVIEW REQUIRED"
            image["reason"] = "Archive prepared; import is required before deployment." if editable else "Archive prepared, but deployment source mapping needs review."
        else:
            terminal_status = result.get("patch_status") or ("FAILED" if patch_job.get("status") == "failed" else "BLOCKED")
            if str(terminal_status).upper() in {"PENDING", "QUEUED", "RUNNING"}:
                terminal_status = "FAILED"
            image.update(classification="REVIEW REQUIRED", patch_job_id=patch_key, patch_status=terminal_status,
                         reason=result.get("delivery_error") or result.get("reason") or patch_job.get("error") or "Image patch/publication did not produce an immutable staged reference.")
        patched_by_source[source] = {key: image[key] for key in (
            "candidate", "digest", "patch_status", "signature_status", "patch_job_id", "delivery_status", "remediation_evidence",
            "vulnerabilities_before", "vulnerabilities_after", "classification", "reason", "scan_evidence", "artifact_sha256") if key in image}


REMEDIATION_STAGES = ("snapshot", "patch_images", "rewrite_artifacts", "static_validation", "final_rescan", "package", "output", "deployment_validation")


def _remediation_audit(db: Session, record: RemediationExecution, action: str, **details) -> None:
    db.add(AuditEvent(actor_user_id=record.requested_by_id, action=action,
        target_type="remediation_execution", target_id=str(record.id),
        detail={"service_id": record.service_id, "job_key": record.job_key, **details}))


def _remediation_stage(record: RemediationExecution, name: str, status: str, detail: str = "") -> None:
    remediation_jobs.check_worker()
    stages = dict(record.stages or {})
    previous = stages.get(name) or {}
    current = utcnow()
    started = current.isoformat() if status == "running" else previous.get("started_at")
    duration = None
    if status != "running" and started:
        try:
            duration = max(0, round((current - datetime.fromisoformat(started)).total_seconds(), 1))
        except ValueError:
            pass
    stages[name] = {"status": status, "started_at": started,
                    "completed_at": None if status == "running" else current.isoformat(),
                    "duration_seconds": duration, "detail": detail[:500]}
    record.stages = stages
    record.phase = name


def _candidate_workload_images(resources: list[dict]) -> set[str]:
    images: set[str] = set()
    for resource in resources:
        if resource.get("kind") not in WORKLOAD_KINDS:
            continue
        spec = pod_spec(resource)
        if not isinstance(spec, dict):
            continue
        for field in ("containers", "initContainers", "ephemeralContainers"):
            for container in spec.get(field) or []:
                if isinstance(container, dict) and isinstance(container.get("image"), str):
                    images.add(container["image"])
    return images


def _assert_bundle_sources_safe(files: dict[str, str]) -> None:
    from .remediation_safety import assert_sources_safe
    assert_sources_safe(files)


def _publish_remediation_charts(db: Session, packaged_charts: list[tuple[Path, dict]]) -> None:
    """Publish packaged charts with Helm OCI using isolated credentials and trust."""
    if not packaged_charts:
        return
    configuration = get_global_configuration(db)
    registries = [row for row in parse_json(configuration.get("oci_registries"), [])
                  if isinstance(row, dict) and row.get("use_for_remediation") is True]
    if len(registries) != 1:
        for _, chart in packaged_charts:
            chart.update(publish_status="FAILED", reason="One remediation OCI registry must be configured")
        return
    registry = registries[0]
    endpoint = str(registry.get("endpoint") or "").strip()
    parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        for _, chart in packaged_charts:
            chart.update(publish_status="FAILED", reason="Remediation registry must be a credential-free HTTPS endpoint")
        return
    helm_binary = shutil.which("helm")
    if not helm_binary:
        return
    prefix = str(registry.get("namespace") or "").strip("/")
    target = "oci://" + "/".join(part for part in (parsed.netloc, prefix) if part)
    username = str(registry.get("username") or "")
    password = decrypt_secret(str(registry.get("password"))) if registry.get("password") else ""
    trusted = parse_json(configuration.get("trusted_ca_certificates"), [])
    with tempfile.TemporaryDirectory(prefix="cats-remediation-helm-") as temporary:
        private = Path(temporary)
        private.chmod(0o700)
        registry_config = private / "registry.json"
        with ephemeral_trust(trusted if isinstance(trusted, list) else []) as (ca_path, trust_env):
            environment = {**os.environ, **trust_env, "HELM_REGISTRY_CONFIG": str(registry_config)}
            if username or password:
                if not username or not password:
                    for _, chart in packaged_charts:
                        chart.update(publish_status="FAILED", reason="Registry credentials are incomplete")
                    return
                command = [helm_binary, "registry", "login", parsed.netloc, "--username", username, "--password-stdin"]
                if ca_path:
                    command.extend(["--ca-file", str(ca_path)])
                login = subprocess.run(command, input=password + "\n", env=environment,
                    capture_output=True, text=True, timeout=60, check=False)
                if login.returncode:
                    for _, chart in packaged_charts:
                        chart.update(publish_status="FAILED", reason="Helm registry authentication failed")
                    return
            for archive, chart in packaged_charts:
                try:
                    from .remediation_safety import assert_chart_archive_safe
                    assert_chart_archive_safe(archive.read_bytes())
                    remediation_jobs.check_worker()
                    push = subprocess.run([helm_binary, "push", str(archive), target], env=environment,
                        capture_output=True, text=True, timeout=300, check=False)
                    if push.returncode:
                        raise ValueError("Helm OCI push failed")
                    digest = re.search(r"(?im)^Digest:\s*(sha256:[0-9a-f]{64})\s*$", push.stdout)
                    if not digest:
                        raise ValueError("Helm did not report an immutable digest")
                    chart.update(publish_status="PUBLISHED", digest=digest.group(1),
                        published_reference=f"{target}/{chart['name']}:{chart['remediated_version']}")
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    chart.update(publish_status="FAILED", reason=type(exc).__name__)


def _run_remediation_job(record_id: int) -> None:
    """Create an isolated candidate and persist every terminal outcome."""
    with SessionLocal() as db:
        claimed = db.execute(update(RemediationExecution).where(
            RemediationExecution.id == record_id, RemediationExecution.status == "queued"
        ).values(status="running"))
        db.commit()
        if claimed.rowcount != 1:
            return
        record = db.get(RemediationExecution, record_id)
        if not record:
            return
        record.status, record.started_at, record.updated_at = "running", utcnow(), utcnow()
        record.remediation_status = "running"
        _remediation_stage(record, "snapshot", "running")
        record.logs = ["Captured immutable references to the original execution and service revision."]
        db.commit()
        try:
            inputs = record.workflow_inputs or {}
            if inputs.get("workflow_version") == 2 and inputs.get("planner_revision") != remediation_jobs.PLAN_REVISION:
                raise remediation_jobs.PlanReviewRequired(revision=True)
            service = db.scalar(select(Service).where(Service.id == record.service_id).options(
                selectinload(Service.executions), selectinload(Service.policy_findings), selectinload(Service.findings).selectinload(Finding.observations)
            ))
            if not service or not service.executions:
                raise ValueError("The service has no assessment execution to remediate")
            execution = next((item for item in service.executions if item.id == record.source_execution_id), None)
            if record.source_execution_id is None:
                # Legacy jobs retain their exact rollback execution when available.
                execution = next((item for item in service.executions if item.execution_key == record.rollback_reference), None)
            if execution is None:
                raise ValueError("The retained source assessment is unavailable; refusing to switch to a newer scan")
            payload, plan = _retained_remediation_plan(db, service, execution,
                record.finding_type, record.finding_id, record.job_key)
            inputs = record.workflow_inputs or {}
            if inputs.get("workflow_version") == 2 and inputs.get("plan_digest") != plan_digest(plan):
                raise remediation_jobs.PlanReviewRequired()
            if inputs:
                plan = resolve_decisions(plan, inputs.get("remediation_mode", "automated"), inputs.get("decisions", {}), record.requested_by_id)
                _remediation_audit(db, record, "remediation.decisions_applied", mode=inputs.get("remediation_mode"), decisions=inputs.get("decisions", {}))
            plan["before"]["epss_max"] = max((score for finding in service.findings
                for _, score in [risk_metadata(finding.cve)]
                if any(item.execution_id == execution.id for item in finding.observations) and score is not None), default=None)
            _remediation_stage(record, "snapshot", "success")
            from .remediation_safety import approved_payload
            payload = approved_payload(payload, plan.get("source_safety", {}), inputs.get("excluded_charts", []))
            plan["_source_files"] = payload.get("helm_source_files") or payload.get("source_files") or {}
            from .remediation import validation_applicability
            applicability = validation_applicability(payload)
            plan["_image_only"] = not applicability["kubernetes"] and not applicability["compose"]
            _assert_bundle_sources_safe(plan["_source_files"])
            _remediation_stage(record, "patch_images", "running")
            db.commit()
            _run_remediation_image_patches(db, record, service, plan)
            attempted = sum(bool(image.get("patch_job_id")) for image in plan["images"])
            produced = sum(bool(image.get("candidate")) for image in plan["images"])
            _remediation_stage(record, "patch_images", "success" if produced == len(plan["images"]) else "partial",
                f"{attempted}/{len(plan['images'])} images reached the patch worker; {produced} artifacts produced. See per-image diagnostics for blockers.")
            for image in plan["images"]:
                _remediation_audit(db, record, "remediation.image_result", original=image.get("original"),
                    remediated=image.get("candidate"), patch_status=image.get("patch_status"),
                    signature_status=image.get("signature_status"))
            from .remediation_comparison import apply_vulnerability_comparison
            apply_vulnerability_comparison(plan, PATCH_JOB_ROOT, risk_metadata)
            plan.pop("_source_files", None)
            plan.pop("_image_only", None)
            for image in plan["images"]:
                if image.get("classification") == "AUTO-REMEDIABLE":
                    source = (image.get("source_mapping") or {}).get("values_file") or (image.get("source_mapping") or {}).get("template")
                    if not source:
                        continue
                    artifact = next((item for item in plan["changed_artifacts"] if item["path"] == source), None)
                    if not artifact:
                        artifact = {"path": source, "changes": []}; plan["changed_artifacts"].append(artifact)
                    artifact["changes"].append(f"Image {image['original']} → {image['candidate']}")
            _remediation_stage(record, "rewrite_artifacts", "running")
            record.before_snapshot = plan["before"]
            record.configuration_changes = plan["configuration_changes"]
            record.changed_artifacts = plan["changed_artifacts"]
            record.patched_images = plan["images"]
            record.rollback_reference = str(plan.get("rollback_reference") or execution.execution_key)
            record.logs = [*record.logs, "Classified findings and images without changing the original artifacts."]
            db.commit()

            files, chart_mappings = versioned_charts(candidate_files(payload, plan), record.job_key)
            plan["charts"] = chart_mappings
            _assert_bundle_sources_safe(files)
            values_files = checked_values_files(payload.get("helm_values_files", []), files)
            from .remediation_delivery import checked_helm_render_settings
            render_instances = checked_helm_render_settings((payload.get("service_overview") or {}).get("helm_render_settings"), files,
                render_settings=payload.get("render_settings"), values_files=values_files)
            _remediation_stage(record, "rewrite_artifacts", "success" if files else "not_applicable",
                "" if files else "No editable deployment source is part of this candidate; image artifacts are retained separately.")
            job_root = REMEDIATION_JOB_ROOT / record.job_key
            job_root.mkdir(parents=True, exist_ok=True)
            artifact = job_root / "remediation-candidate.zip"
            candidate_dir = job_root / "candidate"
            candidate_dir.mkdir(parents=True, exist_ok=True)
            for relative, content in sorted(files.items()):
                safe = Path(relative.replace("\\", "/"))
                if safe.is_absolute() or ".." in safe.parts:
                    raise ValueError(f"Unsafe source path in uploaded artifact: {relative}")
                target = candidate_dir / safe
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            _remediation_stage(record, "static_validation", "running")
            # Validate retained originals separately; never mutate authoritative source.
            baseline_dir = job_root / "baseline"
            baseline_dir.mkdir(parents=True, exist_ok=True)
            baseline_files = payload.get("helm_source_files") or payload.get("source_files") or {}
            _assert_bundle_sources_safe(baseline_files)
            for relative, content in baseline_files.items():
                target = baseline_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            baseline_result = _candidate_worker_verification(baseline_dir,
                {**payload, "render_only": True}, plan, static_validation(payload, plan))
            baseline_validation = baseline_result["validation"]
            baseline_parts = [baseline_result["rendered"]]
            baseline_ok = bool(baseline_files) and all(
                baseline_validation["checks"].get(name, {}).get("status") == "PASS"
                for name in (("helm_lint", "helm_template") if any(name.endswith("Chart.yaml") for name in baseline_files) else ("yaml_parsing",)))
            baseline_resources = [item for item in yaml.safe_load_all(baseline_result["rendered"]) if isinstance(item, dict) and item.get("kind")]
            (baseline_dir / ".cats-rendered.yaml").write_text(baseline_result["rendered"], encoding="utf-8")
            if plan.get("source_safety", {}).get("partial"):
                from .remediation import resource_identity
                plan["validation_expected_resources"] = [resource_identity(item) for item in baseline_resources]
            validation = _validate_materialized_candidate(candidate_dir, payload, plan, static_validation(payload, plan))
            rendered_path = candidate_dir / ".cats-rendered.yaml"
            rendered = []
            if rendered_path.is_file():
                rendered = [item for item in yaml.safe_load_all(rendered_path.read_text(encoding="utf-8")) if isinstance(item, dict)]
            from .remediation_sources import verify_rendered_scope
            validation["checks"]["baseline_render"] = {"status": "PASS" if baseline_ok and baseline_resources else "FAIL",
                "detail": "Original retained source lint/render completed." if baseline_ok and baseline_resources else "Original source render is unavailable or failed."}
            validation["checks"]["change_scope"] = (verify_rendered_scope(baseline_resources, rendered, plan["configuration_changes"], plan["images"])
                if baseline_resources and rendered else {"status": "WARNING_UNVERIFIED", "detail": "Source change scope cannot be proved without both renders."})
            if not validation.get("applicability", {}).get("kubernetes", True):
                for name in ("baseline_render", "change_scope"):
                    validation["checks"][name] = {"status": "NOT_APPLICABLE", "detail": "No Kubernetes source changes require a render comparison."}
            validation["required_checks"].extend(["baseline_render", "change_scope"])
            if any(validation["checks"][key]["status"] not in {"PASS", "NOT_APPLICABLE"} for key in ("baseline_render", "change_scope")):
                validation["status"] = "FAIL"
            if rendered and plan["images"]:
                actual_images = _candidate_workload_images(rendered)
                # Only AUTO-REMEDIABLE images with a candidate are written into the chart
                # (candidate_files). A patched image whose source mapping needs review is
                # retained by reference until a person edits the chart, so it must still
                # render as the original rather than count as a missing rewrite.
                rewritten = [image for image in plan["images"]
                             if image.get("candidate") and image.get("classification") == "AUTO-REMEDIABLE"]
                rewritten_originals = {str(image["original"]) for image in rewritten}
                expected_images = {str(image["candidate"]) for image in rewritten}
                replaced_images = rewritten_originals
                # Images known only from vulnerability evidence (not rendered by this chart)
                # cannot be expected in the candidate render.
                baseline_images = _candidate_workload_images(baseline_resources) if baseline_resources else None
                retained_images = {str(image["original"]) for image in plan["images"]
                                   if str(image["original"]) not in rewritten_originals
                                   and (baseline_images is None or str(image["original"]) in baseline_images)}
                image_references_valid = (expected_images | retained_images) <= actual_images and not (replaced_images - expected_images) & actual_images
                validation["checks"]["image_references"] = {"status": "PASS" if image_references_valid else "FAIL",
                    "detail": "Candidate render uses the remediated image mappings." if image_references_valid else "Original or missing remediated image references remain in the candidate render."}
                if not image_references_valid:
                    validation["status"] = "FAIL"
            from .remediation_validation import classify_static
            classify_static(validation)
            _remediation_stage(record, "static_validation", "failed" if validation["status"] == "BLOCKING" else
                               "warning" if validation["status"] == "WARNING_UNVERIFIED" else "success")
            scan_statuses = [validation["checks"][name]["status"] for name in ("trivy_config_rescan", "vulnerability_rescan")]
            _remediation_stage(record, "final_rescan", "success" if all(value in {"PASS", "NOT_APPLICABLE"} for value in scan_statuses) else "warning",
                               "Final scan results are independent of mutation and runtime validation.")
            _remediation_stage(record, "package", "running")
            packaged_charts: list[tuple[Path, dict]] = []
            helm_binary = shutil.which("helm")
            chart_output = job_root / "helm"
            chart_output.mkdir(exist_ok=True)
            for chart in chart_mappings:
                if chart.get("package_status") == "FAILED":
                    continue
                if not helm_binary:
                    chart["package_status"] = "UNAVAILABLE"
                    continue
                chart_root = candidate_dir / Path(chart["path"]).parent
                try:
                    packaged = subprocess.run([helm_binary, "package", str(chart_root), "--destination", str(chart_output)],
                        capture_output=True, text=True, timeout=180, check=False)
                    if packaged.returncode:
                        raise ValueError("Helm rejected candidate chart")
                    archive = chart_output / f"{chart['name']}-{chart['remediated_version']}.tgz"
                    if not archive.is_file():
                        raise ValueError("Helm did not create a chart package")
                    chart["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
                    chart["package_status"] = "PACKAGED"
                    packaged_charts.append((archive, chart))
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    chart["package_status"] = "FAILED"
                    chart["reason"] = type(exc).__name__
            validation["packaging"] = {"status": "PACKAGED" if all(chart.get("package_status") == "PACKAGED" for chart in chart_mappings) else "PARTIAL",
                                      "charts": chart_mappings}
            _remediation_stage(record, "package", "success" if validation["packaging"]["status"] == "PACKAGED" else "warning")
            if record.output_mode == "publish" and validation["status"] != "BLOCKING":
                _publish_remediation_charts(db, packaged_charts)
                for chart in chart_mappings:
                    _remediation_audit(db, record, "remediation.chart_publication", name=chart.get("name"),
                        version=chart.get("remediated_version"), status=chart.get("publish_status"), digest=chart.get("digest"))
            record.changed_artifacts = [*(record.changed_artifacts or []), *({"path": chart["path"],
                "changes": [f"Chart {chart['original_version']} → {chart['remediated_version']}",
                            f"Package: {chart.get('package_status', 'NOT RUN')}",
                            f"OCI: {chart.get('publish_status', 'NOT REQUESTED')}"]} for chart in chart_mappings)]
            # Runtime validation consumes finalized retained bytes below, through v2.
            validation["deployment"] = {"status": "NOT RUN", "detail": "Candidate packaging pending."}
            record.validation_results = validation
            validation["charts"] = chart_mappings
            original_files = payload.get("helm_source_files") or payload.get("source_files") or {}
            summary = build_remediation_summary(plan, original_files, files, validation, baseline_resources, rendered)
            for change, evidence in zip(plan["configuration_changes"], summary["configuration_decisions"]):
                change["post_scan_result"] = evidence["post_scan_result"]
            record.configuration_changes = plan["configuration_changes"]
            summary["source_safety"] = plan.get("source_safety", {})
            summary["completion_scope"] = "partial" if plan.get("source_safety", {}).get("partial") else "complete_source"
            summary_documents = remediation_summary_artifacts(summary, original_files, files)
            validation["summary_of_changes"] = summary
            record.validation_results = validation
            record.after_snapshot = plan["after"]
            _remediation_stage(record, "output", "running")
            db.commit()
            if record.output_mode == "bundle":
                bundle_sources = [archive for archive, _ in packaged_charts]
                bundle_sources.extend(PATCH_JOB_ROOT / image["patch_job_id"] / "output" / "patched-image.tar"
                    for image in plan["images"] if image.get("patch_job_id"))
                if sum(path.stat().st_size for path in bundle_sources if path.is_file()) > 8 * 1024 ** 3:
                    raise ValueError("Remediation bundle exceeds the transfer size limit")
            with ZipFile(artifact, "w", ZIP_DEFLATED) as bundle:
                bundle.writestr("source-safety.json", json.dumps(plan.get("source_safety", {}), indent=2))
                for document_path, document_content in summary_documents.items():
                    bundle.writestr(document_path, document_content)
                candidate_manifest = {
                    "schema_version": "cats.remediation/v1", "job_key": record.job_key,
                    "service_key": service.service_key, "output_mode": record.output_mode,
                    "created_at": record.created_at.isoformat() if record.created_at else None,
                    "original_revision": record.original_revision,
                    "source_execution_id": record.source_execution_id,
                    "source_version_id": record.source_version_id,
                    "revision_number": record.revision_number,
                    "values_files": values_files,
                    "render_settings": payload.get("render_settings"),
                    "helm_render_settings": (payload.get("service_overview") or {}).get("helm_render_settings"),
                    "images": [{"original": item.get("original"), "original_digest": item.get("original_digest"),
                                "remediated": item.get("candidate"),
                                "artifact_sha256": item.get("artifact_sha256") or (item.get("digest") if record.output_mode == "bundle" else None),
                                "remediated_digest": item.get("digest") if record.output_mode == "publish" else None,
                                "patch_status": item.get("patch_status"), "signature_status": item.get("signature_status"),
                                "evidence": item.get("remediation_evidence"), "scan_evidence": item.get("scan_evidence"),
                                "archive_path": f"images/{item['patch_job_id']}.tar" if record.output_mode == "bundle" and item.get("patch_job_id") else None,
                                "loaded_tag": f"cats-canonical-{item['patch_job_id']}:validated" if record.output_mode == "bundle" and item.get("patch_job_id") else None}
                               for item in plan["images"]],
                    "charts": chart_mappings,
                    "validation": validation.get("deployment"),
                }
                bundle.writestr("remediation-plan.yaml", plan_yaml(plan))
                bundle.writestr("README.txt", (
                    "CATS retained remediation candidate\n\n"
                    "This candidate is not an authoritative application release.\n"
                    "Review remediation-plan.yaml and before-after.json for applied changes,\n"
                    "unresolved findings, and unavailable evidence. Missing scan evidence is\n"
                    "not a clean scan. manifest.json records source and candidate references.\n\n"
                    "candidate/ contains editable Helm/Kubernetes source; helm/ contains\n"
                    "packaged charts when packaging succeeded. scans/ and sbom/ contain\n"
                    "available retained scanner evidence. Download-mode images/ archives\n"
                    "can be loaded with docker load --input <archive>. Before deploying,\n"
                    "retag and push loaded images to your approved registry and update chart\n"
                    "references to those immutable image digests. Do not substitute unrelated\n"
                    "images and treat previous validation as verification of that new render.\n\n"
                    "Delivery, signing, and runtime verification are separate results.\n"
                    "Intentionally re-ingest a reviewed release to promote it in CATS.\n"
                ))
                config_scan = candidate_dir / ".cats-config-scan.json"
                if config_scan.is_file():
                    bundle.write(config_scan, "scans/trivy-config-after.json")
                if rendered_path.is_file():
                    bundle.write(rendered_path, "scans/rendered-after.yaml")
                baseline_render = baseline_dir / ".cats-rendered.yaml"
                if baseline_render.is_file():
                    bundle.write(baseline_render, "scans/rendered-before.yaml")
                bundle.writestr("before-after.json", json.dumps({"before": plan["before"], "after": plan["after"]}, indent=2))
                for relative, content in sorted(files.items()):
                    safe = Path(relative.replace("\\", "/"))
                    if safe.is_absolute() or ".." in safe.parts:
                        raise ValueError(f"Unsafe source path in uploaded artifact: {relative}")
                    bundle.writestr(f"candidate/{safe.as_posix()}", content)
                for archive, chart in packaged_charts:
                    bundle.write(archive, f"helm/{archive.name}")
                archived_patch_keys = set()
                if plan["images"]:
                    for image in plan["images"]:
                        patch_key = image.get("patch_job_id")
                        if not isinstance(patch_key, str) or not re.fullmatch(r"[0-9a-f]{32}", patch_key) or patch_key in archived_patch_keys:
                            continue
                        archived_patch_keys.add(patch_key)
                        output = PATCH_JOB_ROOT / patch_key / "output"
                        for name, archive_name in (("patched-image.tar", f"images/{patch_key}.tar"),
                                                   ("grype-before.json", f"scans/{patch_key}-grype-before.json"),
                                                   ("grype-after.json", f"scans/{patch_key}-grype-after.json"),
                                                   ("grype-full-before.json", f"scans/{patch_key}-grype-full-before.json"),
                                                   ("grype-full-after.json", f"scans/{patch_key}-grype-full-after.json"),
                                                   ("grype-full-before.binding", f"scans/{patch_key}-grype-full-before.binding.json"),
                                                   ("grype-full-after.binding", f"scans/{patch_key}-grype-full-after.binding.json"),
                                                   ("sbom-before.json", f"sbom/{patch_key}-before.json"),
                                                   ("sbom-after.json", f"sbom/{patch_key}-after.json"),
                                                   ("remediated-sbom.json", f"sbom/{patch_key}.json")):
                            if name == "patched-image.tar" and record.output_mode != "bundle":
                                continue
                            path = output / name
                            if path.is_file():
                                bundle.write(path, archive_name)
                if rendered_path.is_file():
                    bundle.write(rendered_path, "rendered.yaml")
                else:
                    bundle.writestr("rendered.yaml", "")
            # Reopen completed ZIP entries so Windows archive member names are canonical.
            with ZipFile(artifact, "a", ZIP_DEFLATED) as bundle:
                from .remediation_validation import deployment_manifest
                source_version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
                try:
                    candidate_manifest["deployment_manifest"] = deployment_manifest(bundle, candidate_dir=candidate_dir,
                        values_files=values_files, rendered=rendered_path.read_text(encoding="utf-8") if rendered_path.is_file() else "",
                        service={"id": service.service_key, "version": source_version.version} if source_version and source_version.service_id == record.service_id else None,
                        images=plan["images"], render_instances=render_instances)
                except (ValueError, OSError, tarfile.TarError) as exc:
                    candidate_manifest["deployment_manifest"] = None
                    validation["checks"]["candidate_integrity"] = {"status": "FAIL", "detail": "Candidate deployment inventory failed integrity checks."}
                    validation["required_checks"].append("candidate_integrity")
                    classify_static(validation)
                bundle.writestr("manifest.json", json.dumps(candidate_manifest, indent=2))
            # Retain the completed artifact before subsequent bookkeeping can fail.
            record.artifact_path = str(artifact)
            from .remediation_safety import assert_candidate_safe
            assert_candidate_safe(artifact)
            with artifact.open("rb") as artifact_stream:
                record.artifact_digest = "sha256:" + hashlib.file_digest(artifact_stream, "sha256").hexdigest()
            record.resulting_revision = f"R{record.revision_number}" if record.revision_number else record.job_key
            deployable = bool(candidate_manifest.get("deployment_manifest"))
            validation["deployment"] = {"status": "NOT RUN", "detail": (
                "Candidate is ready for a separate validator deployment attempt." if deployable else
                "No supported Helm deployment bundle is present. Image inspection and scans do not verify application startup; runtime validation has not run.")}
            publishable = any(row.get("archive_path") or row.get("package_path") for row in candidate_manifest.get("charts", [])) or any(
                row.get("archive_path") for row in candidate_manifest.get("images", []))
            record.workflow_inputs = {**(record.workflow_inputs or {}), "artifact_capabilities": {
                "download": True, "oci": publishable, "standard-bundle": deployable, "offline-bundle": deployable}}
            db.commit()
            _remediation_stage(record, "output", "success" if artifact.is_file() else "failed")
            _remediation_audit(db, record, "remediation.bundle_created" if record.output_mode == "bundle" else "remediation.candidate_created",
                output_mode=record.output_mode)
            record.validation_results = validation
            record.after_snapshot = plan["after"]
            record.scan_results = {
                "configuration": validation["checks"]["trivy_config_rescan"],
                "vulnerabilities": validation["checks"]["vulnerability_rescan"],
                "images": {image.get("patch_job_id"): image.get("remediation_evidence")
                           for image in plan["images"] if image.get("patch_job_id")},
            }
            record.artifact_path = str(artifact)
            automatic = [item for item in plan["configuration_changes"] if item["classification"] == "AUTO-REMEDIABLE"]
            automatic.extend(item for item in plan["images"] if item["classification"] == "AUTO-REMEDIABLE")
            review = [item for item in plan["configuration_changes"] if item["classification"] == "REVIEW REQUIRED"]
            review.extend(item for item in plan["images"] if item["classification"] == "REVIEW REQUIRED")
            unresolved_images = [item for item in plan["images"] if not item.get("candidate")]
            evidence_complete = all(all(value == "complete" for value in (image.get("remediation_evidence") or {}).values())
                                    and bool(image.get("remediation_evidence"))
                                    for image in plan["images"] if image.get("candidate"))
            source_changes = [item for item in plan["configuration_changes"] if item["classification"] == "AUTO-REMEDIABLE"]
            source_changes.extend(item for item in plan["images"] if item["classification"] == "AUTO-REMEDIABLE"
                                  and ((item.get("source_mapping") or {}).get("values_file") or (item.get("source_mapping") or {}).get("template")))
            if source_changes and not files:
                raise ValueError("An automatic change had no editable source artifact")
            if review or unresolved_images:
                record.status = "review_required"
                record.logs = [*record.logs, "Candidate created; ambiguous source or image changes require review before validation and promotion."]
            elif automatic and validation["status"] != "BLOCKING":
                deployment_status = (validation.get("deployment") or {}).get("status")
                charts_complete = all(chart.get("package_status") == "PACKAGED" for chart in chart_mappings)
                chart_publication_ok = all(chart.get("publish_status") == "PUBLISHED" for chart in chart_mappings)
                if record.output_mode == "bundle":
                    record.status = "bundle_ready" if evidence_complete and charts_complete else "bundle_partial"
                elif not chart_publication_ok:
                    record.status = "publication_partial"
                elif not evidence_complete:
                    record.status = "evidence_partial"
                elif not all(value in {"PASS", "NOT_APPLICABLE"} for value in scan_statuses):
                    record.status = "validation_failed"
                elif deployment_status == "VERIFIED":
                    record.status = "validated"
                elif deployment_status in {"FAILED", "PARTIALLY_VERIFIED"}:
                    record.status = "validation_failed"
                else:
                    record.status = "validation_unavailable"
                record.resulting_revision = f"R{record.revision_number}" if record.revision_number else record.job_key
                record.logs = [*record.logs, "Candidate retained; static, scan, packaging, delivery and runtime results are reported separately."]
            elif not automatic:
                record.status = "not_remediable"
                record.logs = [*record.logs, "No registered deterministic remediation could be applied."]
            else:
                record.status = "validation_blocked"
                record.failure_reason = "Blocking static validation defect; retained candidate requires correction"
            if plan.get("source_safety", {}).get("partial"):
                record.status = "bundle_partial"
                record.logs = [*record.logs, "Partial candidate: explicitly excluded charts are listed in source-safety.json; original assessment evidence is unchanged."]
            record.phase = "complete" if record.status != "failed" else "failed"
            record.remediation_status = ("failed" if record.status in {"failed", "not_remediable"} else
                                         "partial" if plan.get("source_safety", {}).get("partial") or review or unresolved_images or not evidence_complete or validation["status"] == "BLOCKING" or any(value not in {"PASS", "NOT_APPLICABLE"} for value in scan_statuses) else "complete")
            publication_results = [chart.get("publish_status") == "PUBLISHED" for chart in chart_mappings]
            publication_results.extend(bool(image.get("candidate")) and bool(image.get("digest"))
                                       for image in plan["images"])
            record.delivery_status = ("not_delivered" if record.output_mode == "bundle" else
                                      "published" if publication_results and all(publication_results) else
                                      "partial" if any(publication_results) else "failed")
            deployment_status = (validation.get("deployment") or {}).get("status")
            record.verification_status = ("verified" if deployment_status == "VERIFIED" else
                                          "failed" if deployment_status in {"FAILED", "PARTIALLY_VERIFIED"} else
                                          "not_verified" if deployment_status in {None, "NOT RUN"} else "unavailable")
            signatures = [image.get("signature_status") for image in plan["images"] if image.get("candidate")]
            record.signing_status = ("failed" if "failed" in signatures else
                                     "verified" if signatures and all(value == "verified" for value in signatures) else
                                     "partial" if "verified" in signatures else "not_requested")
            with artifact.open("rb") as artifact_stream:
                record.artifact_digest = "sha256:" + hashlib.file_digest(artifact_stream, "sha256").hexdigest()
            record.completed_at = record.updated_at = utcnow()
            db.add(AuditEvent(actor_user_id=record.requested_by_id, action=f"remediation.{record.status}",
                              target_type="remediation_execution", target_id=str(record.id),
                              detail={"service_id": record.service_id, "job_key": record.job_key, "status": record.status}))
            db.commit()
            if inputs.get("workflow_version") != 2:
                _validate_retained_remediation(db, record)
            if inputs.get("workflow_version") != 2 and inputs.get("requested_delivery") in {"oci", "standard-bundle", "offline-bundle"} and record.remediation_status in {"complete", "partial"} and validation["status"] != "BLOCKING":
                try:
                    _queue_delivery(db, record, record.requested_by_id, inputs["requested_delivery"], inputs.get("destination_id", ""), inputs.get("verify_runtime", False))
                except Exception as delivery_error:
                    db.rollback()
                    record.delivery_status = "failed"
                    record.validation_results = {**(record.validation_results or {}), "diagnostic": capture_failure(
                        delivery_error, component="Remediation worker", operation="queue delivery",
                        resource={"service_id": record.service_id, "job_id": record.job_key})}
                    _remediation_audit(db, record, "remediation.delivery_failed", error=type(delivery_error).__name__)
                    db.commit()
        except Exception as exc:
            db.rollback()
            record = db.get(RemediationExecution, record_id)
            if record:
                failed_phase = record.phase
                record.validation_results = {**(record.validation_results or {}), "diagnostic": capture_failure(
                    exc, component="Remediation worker", operation="remediate service",
                    resource={"service_id": record.service_id, "job_id": record.job_key},
                    context={"failed_stage": failed_phase})}
                detail = str(exc) if isinstance(exc, remediation_jobs.PlanReviewRequired) else type(exc).__name__
                from .remediation_safety import SourceSafetyError
                if isinstance(exc, SourceSafetyError):
                    reasons = {row.get("reason") for row in exc.diagnostics}
                    if "source_inspection_limit" in reasons:
                        detail = "Deployment source exceeds the 64 MiB inspection limit; reduce the source bundle and retry."
                    elif "unsupported_source_archive" in reasons:
                        detail = "Candidate source archive is malformed or cannot be inspected safely; review the retained source files."
                    else:
                        detail = "Candidate source requires secret review; remove literal credentials or exclude the affected chart and retry."
                if failed_phase in REMEDIATION_STAGES:
                    _remediation_stage(record, failed_phase, "failed", detail)
                record.status, record.phase = "failed", "failed"
                record.remediation_status = "failed"
                record.failure_reason = f"Remediation failed during {failed_phase}: {detail}"
                record.logs = [*(record.logs or []), record.failure_reason]
                record.completed_at = record.updated_at = utcnow()
                _remediation_audit(db, record, "remediation.failed", reason=type(exc).__name__)
                db.commit()
        finally:
            _cleanup_completed_remediations(db)


def _validate_retained_remediation(db, record):
    """Validate the same retained revision; never reapply decisions or image patches."""
    from .remediation_validation import classify_static, validation_result
    from .deployment_bundle import validate_bundle, file_digest
    from .validator_client import validate as validate_remote
    from .validator_protocol import REQUEST_SCHEMA_VERSION
    validation = deepcopy(record.validation_results or {})
    classify_static(validation)
    prior = deepcopy(validation.get("deployment") or {})
    resume_id = prior.get("validation_id") if prior.get("cleanup_status") in {"UNKNOWN", "FAILED"} else None
    request = prior.get("request") if resume_id else None
    try:
        if validation["status"] == "BLOCKING":
            record.verification_status = "blocked"
            validation["deployment"] = {"status": "BLOCKED", "detail": "Blocking static defects prevent runtime deployment."}
            _remediation_stage(record, "deployment_validation", "blocked")
            return
        path = retained_candidate(record, REMEDIATION_JOB_ROOT)
        manifest = validate_bundle(path, expected_type="standard-bundle", expected_digest=record.artifact_digest)
        configuration = validator_management.select_configuration(db,
            parse_json(get_global_configuration(db).get("validator_configuration"), {}), "standard-bundle")
        if not configuration.get("endpoint"):
            record.verification_status = "unavailable"
            validation["deployment"] = {**prior, "status": "UNAVAILABLE", "detail": "No healthy compatible managed validator or configured fallback is available.",
                                         "artifact_digest": record.artifact_digest}
            _remediation_stage(record, "deployment_validation", "unavailable")
            return
        if resume_id and (not request or prior.get("validator_id") != configuration.get("expected_validator_id")):
            raise ValueError("Interrupted validation must resume on its original validator with bound request evidence")
        request = request or {"schema_version": REQUEST_SCHEMA_VERSION, "request_id": uuid.uuid4().hex,
            "validation_type": "standard-bundle", "service": manifest["service"],
            "artifact": {"reference": record.job_key, "digest": record.artifact_digest},
            "deployment": {"type": "helm", "namespace": manifest["deployment"]["namespace"]}, "validation_profile": "default"}
        record.verification_status = "running"
        validation["deployment"] = {**prior, "status": "RUNNING", "request": request, "request_id": request["request_id"],
            "artifact_digest": record.artifact_digest, "validation_type": "standard-bundle", "service": manifest["service"]}
        record.validation_results = deepcopy(validation)
        _remediation_stage(record, "deployment_validation", "running")
        db.commit()
        def progress(phase):
            _remediation_stage(record, "deployment_validation", "running", phase)
            db.commit()
        last_state = None
        def state_changed(state):
            nonlocal last_state
            public = {key: state.get(key) for key in ("status", "validation_id", "validator_id", "phase")}
            if public != last_state:
                last_state = public
                validation["deployment"] = {**validation["deployment"], **public}
                record.validation_results = deepcopy(validation)
                db.commit()
        options = {"resume_validation_id": resume_id} if resume_id else {}
        result = validate_remote(configuration, request, artifact_path=path, progress_callback=progress, state_callback=state_changed, **options)
        if file_digest(path) != record.artifact_digest:
            raise ValueError("Retained candidate integrity mismatch after validation")
        evidence = validation_result(result, request)
        evidence["request"] = request
        validation["deployment"] = evidence
        status = evidence["status"]
        record.verification_status = "verified" if status == "VERIFIED" else "failed" if status in {"FAILED", "PARTIALLY_VERIFIED"} else "unavailable"
        _remediation_stage(record, "deployment_validation", "success" if record.verification_status == "verified" else record.verification_status,
                           evidence.get("detail") or "")
    except Exception as exc:
        # A failed attempt preserves remediation, scan, packaging, signing and delivery evidence.
        record.verification_status = "unavailable"
        validation["deployment"] = {**(validation.get("deployment") or {}), "request": request, "status": "UNAVAILABLE", "detail": f"Candidate validation unavailable ({type(exc).__name__}); inspect validator availability, artifact integrity and cleanup evidence.",
            "diagnostic": capture_failure(exc, component="Validation", operation="validate retained candidate",
                resource={"service_id": record.service_id, "job_id": record.job_key}, context={"failed_stage": "deployment_validation"}),
            "artifact_digest": record.artifact_digest, "request_id": request["request_id"] if request else None,
            "validation_id": (validation.get("deployment") or {}).get("validation_id"),
            "validator_id": (validation.get("deployment") or {}).get("validator_id"),
            "cleanup_status": "UNKNOWN" if request else "NOT_REQUIRED"}
        _remediation_stage(record, "deployment_validation", "unavailable", type(exc).__name__)
    finally:
        validation.setdefault("deployment", {})["validated_at"] = utcnow().isoformat()
        history = list(validation.get("runtime_attempts") or [])
        history.append(deepcopy(validation.get("deployment") or {}))
        validation["runtime_attempts"] = history[-20:]
        record.validation_results = validation
        record.updated_at = utcnow()
        _remediation_audit(db, record, "remediation.candidate_validation", status=record.verification_status,
                           artifact_digest=record.artifact_digest)
        db.commit()


def _recover_retained_candidate_validations():
    """An interrupted client cannot claim completion or retry without cleanup evidence."""
    with SessionLocal() as db:
        records = db.scalars(select(RemediationExecution).where(
            RemediationExecution.verification_status.in_(["queued", "running"]))).all()
        for record in records:
            validation = deepcopy(record.validation_results or {})
            prior = validation.get("deployment") or {}
            validation["deployment"] = {**prior, "status": "UNAVAILABLE", "cleanup_status": "UNKNOWN" if prior.get("request_id") else "NOT_REQUIRED",
                "detail": "Validation interrupted by portal restart. Verify remote job cleanup before retrying."}
            record.validation_results = validation
            record.verification_status = "unavailable"
            _remediation_stage(record, "deployment_validation", "unavailable", "Interrupted; cleanup unconfirmed")
        db.commit()


def _run_retained_remediation_validation(record_id):
    with SessionLocal() as db:
        claimed = db.execute(update(RemediationExecution).where(
            RemediationExecution.id == record_id, RemediationExecution.verification_status == "queued")
            .values(verification_status="running"))
        db.commit()
        if claimed.rowcount != 1:
            return
        record = db.get(RemediationExecution, record_id)
        if record:
            _validate_retained_remediation(db, record)


_CANDIDATE_VALIDATION_LOCK = threading.Lock()


@app.post("/services/{service_key}/remediations/{job_key}/validate")
def validate_remediation_candidate(service_key: str, job_key: str, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    check_csrf(auth, csrf_token)
    with _CANDIDATE_VALIDATION_LOCK:
        record = db.scalar(select(RemediationExecution).join(Service).where(
            RemediationExecution.job_key == job_key, Service.service_key == service_key).with_for_update(of=RemediationExecution))
        if not record:
            raise HTTPException(404)
        db.execute(update(RemediationExecution).where(RemediationExecution.id == record.id).values(
            job_key=RemediationExecution.job_key))
        db.refresh(record)
        if record.status in {"queued", "running"} or record.verification_status in {"queued", "running"}:
            raise HTTPException(409, detail="Candidate validation or remediation is already active")
        if db.scalar(select(DeliveryAttempt.id).where(DeliveryAttempt.remediation_id == record.id,
                DeliveryAttempt.status.in_(["queued", "running", "staged", "publishing"]))):
            raise HTTPException(409, detail="Wait for the active delivery before validating this candidate")
        if not record.artifact_path or not record.artifact_digest:
            raise HTTPException(409, detail="No retained candidate is available")
        if (record.validation_results or {}).get("status") == "BLOCKING":
            raise HTTPException(409, detail="Blocking static defects require a corrected candidate")
        prior = (record.validation_results or {}).get("deployment") or {}
        if prior.get("cleanup_status") == "UNKNOWN" and not prior.get("validation_id"):
            raise HTTPException(409, detail="Cleanup is unconfirmed and no bound remote job is available to resume; reconcile the interrupted validator request before retrying")
        record.workflow_inputs = {key: value for key, value in (record.workflow_inputs or {}).items() if key != "validation_skipped"}
        record.verification_status = "queued"
        _remediation_stage(record, "deployment_validation", "queued")
        remediation_jobs.enqueue_record(db, record, "remediation_validate", requested_by_id=auth.user.id)
    return RedirectResponse(f"/services/{service_key}/remediations/{job_key}", status_code=303)


@app.post("/services/{service_key}/remediations/{job_key}/validation/skip")
def skip_remediation_validation(service_key: str, job_key: str, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    from .remediation_workflow import validation_required
    check_csrf(auth, csrf_token)
    if validation_required():
        raise HTTPException(409, detail="Policy requires candidate validation")
    with _CANDIDATE_VALIDATION_LOCK:
        record = db.scalar(select(RemediationExecution).join(Service).where(
            RemediationExecution.job_key == job_key, Service.service_key == service_key).with_for_update(of=RemediationExecution))
        if not record:
            raise HTTPException(404)
        db.execute(update(RemediationExecution).where(RemediationExecution.id == record.id).values(
            job_key=RemediationExecution.job_key))
        db.refresh(record)
        if record.status in {"queued", "running"} or record.verification_status in {"queued", "running", "failed", "blocked", "verified"}:
            raise HTTPException(409, detail="Active or completed candidate validation cannot be skipped")
        prior = (record.validation_results or {}).get("deployment") or {}
        if prior.get("cleanup_status") == "UNKNOWN" or prior.get("status") in {"FAILED", "BLOCKED", "PARTIALLY_VERIFIED"}:
            raise HTTPException(409, detail="Resolve the previous validation and cleanup before proceeding")
        if db.scalar(select(DeliveryAttempt.id).where(DeliveryAttempt.remediation_id == record.id,
                DeliveryAttempt.status.in_(["queued", "running", "staged", "publishing"]))):
            raise HTTPException(409, detail="A delivery is already active")
        try:
            retained_candidate(record, REMEDIATION_JOB_ROOT)
        except ValueError as exc:
            raise HTTPException(409, detail=str(exc)) from None
        now = utcnow()
        record.workflow_inputs = {**(record.workflow_inputs or {}), "validation_skipped": {
            "at": now.isoformat(), "actor_id": auth.user.id, "artifact_digest": record.artifact_digest}}
        record.verification_status = "skipped"
        record.validation_results = {**(record.validation_results or {}), "deployment": {
            "status": "SKIPPED", "detail": "Candidate validation explicitly skipped under optional validation policy.",
            "artifact_digest": record.artifact_digest, "validated_at": now.isoformat(), "cleanup_status": "NOT_REQUIRED"}}
        record.updated_at = now
        _remediation_stage(record, "deployment_validation", "skipped")
        _remediation_audit(db, record, "remediation.validation_skipped", actor_id=auth.user.id, artifact_digest=record.artifact_digest)
        db.commit()
    return RedirectResponse(f"/services/{service_key}/remediations/{job_key}", status_code=303)


def _cleanup_completed_remediations(db):
    """Cleanup must never replace the outcome of completed work."""
    try:
        result = cleanup_remediation_artifacts(db, REMEDIATION_JOB_ROOT)
        if result["removed"]:
            db.add(AuditEvent(action="remediation.retention_cleanup", target_type="remediation_execution",
                target_id="retention", detail={"job_keys": result["removed"], "removed_bytes": result["removed_bytes"]}))
        db.commit()
    except Exception as exc:
        db.rollback()
        capture_failure(exc, component="Remediation worker", operation="Clean up expired remediation artifacts",
            context={"failed_stage": "retention cleanup"})


def _queue_remediation(db: Session, auth: AuthContext, service: Service, finding_type: str | None = None,
                       finding_id: int | None = None, output_mode: str = "publish",
                       retry_of_id: int | None = None, workflow_inputs: dict | None = None) -> RemediationExecution:
    if not remediation_enabled(db):
        raise HTTPException(403, detail="Remediation is disabled by the administrator")
    if output_mode not in {"publish", "bundle"}:
        raise HTTPException(422, detail="Choose OCI publish or downloadable bundle")
    # A write lock also serializes confirmations on SQLite, where FOR UPDATE is ignored.
    db.execute(update(Service).where(Service.id == service.id).values(service_key=Service.service_key))
    if workflow_inputs and workflow_inputs.get("submission_key"):
        replay = _confirmed_remediation(db, service.id, auth.user.id, workflow_inputs)
        if replay:
            return replay
    existing = db.scalar(select(RemediationExecution).where(
        RemediationExecution.service_id == service.id,
        RemediationExecution.status.in_(["queued", "running"])))
    if existing:
        raise HTTPException(409, detail="A remediation is already running for this service")
    if retry_of_id is not None:
        prior = db.get(RemediationExecution, retry_of_id)
        if not prior or prior.service_id != service.id:
            raise HTTPException(404, detail="Remediation retry source is unavailable")
        source_query = select(Execution).options(defer(Execution.raw_payload)).where(Execution.service_id == service.id)
        latest = db.scalar(source_query.where(Execution.id == prior.source_execution_id) if prior.source_execution_id else
                           source_query.where(Execution.execution_key == prior.rollback_reference))
        if not latest or latest.service_id != service.id:
            raise HTTPException(422, detail="The retained remediation source is unavailable; retry cannot use a newer scan")
    else:
        latest = db.scalar(select(Execution).options(defer(Execution.raw_payload)).where(Execution.service_id == service.id).order_by(Execution.scanned_at.desc()))
    if not latest:
        raise HTTPException(422, detail="The service has no assessment execution to remediate")
    if workflow_inputs and latest.id != workflow_inputs.get("source_execution_id"):
        raise HTTPException(409, detail="The source scan changed; rebuild the remediation plan")
    job_key = f"R-{uuid.uuid4().hex[:12].upper()}"
    revision_number = (db.scalar(select(func.max(RemediationExecution.revision_number)).where(
        RemediationExecution.service_id == service.id,
        RemediationExecution.source_version_id == latest.service_version_id)) or 0) + 1
    source_version = db.get(ServiceVersion, latest.service_version_id) if latest.service_version_id else None
    record = RemediationExecution(job_key=job_key, service_id=service.id, requested_by_id=auth.user.id,
                                  finding_type=finding_type, finding_id=finding_id, status="queued", phase="queued",
                                  output_mode=output_mode, stages={}, workflow_inputs=workflow_inputs or {},
                                  retry_of_id=retry_of_id,
                                  source_execution_id=latest.id, source_version_id=latest.service_version_id,
                                  revision_number=revision_number,
                                  original_revision=source_version.version if source_version else latest.commit_sha or latest.execution_key,
                                  rollback_reference=latest.execution_key, logs=["Remediation request queued."])
    db.add(record); db.flush()
    original_run = db.scalar(select(DeploymentValidationRun).where(
        DeploymentValidationRun.execution_id == latest.id,
        DeploymentValidationRun.service_id == service.id,
        DeploymentValidationRun.artifact_type == "ORIGINAL",
    ).order_by(DeploymentValidationRun.created_at.desc()))
    if original_run:
        record.validation_results = {"original": {
            **(original_run.diagnostics or {}).get("schrodinger", {}),
            "status": original_run.status, "reason": original_run.reason,
            "validation_run_id": original_run.run_key,
            "source_execution_id": latest.id, "source_version_id": latest.service_version_id,
            "validated_at": original_run.completed_at.isoformat() if original_run.completed_at else None,
        }}
    record_audit(db, auth, "remediation.queued", "remediation_execution", record.id,
                 service_id=service.id, job_key=job_key, finding_type=finding_type, finding_id=finding_id,
                 output_mode=output_mode, retry_of_id=retry_of_id)
    remediation_jobs.enqueue_record(db, record, "remediation_execute")
    return record


def _remediation_destinations(db, service_id):
    rows = [service_oci.public_destination(row) for row in db.scalars(select(service_oci.ServiceOCIDestination).where(
        service_oci.ServiceOCIDestination.service_id == service_id))]
    for row in parse_json(get_global_configuration(db).get("oci_registries"), []):
        if isinstance(row, dict) and row.get("use_for_remediation") is True:
            rows.append({"id": f"global:{row.get('id')}", "name": row.get("name", "CATS default"),
                         "scope": "global", "endpoint": row.get("endpoint"), "namespace": row.get("namespace"),
                         "is_default": not any(item.get("is_default") for item in rows)})
    return rows


def _remediation_source_payload(execution) -> dict:
    """The exact evidence a remediation plan and its job are built from.

    Older retained executions may predate ingestion-time lineage and values
    joins. Reapply the same evidence-only joins to a copy (never to stored scan
    evidence) so the plan a manager approves and the job that executes it are
    derived identically.
    """
    payload = deepcopy(execution.raw_payload) if isinstance(execution.raw_payload, dict) else {}
    _enrich_rendered_resource_lineage(payload)
    _enrich_values_source_mappings(payload, payload.get("helm_source_files") or payload.get("source_files") or {})
    return payload


def _source_remediation_plan(db, service, finding_type=None, finding_id=None):
    execution = db.scalar(select(Execution).where(Execution.service_id == service.id).order_by(Execution.scanned_at.desc()))
    if not execution:
        raise HTTPException(422, "No source assessment is available")
    _, plan = _retained_remediation_plan(db, service, execution, finding_type, finding_id)
    return execution, plan


def _retained_remediation_plan(db, service, execution, finding_type=None, finding_id=None, job_key="PREVIEW"):
    """Build the same complete source inventory for review and execution."""
    if execution.service_id != service.id:
        raise HTTPException(404, "Remediation source is unavailable")
    payload = _remediation_source_payload(execution)
    identities = {item.identity_key: item.id for item in db.scalars(select(PolicyFinding).where(PolicyFinding.service_id == service.id))}
    findings = []
    for item in payload.get("policy_findings") or []:
        values = policy_finding_values(item)
        findings.append(SimpleNamespace(id=identities.get(policy_finding_identity(values)), **values))
    if finding_type is not None or finding_id is not None:
        model = PolicyFinding if finding_type == "configuration" else Finding if finding_type == "vulnerability" else None
        if model is None or finding_id is None:
            raise HTTPException(422, "Invalid remediation finding scope")
        selected = db.get(model, finding_id)
        if not selected or selected.service_id != service.id:
            raise HTTPException(404, "Remediation finding is unavailable")
        findings = [item for item in findings if item.id == finding_id] if finding_type == "configuration" else []
        if finding_type == "configuration" and not findings:
            raise HTTPException(422, "The selected finding is absent from the retained assessment")
        if finding_type == "vulnerability" and not db.scalar(select(FindingObservation.id).where(
                FindingObservation.finding_id == finding_id, FindingObservation.execution_id == execution.id).limit(1)):
            raise HTTPException(422, "The selected finding is absent from the retained assessment")
    plan = build_plan(payload, findings, job_key)
    observations = db.execute(select(FindingObservation.image, FindingObservation.image_digest)
        .join(Finding).where(Finding.service_id == service.id, FindingObservation.execution_id == execution.id)
        .distinct().order_by(FindingObservation.image, FindingObservation.image_digest)).all()
    planned_references = {str(item.get("original")) for item in plan.get("images", [])}
    for image_reference, image_digest in observations:
        if image_reference in planned_references:
            continue
        plan["images"].append({"original": image_reference, "original_digest": image_digest,
            "classification": "REVIEW REQUIRED", "candidate": None,
            "source_mapping": {"ambiguous": True},
            "reason": "Canonical service image has no exact Helm source mapping; patching can proceed, chart rewriting needs review."})
        planned_references.add(image_reference)
    # Bind all source bytes, including files with no selected finding, and the
    # supplemental image evidence. Never persist source contents in the approval.
    remediation_jobs.filter_native_vex_images(db, service.id, execution.id, plan)
    plan["source_digest"] = hashlib.sha256(json.dumps({
        "payload": execution.raw_payload, "source_execution_id": execution.id,
        "source_version_id": execution.service_version_id,
        "observed_images": [list(item) for item in observations],
    }, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    from .remediation_safety import protect_plan
    protect_plan(plan, payload.get("helm_source_files") or payload.get("source_files") or {})
    return payload, plan


def _public_remediation_plan(db, execution, plan):
    """Display and persist the exact proposal without retaining source file contents."""
    from .remediation_summary import _redact
    version = db.get(ServiceVersion, execution.service_version_id) if execution.service_version_id else None
    payload = execution.raw_payload or {}
    files = payload.get("helm_source_files") or payload.get("source_files") or {}
    charts = [{"path": str(path)} for path in files if str(path).replace("\\", "/").endswith("Chart.yaml")] if isinstance(files, dict) else []
    return _redact({"source_execution_id": execution.id,
        "source_version": version.version if version else execution.commit_sha or execution.execution_key,
        "images": plan.get("images", []), "charts": charts, "source_safety": plan.get("source_safety", {}),
        "configuration_changes": plan.get("configuration_changes", []), "before": plan.get("before", {}),
        "manual_review": [row for row in plan.get("configuration_changes", []) if row.get("classification") != "AUTO-REMEDIABLE"]})


def _confirmed_remediation(db, service_id, actor_id, inputs):
    record = db.scalar(select(RemediationExecution).where(
        RemediationExecution.service_id == service_id, RemediationExecution.requested_by_id == actor_id,
        RemediationExecution.workflow_inputs["submission_key"].as_string() == inputs["submission_key"]))
    if record and (record.workflow_inputs or {}).get("submission_digest") != inputs.get("submission_digest"):
        raise HTTPException(409, "This confirmation was already used for a different plan")
    return record


def _remediation_delivery_policy(db, record):
    from .remediation_workflow import delivery_policy, validation_required
    return delivery_policy(record, validation_required=validation_required())


_REMEDIATION_CONFIRMATION_LOCK = threading.Lock()


@app.get("/services/{service_key}/remediations/plan")
def remediation_plan(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True)),
    finding_type: str | None = None, finding_id: int | None = None):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    return remediation_jobs.request_plan(db, service, auth.user.id, finding_type, finding_id)


@app.post("/services/{service_key}/remediations/start")
def start_remediation(service_key: str, csrf_token: str = Form(), remediation_mode: str = Form(),
    decisions: str = Form("{}"), plan_digest: str = Form(), source_execution_id: int = Form(),
    confirmed: str = Form("no"), submission_key: str = Form(""), excluded_charts: str = Form("[]"),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True)),
    finding_type: str | None = Form(None), finding_id: int | None = Form(None)):
    check_csrf(auth, csrf_token)
    # Direct internal callers use the same defaults as HTTP form parsing.
    finding_type = finding_type if isinstance(finding_type, str) and finding_type else None
    finding_id = finding_id if isinstance(finding_id, int) else None
    if finding_id is None:
        finding_type = None
    if confirmed != "yes":
        raise HTTPException(422, "Explicit confirmation of the remediation plan is required")
    try:
        submission_key = str(uuid.UUID(submission_key))
        choices = json.loads(decisions)
        exclusions = json.loads(excluded_charts) if isinstance(excluded_charts, str) else []
        if not isinstance(exclusions, list) or any(not isinstance(item, str) for item in exclusions):
            raise ValueError("Invalid exclusions")
        submission_digest = hashlib.sha256(json.dumps([source_execution_id, plan_digest, remediation_mode, choices, finding_type, finding_id, exclusions], sort_keys=True).encode()).hexdigest()
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(422, "Invalid confirmation key or remediation decisions") from None
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    replay_inputs = {"submission_key": submission_key, "submission_digest": submission_digest}
    replay = _confirmed_remediation(db, service.id, auth.user.id, replay_inputs)
    if replay:
        return RedirectResponse(f"/services/{service_key}/remediations/{replay.job_key}", status_code=303)
    execution, plan = remediation_jobs.confirmed_plan(db, service, source_execution_id,
        plan_digest, finding_type, finding_id)
    if sorted(exclusions) != sorted(plan.get("source_safety", {}).get("blocked_charts", [])):
        raise HTTPException(422, {"code": "source_review_required", "source_safety": plan.get("source_safety", {}),
            "message": "Explicitly confirm the listed chart exclusions for partial remediation, or repair and reassess source."})
    try:
        approved = resolve_decisions(plan, remediation_mode, choices, auth.user.id)
    except (ValueError, TypeError):
        raise HTTPException(422, "Invalid or incomplete remediation decisions") from None
    public_plan = approved
    inputs = {"remediation_mode": remediation_mode, "decisions": choices, "source_execution_id": source_execution_id,
              "planner_revision": plan["planner_revision"],
              "plan_digest": plan_digest, "workflow_version": 2, "excluded_charts": exclusions, **replay_inputs,
              "confirmed_by": auth.user.id, "confirmed_at": utcnow().isoformat(), "approved_plan": public_plan,
              "service": {"id": service.service_key, "version": public_plan["source_version"]}}
    with _REMEDIATION_CONFIRMATION_LOCK:
        record = _queue_remediation(db, auth, service, finding_type=finding_type, finding_id=finding_id,
                                   output_mode="bundle", workflow_inputs=inputs)
    return RedirectResponse(f"/services/{service_key}/remediations/{record.job_key}", status_code=303)


def _delivery_actor(db, record, actor_id, output_mode):
    actor = db.get(User, actor_id)
    permission = "artifact.publish" if output_mode == "oci" else "service.export"
    auth = AuthContext(user=actor, session=None) if actor and actor.enabled else None
    if not auth or not auth.has(permission, record.service_id) or not auth.has("service.export", record.service_id):
        raise HTTPException(403, "Permission to publish artifacts is required" if output_mode == "oci" else "Permission to export service artifacts is required")
    return auth


def _check_delivery_policy(db, record, output_mode):
    capabilities = (record.workflow_inputs or {}).get("artifact_capabilities")
    capability = "download" if output_mode == "bundle" else output_mode
    if isinstance(capabilities, dict) and capabilities.get(capability) is not True:
        raise HTTPException(409, "This delivery method is unavailable for the retained artifact type")
    policy = _remediation_delivery_policy(db, record)
    if not policy["resolved"]:
        raise HTTPException(409, policy.get("reason") or "Resolve candidate validation before choosing delivery")
    if output_mode == "oci" and not policy["publish_allowed"]:
        raise HTTPException(409, policy.get("reason") or "Candidate validation policy prevents OCI publication")


def _queue_delivery(db, record, actor_id, output_mode, destination_id="", verify_runtime=False, authorize_documentation=False):
    from .remediation_delivery import candidate_provenance
    auth = _delivery_actor(db, record, actor_id, output_mode)
    # Read policy only after serializing with validation/delivery state changes.
    from sqlalchemy import update
    db.execute(update(RemediationExecution).where(RemediationExecution.id == record.id)
               .values(delivery_status=RemediationExecution.delivery_status))
    db.refresh(record)
    if output_mode == "oci" and not authorize_documentation:
        raise HTTPException(422, "Authorize disclosure of release security documentation to the destination registry audience")
    if output_mode != "bundle":
        _portal_signing_material(db, auth, "push", record.service)
    _check_delivery_policy(db, record, output_mode)
    if output_mode != "bundle" and (record.validation_results or {}).get("status") == "BLOCKING":
        raise HTTPException(409, detail="Candidate has blocking static validation defects")
    if not record.artifact_path or not record.artifact_digest:
        raise HTTPException(409, "No retained candidate is available")
    if record.status in {"queued", "running"}:
        raise HTTPException(409, "Remediation is still running")
    if output_mode != "bundle" and record.remediation_status not in {"complete", "partial"}:
        raise HTTPException(409, "No validated remediation candidate is available for delivery")
    version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
    if output_mode != "bundle" and (not version or version.service_id != record.service_id):
        raise HTTPException(409, "Retained service version identity is unavailable")
    if db.scalar(select(DeliveryAttempt.id).where(DeliveryAttempt.remediation_id == record.id, DeliveryAttempt.status.in_(["queued", "running", "staged", "publishing"]))):
        raise HTTPException(409, "A delivery is already running")
    if output_mode == "oci":
        destination = service_oci.resolve_destination(db, record.service_id, destination_id,
            parse_json(get_global_configuration(db).get("oci_registries"), []))
        public = {key: destination.get(key) for key in ("id", "name", "endpoint", "namespace", "scope")}
    elif output_mode == "bundle":
        public = {"id": "download", "name": "Portable download", "scope": "download"}
    elif output_mode in {"standard-bundle", "offline-bundle"}:
        public = {"id": output_mode, "name": "Offline Bundle" if output_mode == "offline-bundle" else "Standard Bundle",
                  "scope": "download", "validation_type": output_mode}
    else:
        raise HTTPException(422, "Invalid delivery mode")
    attempt = DeliveryAttempt(remediation_id=record.id, actor_id=actor_id, destination=public,
        content_digest=record.artifact_digest, status="download_ready" if output_mode == "bundle" else "queued",
        result={"verification_requested": output_mode != "bundle", "delivery_mode": output_mode,
                "documentation_authorized": bool(authorize_documentation), "release_stage": "queued",
                "provenance": {**candidate_provenance(record),
                    "service": {"id": record.service.service_key, "version": version.version if version else record.original_revision}}})
    db.add(attempt); db.flush()
    record.delivery_status = attempt.status
    if output_mode == "bundle":
        attempt.completed_at = utcnow()
        attempt.result = {**attempt.result,
            "download_url": f"/services/{record.service.service_key}/remediations/{record.job_key}/candidate.zip"}
    _remediation_audit(db, record, "remediation.delivery_requested", attempt_id=attempt.id, actor_id=actor_id,
                       destination=public, provenance=attempt.result["provenance"])
    if output_mode != "bundle":
        remediation_jobs.enqueue_record(db, record, "remediation_deliver", attempt_id=attempt.id, requested_by_id=actor_id)
    else:
        db.commit()
    return attempt


def _run_bundle_delivery(db, record, attempt):
    """Validate final immutable delivery bytes before exposing their download."""
    from . import remediation_bundles, validator_client
    from .deployment_bundle import file_digest
    mode = attempt.destination["validation_type"]
    try:
        version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
        if not version or version.service_id != record.service_id:
            raise ValueError("Retained service version identity is unavailable")
        bundle_settings = get_global_configuration(db)
        # Classic repository URLs come only from saved, active repositories for this service.
        repository_urls = db.scalars(select(ServiceArtifact.source_reference).where(
            ServiceArtifact.service_id == record.service_id,
            ServiceArtifact.artifact_type == "helm_repository", ServiceArtifact.lifecycle_status == "active",
        )).all()
        from . import release_documentation
        auth = _delivery_actor(db, record, attempt.actor_id, mode)
        signing_material = _portal_signing_material(db, auth, "push", record.service)
        def documentation_builder(identities):
            attempt.result = {**(attempt.result or {}), "release_stage": "generating_documentation"}
            db.commit()
            files, receipt = release_documentation.prepare(db, record, auth, REMEDIATION_JOB_ROOT,
                identities, mode, signing_material)
            attempt.result = {**(attempt.result or {}), "documentation": receipt, "release_stage": "assembling_bundle"}
            db.commit()
            return files, receipt
        with remediation_bundles.configured_material(bundle_settings, [url for url in repository_urls if url]) as material:
            result, path = remediation_bundles.assemble(record, REMEDIATION_JOB_ROOT, attempt.id, mode, version.version,
                                                       configuration=material, documentation_builder=documentation_builder)
        attempt.artifact_path = path
        from .remediation_safety import assert_candidate_safe
        assert_candidate_safe(path)
        attempt.result = {**(attempt.result or {}), **result, "delivery_mode": mode, "verification_requested": True}
        request = {"schema_version": "cats.validation/v2", "request_id": uuid.uuid4().hex, "validation_type": mode,
                   "service": {"id": record.service.service_key, "version": version.version},
                   "artifact": {"reference": Path(path).name, "digest": result["materialized_digest"]},
                   "deployment": {"type": "helm", "namespace": "cats-validation"}, "validation_profile": "default"}
        # Persist the final representation before the independent runtime request.
        db.commit()
        configuration = validator_management.select_configuration(db, parse_json(get_global_configuration(db).get("validator_configuration"), {}), mode)
        try:
            verification = validator_client.validate(configuration, request, artifact_path=path)
            from .remediation_validation import validation_result
            validation_result(verification, request)
        except Exception as exc:
            verification = {"status": "COULD_NOT_VALIDATE", "reason": f"Independent validation unavailable ({type(exc).__name__})",
                            "diagnostic": capture_failure(exc, component="Validation", operation="validate delivery bundle",
                                resource={"service_id": record.service_id, "job_id": record.job_key, "attempt_id": attempt.id}),
                            "validation_type": mode, "service": request["service"], "artifact_digest": request["artifact"]["digest"]}
        if file_digest(path) != result["materialized_digest"]:
            verification = {"status": "FAILED", "reason": "Final artifact changed after validation", "artifact_digest": result["materialized_digest"],
                            "validation_type": mode, "service": request["service"]}
        matched = (verification.get("artifact_digest") == request["artifact"]["digest"] and verification.get("service") == request["service"]
                   and verification.get("validation_type") == mode)
        ready = verification.get("status") == "VERIFIED" and matched
        if mode == "offline-bundle":
            ready = ready and verification.get("offlineVerified") is True
        attempt.result = {**(attempt.result or {}), **result, "delivery_mode": mode, "verification_requested": True, "verification": verification,
                          "download_url": f"/services/{record.service.service_key}/remediations/{record.job_key}/deliveries/{attempt.id}/bundle.zip" if ready else None}
        attempt.status = record.delivery_status = "download_ready" if ready else "validation_failed"
        attempt.result = {**attempt.result, "release_stage": attempt.status}
        validation = dict(record.validation_results or {})
        validation["final_delivery_validations"] = [*(validation.get("final_delivery_validations") or []),
            {"attempt_id": attempt.id, "validation_type": mode, "artifact_digest": result["materialized_digest"],
             "source_execution_id": record.source_execution_id, "source_version_id": record.source_version_id,
             "validated_at": utcnow().isoformat(), "result": verification}]
        record.validation_results = validation
        _remediation_audit(db, record, "remediation.delivery_validated", attempt_id=attempt.id, validation_type=mode,
                           verification_status=verification.get("status"), materialized_digest=result["materialized_digest"], ready=ready)
    except Exception as exc:
        attempt.status = record.delivery_status = "failed"
        detail = redact(exc) if isinstance(exc, ValueError) else "Unexpected preparation error; review worker diagnostics."
        detail = re.sub(r"(https?://)[^/\s@]+@", r"\1[REDACTED]@", detail)
        detail = re.sub(r"(https?://[^\s?#]+)[?#][^\s]*", r"\1", detail)[:1000]
        message = f"Final bundle preparation failed ({type(exc).__name__}): {detail}"
        attempt.result = {**(attempt.result or {}), "error": message, "diagnostic": capture_failure(
            exc, component="Artifact delivery", operation="prepare final bundle",
            resource={"service_id": record.service_id, "job_id": record.job_key, "attempt_id": attempt.id},
            context={"failed_stage": (attempt.result or {}).get("release_stage", "preparation")})}
        if getattr(exc, "receipt", None):
            attempt.result = {**attempt.result, "documentation": exc.receipt}
        diagnostics = REMEDIATION_JOB_ROOT / record.job_key / f"delivery-{attempt.id}-diagnostics.json"
        try:
            diagnostics.parent.mkdir(parents=True, exist_ok=True)
            diagnostics.write_text(json.dumps({"attempt_id": attempt.id, "error": message, "diagnostic": attempt.result["diagnostic"]}, indent=2), encoding="utf-8")
        except OSError:
            # The durable delivery record still preserves the diagnosis if the disk is full.
            pass
        _remediation_audit(db, record, "remediation.delivery_failed", attempt_id=attempt.id, error=type(exc).__name__)
    attempt.completed_at = utcnow()
    db.commit()
    _cleanup_completed_remediations(db)


def _recover_release_deliveries():
    """Retain partial receipts and unblock explicit retry after an interrupted delivery."""
    from .delivery_execution import delivery_lock
    with SessionLocal() as db:
        ids = db.scalars(select(DeliveryAttempt.id).where(
            DeliveryAttempt.status.in_(["queued", "running", "staged", "publishing"]))).all()
    queued = []
    for attempt_id in ids:
        with delivery_lock(REMEDIATION_JOB_ROOT, attempt_id) as owned:
            if not owned:
                continue
            with SessionLocal() as db:
                attempt = db.get(DeliveryAttempt, attempt_id)
                if not attempt or attempt.status not in {"queued", "running", "staged", "publishing"}:
                    continue
                if attempt.status == "queued":
                    queued.append(attempt_id)
                    continue
                attempt.status = "failed"
                attempt.completed_at = utcnow()
                attempt.result = {**(attempt.result or {}), "interrupted": True,
                    "error": "Delivery was interrupted. Retained publication records are available; retry delivery to continue."}
                record = db.get(RemediationExecution, attempt.remediation_id)
                if record:
                    record.delivery_status = "failed"
                    _remediation_audit(db, record, "remediation.delivery_interrupted", attempt_id=attempt_id)
                db.commit()
    for attempt_id in queued:
        with SessionLocal() as db:
            attempt = db.get(DeliveryAttempt, attempt_id)
            remediation_jobs.enqueue_record(db, db.get(RemediationExecution, attempt.remediation_id),
                                            "remediation_deliver", attempt_id=attempt_id)


def _run_delivery_attempt(attempt_id):
    from .delivery_execution import delivery_lock
    with delivery_lock(REMEDIATION_JOB_ROOT, attempt_id) as owned:
        if owned:
            _execute_delivery_attempt(attempt_id)


def _execute_delivery_attempt(attempt_id):
    with SessionLocal() as db:
        from sqlalchemy import update
        # Only one worker may claim this attempt, including duplicate dispatches.
        claimed = db.execute(update(DeliveryAttempt).where(DeliveryAttempt.id == attempt_id,
            DeliveryAttempt.status == "queued").values(status="running"))
        if claimed.rowcount != 1:
            db.rollback()
            return
        attempt = db.get(DeliveryAttempt, attempt_id)
        record = db.get(RemediationExecution, attempt.remediation_id) if attempt else None
        if not record:
            return
        record.delivery_status = "running"; db.commit()
        try:
            mode = (attempt.result or {}).get("delivery_mode", "oci")
            auth = _delivery_actor(db, record, attempt.actor_id, mode)
            _check_delivery_policy(db, record, mode)
            retained_candidate(record, REMEDIATION_JOB_ROOT)
            if cleanup_remediation_artifacts(db, REMEDIATION_JOB_ROOT)["over_quota"]:
                raise ValueError("Retained release storage is full")
            version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
            if not version or version.service_id != record.service_id:
                raise ValueError("Retained service version identity is unavailable")
            provenance = (attempt.result or {}).get("provenance") or {}
            if (attempt.content_digest != record.artifact_digest or
                    provenance.get("service") != {"id": record.service.service_key, "version": version.version} or
                    any(provenance.get(key) != value for key, value in {
                        "remediation_id": record.id, "service_id": record.service_id,
                        "source_execution_id": record.source_execution_id,
                        "source_version_id": record.source_version_id,
                        "candidate_digest": record.artifact_digest}.items())):
                raise ValueError("Retained candidate provenance changed after delivery was requested")
        except Exception as exc:
            attempt.status = record.delivery_status = "failed"
            attempt.result = {**(attempt.result or {}), "error": "Delivery authorization, validation policy, or candidate provenance no longer permits this operation.",
                "diagnostic": capture_failure(exc, component="Artifact delivery", operation="authorize delivery",
                    resource={"service_id": record.service_id, "job_id": record.job_key, "attempt_id": attempt.id}, status=403)}
            attempt.completed_at = utcnow()
            _remediation_audit(db, record, "remediation.delivery_failed", attempt_id=attempt.id, error=type(exc).__name__)
            db.commit()
            return
        if attempt.destination.get("validation_type") in {"standard-bundle", "offline-bundle"}:
            _run_bundle_delivery(db, record, attempt)
            return
        try:
            destination = service_oci.resolve_destination(db, record.service_id, attempt.destination["id"],
                parse_json(get_global_configuration(db).get("oci_registries"), []))
            attempt.destination = {key: destination.get(key) for key in ("id", "name", "endpoint", "namespace", "scope")}
            if (attempt.result or {}).get("documentation_authorized") is not True:
                raise ValueError("Registry documentation disclosure has not been authorized")
            from . import release_documentation
            from .deployment_bundle import file_digest
            signing_config, signing_credentials = _portal_signing_material(db, auth, "push", record.service)
            def checkpoint(progress):
                remediation_jobs.check_worker()
                attempt.result = {**(attempt.result or {}), **progress}
                db.commit()
            checkpoint({"release_stage": "publishing_artifacts"})
            # A retry after documentation/validation failure reuses the complete
            # immutable representation, rather than repackaging Helm archives.
            previous = db.scalars(select(DeliveryAttempt).where(
                DeliveryAttempt.remediation_id == record.id, DeliveryAttempt.id < attempt.id,
                DeliveryAttempt.content_digest == record.artifact_digest,
                DeliveryAttempt.status.in_(["failed", "validation_failed"])).order_by(DeliveryAttempt.id.desc()).limit(50)).all()
            reuse = next((prior for prior in previous if prior.destination == attempt.destination
                and (prior.result or {}).get("artifacts_complete") and prior.artifact_path), None)
            if reuse:
                path = Path(reuse.artifact_path)
                expected = Path(REMEDIATION_JOB_ROOT).resolve() / record.job_key / f"delivery-{reuse.id}.zip"
                if (path.is_symlink() or any(parent.is_symlink() for parent in path.parents)
                        or path.resolve() != expected or file_digest(path) != reuse.result.get("materialized_digest")):
                    raise ValueError("Retained delivery integrity mismatch")
                result = {key: reuse.result[key] for key in ("artifact_identities", "materialized_digest", "values_files", "values_embedded", "signing_status") if key in reuse.result}
                # Signing policy changes require a fresh signing operation.
                if signing_config and (result.get("signing_status") != "verified" or
                        reuse.result.get("signing_fingerprint") != signing_config.get("signing_fingerprint")):
                    reuse = None
                else:
                    attempt.artifact_path = str(path)
                    checkpoint({"retry_of": reuse.id})
            if not reuse:
                result, attempt.artifact_path = deliver(record, destination, attempt.id, REMEDIATION_JOB_ROOT,
                    signing_material=(signing_config, signing_credentials), checkpoint=checkpoint)
            checkpoint({**result, "artifacts_complete": True, "signing_fingerprint": signing_config.get("signing_fingerprint")})
            if result.get("signing_status") == "failed":
                raise ValueError("Mandatory artifact signing failed")
            attempt.result = {**(attempt.result or {}), **result, "verification_requested": True, "delivery_mode": "oci"}
            attempt.status = "staged"; record.delivery_status = "staged"
            db.commit()
            # Registry upload is staging, not evidence of runtime validation.
            # Release exactly these immutable identities only after validation.
            from .remediation_verification import verify_delivery
            try:
                version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
                if not version or version.service_id != record.service_id:
                    raise ValueError("Retained service version identity is unavailable")
                verification = verify_delivery(record, {**result, "artifact_path": attempt.artifact_path,
                    "service": {"id": record.service.service_key, "version": version.version}},
                    validator_management.select_configuration(db, parse_json(get_global_configuration(db).get("validator_configuration"), {}), 'oci'), REMEDIATION_JOB_ROOT)
            except Exception as exc:
                verification = {"status": "verification_unavailable", "detail": "Sandbox verification unavailable",
                    "diagnostic": capture_failure(exc, component="Validation", operation="verify OCI delivery",
                        resource={"service_id": record.service_id, "job_id": record.job_key, "attempt_id": attempt.id})}
            attempt.result = {**(attempt.result or {}), **result, "verification_requested": True, "delivery_mode": "oci", "validation_type": "oci", "verification": verification}
            if verification["status"] == "verified":
                checkpoint({"release_stage": "generating_documentation"})
                files, receipt = release_documentation.prepare(db, record, auth, REMEDIATION_JOB_ROOT,
                    result["artifact_identities"], "oci", (signing_config, signing_credentials))
                checkpoint({"documentation": receipt, "release_stage": "publishing_documentation"})
                release_documentation.publish(files, receipt, destination,
                    lambda document: checkpoint({"documentation": document}))
            attempt.status = record.delivery_status = "published" if verification["status"] == "verified" else "validation_failed"
            checkpoint({"release_stage": attempt.status})
            _remediation_audit(db, record, "remediation.verification_completed", attempt_id=attempt.id,
                verification_status=verification["status"], artifact_digest=verification.get("artifact_digest"))
            validation = dict(record.validation_results or {})
            validation["final_delivery_validations"] = [*(validation.get("final_delivery_validations") or []),
                {"attempt_id": attempt.id, "validation_type": "oci", "source_version_id": record.source_version_id,
                 "source_execution_id": record.source_execution_id, "validated_at": utcnow().isoformat(),
                 "artifact_digest": result.get("materialized_digest"), "verification": attempt.result.get("verification")}]
            validation["artifact_identities"] = [*(validation.get("artifact_identities") or []),
                *[{**identity, "signature_status": identity.get("signature_status", "not_requested"), "verification": attempt.result.get("verification") or {"status": "not_verified"}}
                  for identity in result.get("artifact_identities", [])]]
            record.validation_results = validation
            _remediation_audit(db, record, "remediation.delivery_published" if attempt.status == "published" else "remediation.delivery_validation_failed", attempt_id=attempt.id, destination=attempt.destination,
                content_digest=attempt.content_digest, materialized_digest=result.get("materialized_digest"))
        except Exception as exc:
            attempt.status = "failed"; record.delivery_status = "failed"
            attempt.result = {**(attempt.result or {}), "error": f"Delivery failed during {(attempt.result or {}).get('release_stage', 'preparation')} ({type(exc).__name__}); check destination access, signing, trust, and retained evidence.",
                "diagnostic": capture_failure(exc, component="Artifact delivery", operation="publish OCI delivery",
                    resource={"service_id": record.service_id, "job_id": record.job_key, "attempt_id": attempt.id},
                    context={"failed_stage": (attempt.result or {}).get("release_stage", "preparation")})}
            if getattr(exc, "receipt", None):
                attempt.result = {**attempt.result, "documentation": exc.receipt}
            _remediation_audit(db, record, "remediation.delivery_failed", attempt_id=attempt.id, error=type(exc).__name__)
        attempt.completed_at = utcnow(); db.commit()
        _cleanup_completed_remediations(db)


@app.post("/services/{service_key}/remediations/{job_key}/delivery")
def redeliver_remediation(service_key: str, job_key: str, csrf_token: str = Form(), output_mode: str = Form(),
    destination_id: str = Form(""), verify_runtime: str = Form("no"), authorize_documentation: str = Form("no"), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    check_csrf(auth, csrf_token)
    record = db.scalar(select(RemediationExecution).join(Service).where(RemediationExecution.job_key == job_key,
        Service.service_key == service_key))
    if not record:
        raise HTTPException(404)
    permission = "artifact.publish" if output_mode == "oci" else "service.export"
    if not auth.has(permission, record.service_id):
        raise HTTPException(403, "Permission to publish artifacts is required" if output_mode == "oci" else "Permission to export service artifacts is required")
    _queue_delivery(db, record, auth.user.id, output_mode, destination_id, verify_runtime == "yes", authorize_documentation == "yes")
    target = "candidate.zip" if output_mode == "bundle" else ""
    return RedirectResponse(f"/services/{service_key}/remediations/{job_key}" + (f"/{target}" if target else ""), status_code=303)


@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/documentation.zip.sig")
@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/release-manifest.sig")
@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/release-public-key.pem")
@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/VERIFY.txt")
@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/documentation.zip")
@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/release-manifest.json")
def release_documentation_download(request: Request, service_key: str, job_key: str, attempt_id: int,
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    from .release_documentation import retained_files
    record = db.scalar(select(RemediationExecution).join(Service).where(
        RemediationExecution.job_key == job_key, Service.service_key == service_key))
    attempt = db.get(DeliveryAttempt, attempt_id)
    if not record or not attempt or attempt.remediation_id != record.id:
        raise HTTPException(404)
    try:
        files = retained_files(record, REMEDIATION_JOB_ROOT, (attempt.result or {}).get("documentation") or {})
    except (ValueError, OSError, KeyError):
        raise HTTPException(409, "Release documentation integrity check failed or evidence unavailable") from None
    name = request.url.path.rsplit("/", 1)[-1]
    if name not in files:
        raise HTTPException(404, "This release does not contain the requested signature file")
    media = "application/zip" if name.endswith(".zip") else "application/json" if name.endswith(".json") else "text/plain"
    return FileResponse(files[name], filename=name, media_type=media)


@app.get("/services/{service_key}/remediations/{job_key}/deliveries/{attempt_id}/bundle.zip")
def remediation_delivery_bundle(service_key: str, job_key: str, attempt_id: int, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    from .deployment_bundle import file_digest
    record = db.scalar(select(RemediationExecution).join(Service).where(RemediationExecution.job_key == job_key, Service.service_key == service_key))
    attempt = db.get(DeliveryAttempt, attempt_id)
    if not record or not attempt or attempt.remediation_id != record.id or attempt.status != "download_ready" or not attempt.artifact_path:
        raise HTTPException(404, "Validated final delivery is not available")
    root = Path(REMEDIATION_JOB_ROOT).resolve()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", record.job_key or ""):
        raise HTTPException(409, "Final delivery ownership check failed")
    expected = root / record.job_key / f"delivery-{attempt.id}.zip"
    path = Path(attempt.artifact_path)
    result = attempt.result or {}
    evidence = result.get("verification") or {}
    digest = result.get("materialized_digest")
    version = db.get(ServiceVersion, record.source_version_id) if record.source_version_id else None
    mode = attempt.destination.get("validation_type")
    if (path.is_symlink() or any(parent.is_symlink() for parent in path.parents) or not path.is_file() or path.resolve() != expected.resolve()
            or expected.resolve().parent.parent != root or not isinstance(digest, str)
            or evidence.get("status") != "VERIFIED" or evidence.get("artifact_digest") != digest
            or attempt.content_digest != record.artifact_digest
            or not version or version.service_id != record.service_id
            or evidence.get("service") != {"id": record.service.service_key, "version": version.version}
            or evidence.get("validation_type") != mode
            or (mode == "offline-bundle" and evidence.get("offlineVerified") is not True)
            or not secrets.compare_digest(file_digest(path), digest)):
        raise HTTPException(409, "Final delivery integrity check failed")
    from .remediation_safety import assert_candidate_safe
    try:
        assert_candidate_safe(path)
    except ValueError:
        raise HTTPException(409, "Final delivery source requires secret review") from None
    return FileResponse(path, media_type="application/zip", filename=f"cats-{service_key}-{job_key}-{attempt.destination.get('validation_type', 'delivery')}.zip")


@app.post("/services/{service_key}/remediate")
def remediate_service(service_key: str, csrf_token: str = Form(), output_mode: str = Form("publish"), db: Session = Depends(get_db),
                      auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    check_csrf(auth, csrf_token)
    if not remediation_enabled(db):
        raise HTTPException(403, detail="Remediation is disabled by the administrator")
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    raise HTTPException(422, detail="Open Remediate to review and explicitly confirm a plan before starting")


@app.post("/services/{service_key}/policy-findings/{finding_id}/remediate")
def remediate_policy_finding(service_key: str, finding_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
                              auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    check_csrf(auth, csrf_token)
    if not remediation_enabled(db):
        raise HTTPException(403, detail="Remediation is disabled by the administrator")
    finding = db.scalar(select(PolicyFinding).where(PolicyFinding.id == finding_id).options(selectinload(PolicyFinding.service)))
    if not finding or finding.service.service_key != service_key:
        raise HTTPException(404)
    raise HTTPException(422, detail="Open Remediate on this finding to review and explicitly confirm its plan")


@app.post("/services/{service_key}/findings/{finding_id}/remediate")
def remediate_vulnerability_finding(service_key: str, finding_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
                                     auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    check_csrf(auth, csrf_token)
    if not remediation_enabled(db):
        raise HTTPException(403, detail="Remediation is disabled by the administrator")
    finding = db.scalar(select(Finding).where(Finding.id == finding_id).options(selectinload(Finding.service)))
    if not finding or finding.service.service_key != service_key:
        raise HTTPException(404)
    raise HTTPException(422, detail="Open Remediate on this finding to review and explicitly confirm its plan")


@app.get("/services/{service_key}/remediations/{job_key}", response_class=HTMLResponse)
def remediation_report(service_key: str, job_key: str, request: Request, db: Session = Depends(get_db),
                       auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    record = db.scalar(select(RemediationExecution).where(RemediationExecution.job_key == job_key).options(selectinload(RemediationExecution.service)))
    if not record or record.service.service_key != service_key:
        raise HTTPException(404)
    record.delivery_attempts = db.scalars(select(DeliveryAttempt).where(
        DeliveryAttempt.remediation_id == record.id).order_by(DeliveryAttempt.id.desc())).all()
    from .status_contracts import remediation_status
    # Baseline for the lightweight status poll: the client refetches this
    # detail only when the status revision moves past the one rendered here.
    light = remediation_status(db, service_key, job_key, DeliveryAttempt)
    return templates.TemplateResponse(request, "remediation_report.html", page_context(auth, job=record, service=record.service,
        remediation_enabled=remediation_enabled(db), oci_destinations=_remediation_destinations(db, record.service_id),
        remediation_signing_required=signing.public_metadata(get_global_configuration(db))["enabled"],
        status_revision=light["revision"] if light else None))


@app.post("/services/{service_key}/remediations/{job_key}/retry")
def retry_remediation(service_key: str, job_key: str, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True))):
    check_csrf(auth, csrf_token)
    prior = db.scalar(select(RemediationExecution).join(Service).where(
        RemediationExecution.job_key == job_key, Service.service_key == service_key).options(selectinload(RemediationExecution.service)))
    if not prior:
        raise HTTPException(404)
    if prior.status in {"queued", "running"}:
        raise HTTPException(409, detail="The remediation job is still active")
    inputs = deepcopy(prior.workflow_inputs or {})
    if inputs.get("workflow_version") != 2 or not all(inputs.get(key) for key in (
            "confirmed_by", "confirmed_at", "approved_plan", "plan_digest", "source_execution_id")):
        raise HTTPException(422, detail="Open Remediate to review and confirm a new plan before retrying this older job")
    if inputs.get("planner_revision") != remediation_jobs.PLAN_REVISION:
        raise HTTPException(409, detail=remediation_jobs.PLAN_REVIEW_REQUIRED)
    for key in ("submission_key", "submission_digest", "validation_skipped", "artifact_capabilities",
                "requested_delivery", "destination_id", "verify_runtime"):
        inputs.pop(key, None)
    record = _queue_remediation(db, auth, prior.service, prior.finding_type, prior.finding_id,
                                "bundle", retry_of_id=prior.id, workflow_inputs=inputs)
    return RedirectResponse(f"/services/{service_key}/remediations/{record.job_key}", status_code=303)


@app.get("/services/{service_key}/remediations/{job_key}/candidate.zip")
def remediation_candidate(service_key: str, job_key: str, db: Session = Depends(get_db),
                          auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    record = db.scalar(select(RemediationExecution).join(Service).where(
        RemediationExecution.job_key == job_key, Service.service_key == service_key))
    if not record or not record.artifact_path:
        raise HTTPException(404, detail="Remediation candidate is not available")
    try:
        path = retained_candidate(record, REMEDIATION_JOB_ROOT)
    except ValueError as error:
        if str(error) == "Retained candidate integrity mismatch":
            detail = "The retained candidate does not match its saved checksum. Download is blocked; create a new candidate using Retry as new job."
        else:
            detail = "The retained candidate file is missing or is outside this job's storage location. Check candidate storage availability, or create a new candidate using Retry as new job."
        raise HTTPException(409, detail=detail) from None
    return FileResponse(path, media_type="application/zip", filename=f"cats-{service_key}-{job_key}.zip")


@app.get("/api/v1/services/{service_key}/remediations/{job_key}")
def remediation_job_status(service_key: str, job_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    record = db.scalar(select(RemediationExecution).join(Service).where(
        RemediationExecution.job_key == job_key, Service.service_key == service_key))
    if not record:
        raise HTTPException(404)
    return {"job_key": record.job_key, "status": record.status, "phase": record.phase,
            "revision_number": record.revision_number, "source_execution_id": record.source_execution_id,
            "source_version_id": record.source_version_id, "artifact_digest": record.artifact_digest,
            "remediation_status": record.remediation_status, "delivery_status": record.delivery_status,
            "verification_status": record.verification_status, "signing_status": record.signing_status,
            "output_mode": record.output_mode, "retry_of_id": record.retry_of_id, "stages": record.stages or {},
            "started_at": record.started_at, "completed_at": record.completed_at,
            "images": [{"original": row.get("original"), "remediated": row.get("candidate"),
                        "patch_status": row.get("patch_status"), "signature_status": row.get("signature_status")}
                       for row in record.patched_images or []],
            "validation": record.validation_results or {},
            "delivery_attempts": [attempt_dto(row) for row in db.scalars(select(DeliveryAttempt).where(
                DeliveryAttempt.remediation_id == record.id).order_by(DeliveryAttempt.id))],
            "download_url": f"/services/{service_key}/remediations/{job_key}/candidate.zip" if record.artifact_path else None}


@app.get("/api/v1/services/{service_key}/remediations/{job_key}/status")
def remediation_job_light_status(service_key: str, job_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    """Polling contract: scalar lifecycle state and a detail revision only."""
    from .status_contracts import remediation_status
    result = remediation_status(db, service_key, job_key, DeliveryAttempt)
    if result is None:
        raise HTTPException(404)
    return JSONResponse(jsonable_encoder(result), headers={"Cache-Control": "no-store"})


@app.get("/api/v1/services/{service_key}/dependencies/{execution_id}/components/{position}")
def dependency_component_detail(service_key: str, execution_id: int, position: int, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    """One component's vulnerability and risk detail, loaded when its row is opened."""
    from .dependency_queries import component_detail
    from .frontend_service_operations import dependency_row
    owned = db.scalar(select(Execution.id).join(Service).where(Service.service_key == service_key, Execution.id == execution_id))
    if owned is None:
        raise HTTPException(404)
    detail = component_detail(db, execution_id, position)
    if detail is None:
        raise HTTPException(404)
    return JSONResponse(jsonable_encoder(dependency_row(detail)), headers={"Cache-Control": "no-store"})


@app.get("/api/v1/services/{service_key}/remediation-preview")
def service_remediation_preview(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    """Deferred Remediations-tab plan preview (display-only counts).

    Computed from the newest retained evidence on demand and content-keyed
    cached; the tab itself renders without waiting for it.
    """
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if service is None:
        raise HTTPException(404)
    if not auth.has("remediation.execute", service.id):
        raise HTTPException(403)
    return JSONResponse(jsonable_encoder(remediation_jobs.request_plan(db, service, auth.user.id, preview=True)),
                        headers={"Cache-Control": "no-store"})


@app.get("/api/v1/services/{service_key}/deployment-validations/{run_key}/status")
def deployment_validation_light_status(service_key: str, run_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    """Polling contract: RUNNING / outcome / cleanup without execution evidence."""
    from .status_contracts import validation_status
    result = validation_status(db, service_key, run_key, VALIDATION_TERMINAL_STATUSES)
    if result is None:
        raise HTTPException(404)
    return JSONResponse(jsonable_encoder(result), headers={"Cache-Control": "no-store"})


@app.get("/api/v1/services/{service_key}/dependencies/status")
def dependency_projection_status(service_key: str, request: Request, execution_id: int,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    """In-place preparation status for the Dependencies workspace.

    Same lifecycle semantics as the Dependencies page GET: a pending build
    that could not be scheduled earlier (projection slots full) is scheduled
    again after the response, so polling here preserves recovery.
    """
    from .dependency_queries import request_current_projection, schedule_projection
    from .status_contracts import revision
    execution = db.scalar(select(Execution).options(defer(Execution.raw_payload)).join(Service).where(
        Service.service_key == service_key, Execution.id == execution_id))
    if execution is None:
        raise HTTPException(404)
    state = request_current_projection(db, execution, risk_metadata,
                                       retry=request.query_params.get("retry") == "true")
    body = {"kind": "dependency_projection", "execution_id": execution.id, "status": state["status"],
            "ready": state["status"] == "ready", "terminal": state["status"] in {"ready", "failed"},
            "error": state["error"], "revision": revision(state["status"], state["error"], state["build_token"])}
    response = JSONResponse(body, headers={"Cache-Control": "no-store"})
    if state["status"] == "pending":
        from starlette.background import BackgroundTask
        response.background = BackgroundTask(schedule_projection, db.get_bind(), execution.id,
                                              state["build_token"], risk_metadata)
    return response


@app.post("/services/{service_key}/deployment-validations")
def rerun_deployment_validation(
    request: Request, service_key: str, artifact_id: int | None = Form(default=None), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("remediation.execute", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.executions)))
    if not service:
        raise HTTPException(404)
    if not deployment_validation_enabled():
        raise HTTPException(409, detail="Deployment Validation is disabled by configuration")
    execution = latest_eligible_helm_execution(service.executions)
    artifact_type = "ORIGINAL"
    artifact_reference = execution.execution_key if execution else None
    artifact_revision_id = None
    source_files_override = None
    if artifact_id is not None:
        artifact = db.scalar(select(ServiceArtifact).where(ServiceArtifact.id == artifact_id, ServiceArtifact.service_id == service.id).options(selectinload(ServiceArtifact.revisions)))
        if not artifact or artifact.artifact_type not in {"helm", "helm_chart"}:
            raise HTTPException(404, detail="A concrete Helm chart artifact was not found")
        revision = max(artifact.revisions, key=lambda item: item.revision_number, default=None)
        if not revision:
            raise HTTPException(409, detail="Select and materialize a concrete chart version before Deployment Validation")
        _chart_identity(dict(revision.files or {}))
        artifact_type = "WORKING"
        artifact_reference = f"artifact:{artifact.id}:r{revision.revision_number}"
        artifact_revision_id = revision.id
        source_files_override = dict(revision.files or {})
    elif not execution:
        raise HTTPException(409, detail="No Helm scan with retained source files is available for Deployment Validation")
    run, schedule = _new_validation_run(db, service, execution, requested_by_id=auth.user.id,
                                        artifact_type=artifact_type, artifact_reference=artifact_reference,
                                        artifact_revision_id=artifact_revision_id,
                                        source_files_override=source_files_override)
    db.commit()
    if schedule:
        _submit_validation_run(run.id)
    if "application/json" in request.headers.get("accept", "").lower():
        return JSONResponse(jsonable_encoder({"run": deployment_validation_view(run), "run_id": run.run_key,
                             "url": f"/services/{service_key}?validation=true&validation_run={urllib.parse.quote(run.run_key)}"}))
    return RedirectResponse(f"/services/{service_key}?validation=true&validation_run={urllib.parse.quote(run.run_key)}", status_code=303)


@app.get("/api/v1/services/{service_key}/deployment-validations")
def deployment_validation_history(
    service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True)),
):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    runs = db.scalars(select(DeploymentValidationRun).where(
        DeploymentValidationRun.service_id == service.id,
    ).options(selectinload(DeploymentValidationRun.execution)).order_by(DeploymentValidationRun.created_at.desc()).limit(100)).all()
    return {"service_id": service.service_key, "latest_run_id": runs[0].run_key if runs else None,
            "runs": [deployment_validation_view(item) for item in runs]}


@app.get("/api/v1/services/{service_key}/deployment-validations/{run_key}")
def deployment_validation_result(
    service_key: str, run_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True)),
):
    run = db.scalar(select(DeploymentValidationRun).join(Service).where(
        Service.service_key == service_key, DeploymentValidationRun.run_key == run_key,
    ).options(selectinload(DeploymentValidationRun.execution)))
    if not run:
        raise HTTPException(404)
    return deployment_validation_view(run)


@app.get("/api/v1/services/{service_key}/architecture-evidence")
def architecture_evidence_result(
    service_key: str, view_version: str = "", summary: bool = False, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True)),
):
    """Architecture verification state, graph and active validation for polling.

    Selection uses execution summary metadata; at most one retained payload is
    read, and only when the content-keyed graph cache misses.  ``summary=true``
    returns graph summary counts without nodes, relationships or layouts.
    """
    from .evidence_reads import architecture_execution as select_architecture_execution
    from .evidence_reads import execution_metadata, execution_payload, latest_working_revision_id, version_execution_ids
    from .validation_queries import applicable_run, latest_run, runtime_identity
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    execution_ids = None
    if view_version:
        try:
            execution_ids = version_execution_ids(db, service, view_version)
        except ValueError as exc:
            raise HTTPException(404, detail=str(exc)) from exc
    execution = select_architecture_execution(execution_metadata(db, service.id, execution_ids=execution_ids))
    from .evidence_reads import architecture_metadata
    meta = architecture_metadata(db, execution)
    # A selected release is immutable evidence, including when its label is
    # currently deployed. Never attach today's mutable working revision.
    working_revision_id = None if view_version else latest_working_revision_id(db, service.id)
    subject = dict(execution_id=execution.id if execution and not working_revision_id else None,
                   artifact_revision_id=working_revision_id)
    run = applicable_run(db, service.id, execution_ids=execution_ids, **subject)
    state = architecture_verification(
        applicable=bool(meta.get("applicable")), declared_count=int(meta.get("declared_resources") or 0),
        compose_declared_count=int(meta.get("compose_services") or 0),
        runs=[run] if run else [], **subject)
    runtime = deployment_validation_view(state.get("run"))
    newest = deployment_validation_view(latest_run(db, service.id, execution_ids=execution_ids))
    if execution:
        graph = build_architecture_graph(lambda: execution_payload(db, execution.id), runtime_evidence=runtime,
            layouts=not summary,
            # No digest (bulk-edited evidence) means no content identity: never cache.
            cache_key=("execution", execution.id, execution.payload_digest, runtime_identity(state.get("run")))
            if execution.payload_digest else None)
    else:
        graph = build_architecture_graph({}, runtime_evidence=runtime, layouts=not summary)
    if summary:
        graph = {"summary": graph.get("summary", {})}
    return jsonable_encoder({
        "architecture": architecture_summary_json(state),
        "graph": graph,
        "active_validation": newest if newest and not newest.get("terminal") else None,
    })


@app.get("/cybersecurity", response_class=HTMLResponse)
def cybersecurity_dashboard(request: Request, q: str = "", status: str = "all", attention: str = "all",
    severity: str = "all", component: str = "", cve: str = "", since: str = "", page: int = 1, page_size: int = 50,
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    if auth.accessible_service_ids("service.view") == set():
        raise HTTPException(403, detail="Permission denied")
    from .dashboard_portfolio import portfolio
    # Posture rows come from the Service Posture read model, so the page
    # carries the portfolio directly instead of a data-URL waterfall.
    data = portfolio(db, auth, q=q, status=status, attention=attention, severity=severity,
                     component=component, cve=cve, since=since, page=page, page_size=page_size)
    return templates.TemplateResponse(request, "cybersecurity.html", page_context(auth, cyber_portfolio=data))


@app.get("/api/dashboard/cybersecurity")
def cybersecurity_portfolio_data(request: Request, q: str = "", status: str = "all", attention: str = "all",
    severity: str = "all", component: str = "", cve: str = "", since: str = "", page: int = 1,
    page_size: int = 50, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    from .dashboard_portfolio import portfolio
    started = time.perf_counter()
    data = portfolio(db, auth, q=q, status=status, attention=attention, severity=severity,
                     component=component, cve=cve, since=since, page=page, page_size=page_size)
    data["timings"] = {"portfolio_ms": round((time.perf_counter() - started) * 1000, 2)}
    request.state.snapshot_timings = data["timings"]
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, archived: bool = False, lifecycle: str = "active", q: str = "", sort: str = "name",
              page: int = 1, page_size: int = 50, status: str = "all", attention: str = "all",
              severity: str = "all", component: str = "", cve: str = "", since: str = "", db: Session = Depends(get_db), auth: AuthContext | None = Depends(optional_user)):
    if not auth:
        return templates.TemplateResponse(request, "home.html", {
            "current_user": None, "csrf_token": "", "can": lambda _permission: False,
            "themes": THEMES, "pending_request_count": 0, "pending_poam_count": 0,
        })
    # Rows are served from the Service Posture read model, so the page carries
    # them directly: one request, no envelope -> data-URL waterfall.
    return templates.TemplateResponse(request, "dashboard.html", _services_dashboard_context(
        request, db, auth, archived=archived, lifecycle=lifecycle, q=q, sort=sort, page=page, page_size=page_size,
        status=status, attention=attention, severity=severity, component=component, cve=cve, since=since))


def _services_dashboard_context(request: Request, db: Session, auth: AuthContext, *, archived: bool, lifecycle: str,
                                q: str, sort: str, page: int, page_size: int, status: str = "all", attention: str = "all",
                                severity: str = "all", component: str = "", cve: str = "", since: str = "") -> dict:
    """Services page context from the Service Posture read model."""
    request_started = time.perf_counter()
    stage_timings = {}
    now = utcnow()
    stage_started = time.perf_counter()
    configuration = get_configuration(db)
    stage_timings["configuration_ms"] = round((time.perf_counter() - stage_started) * 1000, 2)
    now_display = configured_time(now, include_time=True, configuration=configuration)
    stage_started = time.perf_counter()
    services, configurations = _overview_services_and_configurations(db, auth, configuration, projected=True)
    views, poam_counts, posture_meta = posture.services_rows(db, services, configurations, configuration, now)
    stage_timings["overview_aggregation_ms"] = round((time.perf_counter() - stage_started) * 1000, 2)
    stage_started = time.perf_counter()
    if archived:
        lifecycle = "archived"
    if lifecycle not in {"active", "staged", "archived"}:
        raise HTTPException(422, detail="Unknown service lifecycle")
    by_id = {view["service"].id: view for view in views}
    missing_ids = [service.id for service in services if service.id not in by_id]
    archived_ids = _archived_service_ids(db, missing_ids)
    archived_ids.update(sid for sid, view in by_id.items() if view.get("archive"))
    lifecycle_counts = {"active": 0, "staged": 0, "archived": 0}
    selected_services = []
    for service in services:
        state = "archived" if service.id in archived_ids else service.lifecycle_status or "active"
        if state in lifecycle_counts:
            lifecycle_counts[state] += 1
        if state == lifecycle:
            selected_services.append(service)
    visible_all = [by_id[service.id] for service in selected_services if service.id in by_id]
    from .dashboard_portfolio import portfolio
    # Lifecycle selection has already used the archive projection, including legacy records.
    matrix = portfolio(db, auth, q=q, status=status, attention=attention, severity=severity,
                       component=component, cve=cve, since=since, page=page, page_size=page_size,
                       lifecycle=None, source=(selected_services, configurations, configuration, now),
                       pending_ids=set(missing_ids))
    pagination = matrix["pagination"]
    page, page_size, total_count, total_pages = (pagination[key] for key in ("page", "page_size", "total", "pages"))
    views_by_key = {view["service"].service_key: view for view in visible_all}
    views = [views_by_key[key] for row in matrix["rows"] if (key := row["service"]["service_key"]) in views_by_key]
    dashboard_params = [("lifecycle", lifecycle), ("q", q), ("status", status), ("attention", attention),
                        ("severity", severity), ("component", component), ("cve", cve), ("since", since), ("page_size", page_size)]
    pagination_base = "/?" + urllib.parse.urlencode([(key, value) for key, value in dashboard_params if value not in (None, "")])
    visible_poam = [poam_counts[view["service"].id] for view in visible_all]
    has_totals = bool(visible_all) or not selected_services
    stage_timings["filter_sort_ms"] = round((time.perf_counter() - stage_started) * 1000, 2)
    stage_started = time.perf_counter()
    stage_groups = manageable_groups(db, auth) if auth.has("user.manage") else []
    stage_timings["authorization_groups_ms"] = round((time.perf_counter() - stage_started) * 1000, 2)
    stage_started = time.perf_counter()
    context = page_context(auth,
        views=views, rows=matrix["rows"], q=q, status=status, attention=attention, severity=severity,
        component=component, cve=cve, since=since, now=now, now_display=now_display,
        compliant_count=sum(v["compliant"] for v in visible_all) if has_totals else None,
        noncompliant_count=sum(not v["compliant"] for v in visible_all) if has_totals else None,
        showing_archived=lifecycle == "archived", lifecycle=lifecycle, lifecycle_counts=lifecycle_counts,
        query=q, sort=sort, page=page, page_size=page_size, total_count=total_count, total_pages=total_pages,
        pagination_base=pagination_base,
        overdue_days=int(configuration["overdue_days"]),
        poam_active_count=sum(item["active"] for item in visible_poam) if has_totals else None,
        poam_pending_count=sum(item["pending"] for item in visible_poam) if has_totals else None,
        poam_overdue_count=sum(item["overdue"] for item in visible_poam) if has_totals else None,
        stage_groups=stage_groups if lifecycle == "active" else [],
        setup_pending=configuration.get("initial_setup") in INITIAL_SETUP_STEPS and may_run_setup(auth),
        posture_refreshing=posture_meta["refreshing"] or matrix["posture_refreshing"],
        posture_preparing=matrix["posture_preparing"], posture_assessed=len(visible_all),
    )
    stage_timings["page_context_ms"] = round((time.perf_counter() - stage_started) * 1000, 2)
    stage_timings["route_ms"] = round((time.perf_counter() - request_started) * 1000, 2)
    stage_timings["posture"] = posture_meta
    request.state.snapshot_timings = stage_timings
    return context


@app.get("/api/dashboard/services")
def dashboard_services_data(request: Request, archived: bool = False, lifecycle: str = "active", q: str = "", sort: str = "name",
                            page: int = 1, page_size: int = 50, status: str = "all", attention: str = "all",
                            severity: str = "all", component: str = "", cve: str = "", since: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    context = _services_dashboard_context(request, db, auth, archived=archived, lifecycle=lifecycle, q=q, sort=sort,
                                          page=page, page_size=page_size, status=status, attention=attention,
                                          severity=severity, component=component, cve=cve, since=since)
    from .frontend import page_data
    return JSONResponse(page_data(request, "dashboard.html", context)["data"], headers={"Cache-Control": "no-store"})


@app.get("/api/dashboard/cybersecurity/metrics/{metric_key}")
def cybersecurity_metric_details(metric_key: str, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    from .dashboard_metric_details import metric_details
    return JSONResponse(metric_details(db, auth, metric_key), headers={"Cache-Control": "no-store"})


@app.get("/api/dashboard/cybersecurity/services/{service_key}/history")
def cybersecurity_service_history(service_key: str, request: Request, db: Session = Depends(get_db),
                                  auth: AuthContext = Depends(require_user)):
    started = time.perf_counter()
    allowed = auth.accessible_service_ids("service.view")
    query = select(Service).where(Service.service_key == service_key)
    if allowed is not None:
        query = query.where(Service.id.in_(allowed))
    service = db.scalar(query)
    if service is None:
        raise HTTPException(404, detail="Service not found")
    from .security_dashboard import bounded_service_history
    result = bounded_service_history(db, service)
    request.state.snapshot_timings = {"history_ms": round((time.perf_counter() - started) * 1000, 2)}
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@app.get("/exports/services.xlsx")
@queued_export("services")
def export_services(db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    now = utcnow()
    configuration = get_configuration(db)
    allowed = auth.accessible_service_ids("service.export")
    if allowed == set():
        raise HTTPException(403, detail="Permission denied")
    # Keep the exact Python name ordering without retaining every service graph.
    service_query = select(Service.id, Service.name)
    if allowed is not None:
        service_query = service_query.where(Service.id.in_(allowed))
    service_ids = [row.id for row in sorted(db.execute(service_query), key=lambda row: row.name.lower())]
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Service Snapshot"
    sheet.append([
        "Service ID", "Service", "Version", "Owner", "POC", "Groups", "Lifecycle", "Compliance",
        "Evidence", "Active Findings", "Overdue Findings", "Active Exceptions",
        "Resolved", "Oldest Active (Days)", "Last Execution",
    ])
    # Each batch owns a separate identity map, so completed evidence graphs
    # cannot accumulate in the request session while the workbook grows.
    for offset in range(0, len(service_ids), 50):
        batch_ids = service_ids[offset:offset + 50]
        with Session(bind=db.connection()) as export_db:
            services = export_db.scalars(select(Service).where(Service.id.in_(batch_ids)).options(
                selectinload(Service.findings).selectinload(Finding.exceptions),
                selectinload(Service.findings).selectinload(Finding.observations),
                selectinload(Service.policy_findings).selectinload(PolicyFinding.exceptions),
                selectinload(Service.executions).defer(Execution.raw_payload), selectinload(Service.archive_events),
                selectinload(Service.groups), selectinload(Service.current_version),
                selectinload(Service.poam_entries),
            )).all()
            configurations = configurations_for_services(export_db, services, configuration)
            services_by_id = {service.id: service for service in services}
            for service_id in batch_ids:
                view = service_view(services_by_id[service_id], now, configurations[service_id])
                sheet.append([
                    view["service"].service_key, view["service"].name, view["version"],
                    view["service"].owner, view["service"].poc, ", ".join(group.name for group in view["service"].groups), "Archived" if view["archive"] else "Active",
                    "Compliant" if view["compliant"] else "Non-Compliant",
                    view["evidence_state"], len(view["active"]) + len(view["policy_findings"]),
                    len(view["noncompliant"]) + len(view["policy_noncompliant"]),
                    len(view["excepted"]) + len(view["policy_excepted"]),
                    len(view["resolved"]) + len(view["policy_resolved"]), view["oldest_age"],
                    excel_datetime(view["last_execution"]),
                ])
        del services, services_by_id, view
    for cell in sheet["M"][1:]:
        cell.number_format = "yyyy-mm-dd hh:mm"
    format_sheet(sheet)
    return workbook_response(workbook, f"cats-service-posture-{now:%Y%m%d}.xlsx")


def _finding_search_text(finding: Finding) -> str:
    """Build a bounded, user-facing search surface for a vulnerability."""
    values = [finding.cve, finding.severity]
    for observation in sorted((finding.observations or []), key=lambda item: item.id, reverse=True)[:20]:
        values.extend((observation.image, observation.package, observation.installed_version, observation.fixed_version))
    return " ".join(str(value)[:500] for value in values if value).casefold()


def _policy_finding_search_text(finding: PolicyFinding) -> str:
    return " ".join(str(value) for value in (
        finding.finding, finding.severity, finding.scanner, finding.framework,
        finding.target, finding.namespace, finding.title, finding.description,
    ) if value).casefold()[:5000]


def _filter_service_finding_groups(groups: dict[str, list], *, query: str = "", severities: list[str] | None = None, resource: str = "") -> dict[str, list]:
    """Filter already-authorized service findings before sorting/pagination."""
    needle = query.strip().casefold()
    severity_set = {value.strip().casefold() for value in (severities or []) if value.strip()}
    resource_needle = resource.strip().casefold()

    def keep(item: Any) -> bool:
        if isinstance(item, Finding) or hasattr(item, "cve"):
            text_value = _finding_search_text(item)
            severity_value = str(item.severity or "").casefold()
        elif isinstance(item, PolicyFinding) or hasattr(item, "finding"):
            text_value = _policy_finding_search_text(item)
            severity_value = str(item.severity or "").casefold()
        elif isinstance(item, dict):
            text_value = " ".join(str(value)[:500] for value in (item.get("item"), item.get("reason"), item.get("type"), item.get("evidence_image"), item.get("target"), item.get("namespace"), *(item.get("images") or [])) if value).casefold()
            severity_value = str(item.get("severity") or "").casefold()
        else:
            return False
        return (not needle or needle in text_value) and (not severity_set or severity_value in severity_set) and (not resource_needle or resource_needle in text_value)

    return {key: [item for item in values if keep(item)] for key, values in groups.items()}


def _artifact_file_path(value: str) -> str:
    normalized = str(value or "").replace("\\", "/").strip()
    path = PurePosixPath(normalized)
    if not normalized or "\x00" in normalized or re.match(r"^[A-Za-z]:", normalized) or path.is_absolute() or ".." in path.parts or len(normalized) > 500:
        raise HTTPException(422, detail="Artifact file path is unsafe")
    return "/".join(part for part in path.parts if part not in {"", "."})


def _artifact_text(value: str, *, max_bytes: int = 2 * 1024 * 1024) -> str:
    text_value = str(value or "")
    encoded = text_value.encode("utf-8")
    if len(encoded) > max_bytes or b"\x00" in encoded:
        raise HTTPException(422, detail="Artifact files must be bounded UTF-8 text")
    return text_value


def _artifact_revision(files: dict[str, str], *, artifact_id: int, number: int, label: str, user_id: int | None,
                       source_metadata: dict | None = None) -> ServiceArtifactRevision:
    safe_files = {_artifact_file_path(name): _artifact_text(content) for name, content in files.items()}
    max_source_bytes = int(os.getenv("CATS_ARTIFACT_SOURCE_MAX_BYTES", str(100 * 1024 * 1024)))
    if sum(len(k.encode()) + len(v.encode()) for k, v in safe_files.items()) > max_source_bytes:
        raise HTTPException(422, detail="Artifact source exceeds the configured size limit")
    checksum = hashlib.sha256(json.dumps(safe_files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return ServiceArtifactRevision(artifact_id=artifact_id, revision_number=number, revision_label=label,
                                   files=safe_files, checksum=checksum, immutable=True, created_by_id=user_id,
                                   source_metadata=source_metadata or {})


@app.get('/api/v1/services/{service_key}/findings/simplified/{group_id}/members')
def simplified_members(service_key: str, group_id: str, page: int = 1, page_size: int = 50,
        finding_state: str = 'active', finding_type: str = 'all', q: str = '', resource: str = '',
        severity: list[str] = Query(default=[]), db: Session = Depends(get_db),
        auth: AuthContext = Depends(require_permission('service.view', scoped=True))):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    if not auth.has('service.view', service.id):
        raise HTTPException(403)
    if page_size not in {50, 100, 250}:
        raise HTTPException(422, detail='Page size must be 50, 100, or 250')
    configuration = configuration_for_service(db, service)
    if '_replica_execution_id' in configuration:
        latest = configuration['_replica_execution_id']
    else:
        latest = db.scalar(select(Execution.id).where(Execution.service_id == service.id)
            .order_by(Execution.scanned_at.desc(), Execution.id.desc()).limit(1))
    from .simplified_queries import member_page
    from .replica_findings import evidence_time
    try:
        return member_page(db, service, SimpleNamespace(id=latest) if latest else None, evidence_time(configuration, utcnow()),
            configuration, group_id, page=page, page_size=page_size,
            state=finding_state, finding_type=finding_type, query=q, resource=resource,
            severities=[part.strip() for value in severity for part in value.split(',') if part.strip()])
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc


@app.get("/services/{service_key}", response_class=HTMLResponse)
def service_detail(
    service_key: str,
    request: Request,
    version: str = "",
    finding_state: str = "active",
    finding_type: str = "all",
    q: str = "",
    severity: list[str] = Query(default=[]),
    resource: str = "",
    page: int = 1,
    page_size: int = 50,
    overview: bool = False,
    simplified: bool = False,
    poam: bool = False,
    remediations: bool = False,
    tab: str = "poams",
    activity: bool = False,
    architecture: bool = False,
    artifacts: bool = False,
    dependencies: bool = False,
    dependency_execution: int | None = None,
    dependency_type: str = "",
    dependency_image: str = "",
    dependency_license: str = "",
    dependency_filter: str = "all",
    dependency_epss: float | None = None,
    validation: bool = False,
    validation_run: str | None = None,
    validation_page: int = 1,
    findings: bool = False,
    findings_view: str = "",
    layout_width: int | None = None,
    status_filter: str = "all",
    sort_by: str = "newest",
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.view", scoped=True)),
):
    if findings and not findings_view:
        findings_view = "simplified"
    if findings_view in {"raw", "simplified"}:
        simplified = findings_view == "simplified"
        overview = False
    narrow_findings = not any((overview, poam, remediations, activity, architecture, artifacts, dependencies, validation))
    # Activity rows have their own scoped query and never need evidence history.
    activity_only = activity and not any((poam, remediations, architecture, artifacts, dependencies, validation))
    dependencies_only = dependencies and not any((poam, remediations, activity, architecture, artifacts, validation))
    artifacts_only = artifacts and not any((poam, remediations, activity, architecture, dependencies, validation))
    remediations_only = remediations and not any((poam, activity, architecture, artifacts, dependencies, validation))
    poam_only = poam and not any((remediations, activity, architecture, artifacts, dependencies, validation))
    architecture_only = architecture and not any((poam, remediations, activity, artifacts, dependencies, validation))
    validation_only = validation and not any((poam, remediations, activity, architecture, artifacts, dependencies))
    overview_only = overview and finding_state != "warnings" and not any((poam, remediations, activity, architecture, artifacts, dependencies, validation))
    service_query = select(Service).where(Service.service_key == service_key)
    if not narrow_findings and not activity_only and not dependencies_only and not artifacts_only and not remediations_only and not poam_only and not overview_only and not architecture_only and not validation_only:
        service_query = service_query.options(
            selectinload(Service.findings).selectinload(Finding.exceptions),
            selectinload(Service.policy_findings).selectinload(PolicyFinding.exceptions),
            selectinload(Service.findings).selectinload(Finding.observations),
            selectinload(Service.executions),
            selectinload(Service.archive_events),
            selectinload(Service.groups),
            selectinload(Service.images),
        )
    header = None
    if narrow_findings and (simplified or findings_view == "raw"):
        from .service_tab_queries import findings_header
        header = findings_header(db, service_query)
        service = header.Service if header is not None else None
    else:
        service = db.scalar(service_query)
    if not service:
        raise HTTPException(404)
    now = utcnow()
    if version:
        return RedirectResponse(f"/services/{service_key}/history?version={urllib.parse.quote(version, safe='')}&tab=overview", status_code=303)
    # Canonical Findings selector; legacy ``overview=false`` and
    # ``simplified=true`` links remain valid for bookmarks and deep links.
    if findings and not findings_view:
        findings_view = "simplified"
    if findings_view == "simplified":
        simplified = True
        overview = False
    elif findings_view == "raw":
        simplified = False
        overview = False
    configuration = (configuration_for_service(db, service, header) if header is not None
                     else configuration_for_service(db, service))
    from .replica_findings import evidence_time
    now = evidence_time(configuration, now)
    if narrow_findings and simplified:
        if page_size not in {50, 100, 250}:
            raise HTTPException(422, detail="Page size must be 50, 100, or 250")
        from .service_tab_queries import prepare_service_tab_view
        from .simplified_queries import group_page
        from .exchange_routes import history_version_choices
        view, service, _ = prepare_service_tab_view(db, service, now, configuration, service_view,
                                                   header_only=True, header=header)
        latest_execution = max(view_executions(service.executions, configuration),
            key=lambda item: (aware(item.scanned_at), item.id), default=None)
        severity = [part.strip() for value in severity for part in value.split(',') if part.strip()]
        try:
            simplified_findings, pagination, severity_options = group_page(
                db, service, latest_execution, now, configuration, page=page, page_size=page_size,
                state=finding_state, finding_type=finding_type, severities=severity, query=q, resource=resource)
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        archive_pending = header.archive_pending
        params = [("overview", "false"), ("finding_state", finding_state),
                  ("finding_type", finding_type), ("page_size", page_size)]
        if findings or findings_view:
            params.insert(1, ("findings_view", "simplified"))
        params.append(("simplified", "true"))
        if q.strip(): params.append(('q', q.strip()))
        if resource.strip(): params.append(('resource', resource.strip()))
        params.extend(('severity', value) for value in severity)
        pagination_base = f"/services/{urllib.parse.quote(service_key, safe='')}?{urllib.parse.urlencode(params)}"
        selector = 'findings_view=simplified&' if findings or findings_view else ''
        clear_filters_url = f"/services/{urllib.parse.quote(service_key, safe='')}?overview=false&{selector}finding_state={urllib.parse.quote(finding_state)}&finding_type={urllib.parse.quote(finding_type)}&page_size={page_size}"
        return templates.TemplateResponse(request, "service_simplified.html", page_context(auth,
            _date_configuration=configuration, view=view, _findings_header=header,
            finding_state=finding_state,
            history_versions=history_version_choices(db, service), simplified_findings=simplified_findings,
            now=now, finding_type=finding_type, archive_pending=archive_pending,
            groups=db.scalars(select(Group).order_by(Group.name)).all(), query=q, resource=resource,
            severity=severity, severity_options=severity_options, pagination_base=pagination_base,
            clear_filters_url=clear_filters_url, selected_findings_view="simplified",
            page_size=page_size, **pagination))
    if narrow_findings and findings_view == "raw" and finding_state in {"noncompliant", "overdue", "warnings"}:
        # Non-Compliant and Warnings are ordered, filtered and paged in SQL; only
        # the displayed rows are projected (see raw_states for the exact rules).
        if finding_type not in {"all", "vulnerability", "configuration", "evidence", "watchlist"}:
            raise HTTPException(422, detail="Unknown finding type")
        if page_size not in {50, 100, 250}:
            raise HTTPException(422, detail="Page size must be 50, 100, or 250")
        from . import raw_states
        from .evidence_reads import execution_payload
        from .exchange_routes import history_version_choices
        from .findings_query import load_page_support
        from .service_tab_queries import prepare_service_tab_view
        from .validation_queries import latest_run
        severity = [part.strip() for value in severity for part in value.split(",") if part.strip()]
        view, service, current_scan = prepare_service_tab_view(db, service, now, configuration, service_view,
                                                              header_only=True, header=header)
        latest_execution = max(view_executions(service.executions, configuration), key=lambda item: (aware(item.scanned_at), item.id), default=None)
        if finding_state == "warnings":
            other_items = [item for item in view["warning_items"] if item.get("type") not in {"CVE", "Exception"}]
            if current_scan:
                other_items.extend({
                    "type": "Dependency Watchlist", "item": match.component_name,
                    "reason": f"Watched component {match.component_name} {match.component_version} in {match.image}",
                    "due": None, "href": f"/services/{service.service_key}/watchlist/{match.id}",
                } for match in db.scalars(select(DependencyWatchlistMatch).where(
                    DependencyWatchlistMatch.execution_id == current_scan.id).order_by(DependencyWatchlistMatch.id)))
            newest_run = latest_run(db, service.id)
            if newest_run and newest_run.status in {"FAILED", "ERROR", "COULD_NOT_VALIDATE", "PARTIALLY_VERIFIED"}:
                other_items.append({"type": "Kind Validation", "item": newest_run.status,
                    "reason": newest_run.reason or newest_run.reason_category or "Deployment validation needs review",
                    "due": None, "href": f"/services/{service.service_key}?validation=true&validation_run={newest_run.run_key}"})
            result = raw_states.warning_page(db, service.id, configuration, now, service.service_key, other_items,
                                             finding_type=finding_type, page=page, page_size=page_size)
        else:
            # The retained payload is read only when missing evidence is itself non-compliant.
            evidence = raw_states.evidence_rows(view, execution_payload(db, current_scan.id)
                                                if current_scan and view.get("evidence_noncompliant") else {}, current_scan)
            # These states never write during a GET: stored rows only when current.
            from .finding_classification import is_current
            classified = is_current(db, service.id, configuration, now, latest_execution.id if latest_execution else None)
            result = raw_states.noncompliant_page(db, service.id, configuration, now, evidence,
                finding_type=finding_type, query=q, resource=resource, severities=severity, page=page, page_size=page_size,
                classified=classified)
        from .finding_classification import is_current
        severity_options = raw_states.severity_options(db, service.id, configuration, now, classified=is_current(
            db, service.id, configuration, now, latest_execution.id if latest_execution else None))
        archive_pending = header.archive_pending
        pagination_params = [("overview", "false"), ("findings_view", "raw"),
            ("finding_state", finding_state), ("finding_type", finding_type), ("page_size", page_size)]
        if q.strip(): pagination_params.append(("q", q.strip()))
        if resource.strip(): pagination_params.append(("resource", resource.strip()))
        pagination_params.extend(("severity", value) for value in severity)
        pagination_base = f"/services/{urllib.parse.quote(service_key, safe='')}?{urllib.parse.urlencode(pagination_params, doseq=True)}"
        clear_filters_url = f"/services/{urllib.parse.quote(service_key, safe='')}?overview=false&findings_view=raw&finding_state={urllib.parse.quote(finding_state)}&finding_type={urllib.parse.quote(finding_type)}&page_size={page_size}"
        noncompliance_items, warning_items, affected_images = [], [], {}
        if finding_state == "warnings":
            warning_items = result["items"]
        else:
            noncompliance_items = result["items"]
            affected_images = load_page_support(db, service.id, result["findings"], latest_execution)
            for item in noncompliance_items:
                if item["type"] == "CVE":
                    item["images"] = affected_images.get(item["finding_id"], [])
                else:
                    item["images"] = [item["evidence_image"]] if item.get("evidence_image") else []
        return templates.TemplateResponse(request, "service.html", page_context(auth,
            _date_configuration=configuration, remediation_enabled=remediation_enabled(db), _findings_header=header,
            view=view, history_versions=history_version_choices(db, service), findings=[], affected_images=affected_images,
            policy_findings=[], noncompliance_items=noncompliance_items, warning_items=warning_items, now=now,
            active_exception=active_exception, finding_state=finding_state,
            groups=db.scalars(select(Group).order_by(Group.name)).all(),
            overdue_days=view["overdue_days"], saved=request.query_params.get("saved") == "1",
            archive_pending=archive_pending, page=result["page"], page_size=page_size,
            total_items=result["total_items"], total_pages=result["total_pages"], finding_type=finding_type,
            remediation_classes={}, query=q, resource=resource, severity=severity, severity_options=severity_options,
            pagination_base=pagination_base, clear_filters_url=clear_filters_url, selected_findings_view="raw"))
    if narrow_findings and findings_view == "raw" and finding_state in {"active", "resolved", "exceptions", "vex_excluded"}:
        if finding_type not in {"all", "vulnerability", "configuration", "evidence", "watchlist"}:
            raise HTTPException(422, detail="Unknown finding type")
        if page_size not in {50, 100, 250}:
            raise HTTPException(422, detail="Page size must be 50, 100, or 250")
        from .service_read_model import prepare_raw_page
        from .exchange_routes import history_version_choices
        severity = [part.strip() for value in severity for part in value.split(",") if part.strip()]
        def raw_summary(session, item, instant, settings):
            return service_overview_rows_aggregated(session, auth, instant, settings,
                services=[item], configurations={item.id: settings})[0][0]
        current_exception = select(ExceptionRecord.id).where(
            ExceptionRecord.finding_id == Finding.id, ExceptionRecord.revoked_at.is_(None),
            ExceptionRecord.starts_at <= now, ExceptionRecord.expires_at > now).exists()
        eligible, _, needs_observations = _risk_finding_expressions(db, {service.id: configuration}, now, current_exception)
        severity_query = select(Finding.severity).where(Finding.service_id == service.id,
            or_(Finding.active.is_(False), ~current_exception, eligible))
        if needs_observations:
            latest_observation = select(FindingObservation.finding_id,
                func.max(FindingObservation.id).label("latest_id")).join(Finding, Finding.id == FindingObservation.finding_id).where(
                Finding.service_id == service.id).group_by(FindingObservation.finding_id).subquery()
            severity_query = severity_query.outerjoin(latest_observation,
                latest_observation.c.finding_id == Finding.id).outerjoin(FindingObservation,
                FindingObservation.id == latest_observation.c.latest_id)
        policy_severity_query = None
        if finding_state == "exceptions":
            # The Exceptions state historically offered the severities of every
            # listed group: raw-visible findings, and policy findings that are
            # resolved, excepted or not yet non-compliant.
            policy_exception = select(PolicyExceptionRecord.id).where(
                PolicyExceptionRecord.policy_finding_id == PolicyFinding.id, PolicyExceptionRecord.revoked_at.is_(None),
                PolicyExceptionRecord.starts_at <= now, PolicyExceptionRecord.expires_at > now).exists()
            policy_severity_query = select(PolicyFinding.severity).where(PolicyFinding.service_id == service.id, or_(
                PolicyFinding.active.is_(False), policy_exception,
                ~_hardening_overdue_expression({service.id: configuration}, now)))
        view, service, latest_execution, result, affected_images, severity_options = prepare_raw_page(
            db, service, now, configuration, service_view, raw_summary,
            state=finding_state, finding_type=finding_type, severities=severity,
            query=q, resource=resource, page=page, page_size=page_size, severity_query=severity_query,
            policy_severity_query=policy_severity_query, header=header)
        archive_pending = header.archive_pending
        pagination_params = [("overview", "false"), ("findings_view", "raw"),
            ("finding_state", finding_state), ("finding_type", finding_type), ("page_size", page_size)]
        if q.strip(): pagination_params.append(("q", q.strip()))
        if resource.strip(): pagination_params.append(("resource", resource.strip()))
        pagination_params.extend(("severity", value) for value in severity)
        pagination_base = f"/services/{urllib.parse.quote(service_key, safe='')}?{urllib.parse.urlencode(pagination_params, doseq=True)}"
        clear_filters_url = f"/services/{urllib.parse.quote(service_key, safe='')}?overview=false&findings_view=raw&finding_state={urllib.parse.quote(finding_state)}&finding_type={urllib.parse.quote(finding_type)}&page_size={page_size}"
        from .evidence_reads import execution_payload
        # Untracked copy, read only when configuration rows need remediation classes.
        latest_payload = execution_payload(db, latest_execution.id) if result["policy_findings"] and latest_execution else {}
        return templates.TemplateResponse(request, "service.html", page_context(auth,
            _date_configuration=configuration, remediation_enabled=remediation_enabled(db), _findings_header=header,
            view=view, history_versions=history_version_choices(db, service),
            findings=result["findings"], policy_findings=result["policy_findings"],
            affected_images=affected_images, noncompliance_items=[], now=now,
            active_exception=active_exception, finding_state=finding_state,
            groups=db.scalars(select(Group).order_by(Group.name)).all(),
            overdue_days=view["overdue_days"], saved=request.query_params.get("saved") == "1",
            archive_pending=archive_pending, page=result["page"], page_size=page_size,
            total_items=result["total_items"], total_pages=result["total_pages"],
            finding_type=finding_type,
            remediation_classes={item.id: classify_policy_finding(item, latest_payload) for item in result["policy_findings"]},
            query=q, resource=resource, severity=severity, severity_options=severity_options,
            pagination_base=pagination_base, clear_filters_url=clear_filters_url, selected_findings_view="raw"))
    if activity_only or dependencies_only or artifacts_only or remediations_only or poam_only or overview_only or architecture_only or validation_only:
        from .service_tab_queries import prepare_service_tab_view
        view, service, latest_scan = prepare_service_tab_view(db, service, now, configuration, service_view,
                                                           include_global_latest=not (dependencies_only or artifacts_only),
                                                           header_only=architecture_only or validation_only or activity_only or poam_only or dependencies_only or artifacts_only or remediations_only or overview_only)
    elif narrow_findings:
        from .findings_query import prepare_findings_view
        view, service, latest_scan = prepare_findings_view(db, service, now, configuration, service_view)
    else:
        view = service_view(service, now, configuration)
    latest_scan = max((item for item in view_executions(service.executions, configuration) if
                       '_replica_execution_id' in configuration or service.current_version_id is None
                       or item.service_version_id == service.current_version_id),
                      key=lambda item: (aware(item.scanned_at), item.id), default=None)
    if latest_scan and not (dependencies_only or artifacts_only or remediations_only or activity_only or architecture_only or validation_only or poam_only):
        matches = db.scalars(select(DependencyWatchlistMatch).where(
            DependencyWatchlistMatch.execution_id == latest_scan.id).order_by(DependencyWatchlistMatch.id)).all()
        view["warning_items"].extend({
            "type": "Dependency Watchlist", "item": match.component_name,
            "reason": f"Watched component {match.component_name} {match.component_version} in {match.image}",
            "due": None, "href": f"/services/{service.service_key}/watchlist/{match.id}",
        } for match in matches)
    archive_pending = bool(db.scalar(select(WorkflowRequest.id).where(
        WorkflowRequest.request_type == "archive",
        WorkflowRequest.service_id == service.id,
        WorkflowRequest.status == "pending",
    )))
    if artifacts_only:
        from .artifact_tab_queries import latest_validation_warning
    if overview_only or architecture_only or validation_only or activity_only or poam_only or dependencies_only or remediations_only:
        # Header warnings and polling need only the newest run; architecture and
        # history read their own targeted rows below.
        from .validation_queries import latest_run
        newest_run = latest_run(db, service.id)
        validation_records = [newest_run] if newest_run else []
    else:
        validation_records = latest_validation_warning(db, service.id) if artifacts_only else db.scalars(select(DeploymentValidationRun).where(
            DeploymentValidationRun.service_id == service.id,
        ).options(selectinload(DeploymentValidationRun.execution)).order_by(DeploymentValidationRun.created_at.desc()).limit(100 if not narrow_findings else 1)).all()
    latest_validation = deployment_validation_view(validation_records[0]) if validation_records and not artifacts_only else None
    if validation_records and validation_records[0].status in {"FAILED", "ERROR", "COULD_NOT_VALIDATE", "PARTIALLY_VERIFIED"}:
        failed_run = validation_records[0]
        view["warning_items"].append({"type": "Kind Validation", "item": failed_run.status,
            "reason": failed_run.reason or failed_run.reason_category or "Deployment validation needs review",
            "due": None, "href": f"/services/{service.service_key}?validation=true&validation_run={failed_run.run_key}"})
    if overview_only:
        if finding_state not in {"active", "noncompliant", "overdue", "exceptions", "resolved", "vex_excluded"}:
            raise HTTPException(400, detail="Unknown finding state")
        if finding_type not in {"all", "vulnerability", "configuration", "evidence", "watchlist"}:
            raise HTTPException(422, detail="Unknown finding type")
        if page_size not in {50, 100, 250}:
            raise HTTPException(422, detail="Page size must be 50, 100, or 250")
        # Overview loads only what it renders: scalar execution metadata, one
        # untracked evidence payload, targeted validation runs, SQL counts and
        # a cached architecture summary (no layouts, no history hydration).
        from .evidence_reads import (architecture_execution as select_architecture_execution, execution_metadata,
                                     execution_payload, latest_working_revision_id)
        from .service_counts import overview_finding_counts
        from .validation_queries import applicable_run, runtime_identity
        execution_rows = view_executions(execution_metadata(db, service.id), configuration)
        latest_execution = execution_rows[0] if execution_rows else None
        from .evidence_reads import normalized_overview
        # Reads only the rendered subset of the scan; normalization is content-keyed.
        latest_payload, overview_data = normalized_overview(db, latest_execution)
        if latest_execution:
            latest_execution.raw_payload = latest_payload
        removable_keys = _current_removable_evidence_keys(latest_payload, latest_execution.complete) if latest_execution else set()
        for row in overview_data["missing_evidence"]:
            row["removable"] = _missing_evidence_key(row) in removable_keys
        architecture_execution = select_architecture_execution(execution_rows)
        from .evidence_reads import architecture_metadata
        architecture_meta = architecture_metadata(db, architecture_execution)
        architecture_revision_id = latest_working_revision_id(db, service.id)
        architecture_subject = dict(
            execution_id=architecture_execution.id if architecture_execution and not architecture_revision_id else None,
            artifact_revision_id=architecture_revision_id)
        architecture_run = applicable_run(db, service.id, **architecture_subject)
        architecture_verification_state = architecture_verification(
            applicable=bool(architecture_meta.get("applicable")),
            declared_count=int(architecture_meta.get("declared_resources") or 0),
            compose_declared_count=int(architecture_meta.get("compose_services") or 0),
            runs=[architecture_run] if architecture_run else [], **architecture_subject)
        architecture_runtime = deployment_validation_view(architecture_verification_state.get("run"))
        if architecture_execution:
            architecture_graph = build_architecture_graph(
                lambda: execution_payload(db, architecture_execution.id),
                runtime_evidence=architecture_runtime, layouts=False,
                cache_key=("execution", architecture_execution.id, architecture_execution.payload_digest,
                           runtime_identity(architecture_verification_state.get("run")))
                if architecture_execution.payload_digest else None)
        else:
            architecture_graph = build_architecture_graph({}, runtime_evidence=architecture_runtime, layouts=False)
        finding_counts = overview_finding_counts(db, service.id, configuration, now, view)
        service_images = db.scalars(select(ServiceImage).where(ServiceImage.service_id == service.id)).all()
        from .exchange_routes import history_version_choices
        return templates.TemplateResponse(request, "service_overview.html", page_context(auth,
            view=view, history_versions=history_version_choices(db, service), overview_data=overview_data, latest_execution=latest_execution,
            finding_counts=finding_counts,
            service_pull_access={'service_id': service.id, 'public': service_pull_is_public(db, service.id)},
            scan_schedule=service_scan_schedule.schedule_view(db, service, configuration["display_timezone"]),
            architecture_polling=bool(latest_validation and not latest_validation.get("terminal")),
            artifact_provenance=provenance_for_execution(db, latest_execution.id) if latest_execution else [],
            deployment_validation=architecture_runtime or latest_validation,
            architecture_verification=architecture_verification_state, architecture_graph=architecture_graph,
            service_images=service_images,
            can_patch_images=patch_campaigns.can_patch(auth, service),
            image_patch_history=image_patch_history(db, service.id, service_images),
            now=now, finding_type=finding_type, archive_pending=archive_pending,
            groups=db.scalars(select(Group).order_by(Group.name)).all(),
        ))
    if validation:
        validation_history = None
        if validation_only:
            from .evidence_reads import execution_metadata, original_helm_execution
            from .validation_queries import history_page, run_by_key
            selected_record = (run_by_key(db, service.id, validation_run) if validation_run
                               else (validation_records[0] if validation_records else None))
            history_rows, validation_history = history_page(db, service.id, validation_page)
            history_views = [dict(vars(item)) for item in history_rows]
            eligible_execution = original_helm_execution(view_executions(execution_metadata(db, service.id), configuration))
        else:
            selected_record = next((item for item in validation_records if item.run_key == validation_run), None) if validation_run else (validation_records[0] if validation_records else None)
            history_views = [deployment_validation_view(item) for item in validation_records]
            eligible_execution = latest_eligible_helm_execution(view_executions(service.executions, configuration))
        if validation_run and not selected_record:
            raise HTTPException(404, detail="Deployment Validation run not found")
        validation_unavailable_reason = None
        if not deployment_validation_enabled():
            validation_unavailable_reason = "Deployment Validation is disabled by configuration."
        elif not eligible_execution:
            validation_unavailable_reason = "No Helm scan with retained source files is available to validate."
        return templates.TemplateResponse(request, "service_validation.html", page_context(auth,
            view=view, service=service, validation=deployment_validation_view(selected_record),
            validation_runs=history_views, validation_history=validation_history,
            can_validate=auth.has("remediation.execute", service.id) and not validation_unavailable_reason,
            validation_unavailable_reason=validation_unavailable_reason,
            archive_pending=archive_pending, now=now,
        ))
    if dependencies:
        from .dependency_queries import request_current_projection, pending_dependency_page, schedule_projection, dependency_page, dependency_version
        from .exchange_routes import history_version_choices
        if dependencies_only:
            from .service_tab_queries import prepare_dependency_evidence
            latest, dependency_executions = prepare_dependency_evidence(db, service, dependency_execution, latest_scan)
        else:
            dependency_executions = service.executions
            latest = (next((item for item in service.executions if item.id == dependency_execution), None)
                      if dependency_execution is not None else latest_scan)
        if dependency_execution is not None and latest is None:
            raise HTTPException(404, detail="Dependency evidence not found for this service")
        projection_state = request_current_projection(db, latest, risk_metadata,
            retry=request.query_params.get("dependency_retry") == "true") if latest else None
        dependency_result = (pending_dependency_page(projection_state)
            if projection_state and projection_state["status"] != "ready" else
            dependency_page(db, latest.id if latest else -1,
                q=q, component_type=dependency_type, image=dependency_image, license=dependency_license,
                filter=dependency_filter, epss=dependency_epss, page=page, page_size=page_size))
        size = max(10, min(page_size, 100))
        query_args = {"dependencies": "true", "q": q, "dependency_type": dependency_type,
                      "dependency_image": dependency_image, "dependency_license": dependency_license,
                      "dependency_filter": dependency_filter,
                      "page_size": size}
        if dependency_execution is not None:
            query_args["dependency_execution"] = dependency_execution
        if dependency_epss is not None:
            query_args["dependency_epss"] = dependency_epss
        page_url = f"/services/{service.service_key}?{urllib.parse.urlencode(query_args)}&page="
        response = templates.TemplateResponse(request, "service_dependencies.html", page_context(auth,
            view={**view, "version": dependency_version(db, latest)} if latest else view,
            service=service, **dependency_result, dependency_page_url=page_url,
            dependency_query={"q": q, "type": dependency_type, "image": dependency_image,
                              "license": dependency_license,
                              "filter": dependency_filter, "epss": dependency_epss},
            dependency_executions=sorted(dependency_executions, key=lambda item: (aware(item.scanned_at), item.id), reverse=True),
            dependency_selected_execution=latest,
            history_versions=history_version_choices(db, service),
            archive_pending=archive_pending, now=now,
        ))
        if projection_state and projection_state["status"] == "pending":
            from starlette.background import BackgroundTask
            response.background = BackgroundTask(schedule_projection, db.get_bind(), latest.id,
                projection_state["build_token"], risk_metadata)
        return response
    if architecture and architecture_only:
        # Selection from summary metadata; the payload is read only when the
        # content-keyed graph (or a new layout width) is not cached.
        from .evidence_reads import architecture_execution as select_architecture_execution
        from .evidence_reads import execution_metadata, execution_payload, latest_working_revision_id
        from .validation_queries import applicable_run, runtime_identity
        latest_execution = select_architecture_execution(view_executions(execution_metadata(db, service.id), configuration))
        from .evidence_reads import architecture_metadata
        meta = architecture_metadata(db, latest_execution)
        architecture_state = (
            "NO_SOURCE" if not latest_execution else
            "ANALYSIS_INCOMPLETE" if latest_execution.complete is False and not meta.get("compose_services") else
            "NO_RELATIONSHIPS" if not meta.get("has_resources") else
            "READY"
        )
        working_revision_id = latest_working_revision_id(db, service.id)
        subject = dict(execution_id=latest_execution.id if latest_execution and not working_revision_id else None,
                       artifact_revision_id=working_revision_id)
        architecture_run = applicable_run(db, service.id, **subject)
        architecture_verification_state = architecture_verification(
            applicable=bool(meta.get("applicable")), declared_count=int(meta.get("declared_resources") or 0),
            compose_declared_count=int(meta.get("compose_services") or 0),
            runs=[architecture_run] if architecture_run else [], **subject)
        runtime_view = deployment_validation_view(architecture_verification_state.get("run"))
        def architecture_payload():
            payload = execution_payload(db, latest_execution.id) if latest_execution else {}
            if latest_execution:
                payload["complete"] = latest_execution.complete
            return payload
        graph_key = (("execution", latest_execution.id, latest_execution.payload_digest, latest_execution.complete,
                      runtime_identity(architecture_verification_state.get("run")))
                     if latest_execution and latest_execution.payload_digest else None)
        if layout_width is not None:
            if not 240 <= layout_width <= 10000:
                raise HTTPException(422, detail="Invalid architecture canvas width")
            return JSONResponse(build_architecture_graph(architecture_payload, layout_width, runtime_view,
                                                         cache_key=graph_key)["layouts"])
        return templates.TemplateResponse(request, "service_architecture.html", page_context(auth,
            view=view, architecture_graph=build_architecture_graph(architecture_payload, runtime_evidence=runtime_view,
                                                                   cache_key=graph_key),
            latest_execution=latest_execution,
            architecture_verification=architecture_verification_state,
            architecture_state=architecture_state,
            architecture_polling=bool(latest_validation and not latest_validation.get("terminal")),
            now=now, archive_pending=archive_pending,
        ))
    if architecture:
        latest_execution = latest_architecture_execution(view_executions(service.executions, configuration))
        payload = dict(latest_execution.raw_payload) if latest_execution and isinstance(latest_execution.raw_payload, dict) else {}
        if latest_execution:
            payload["complete"] = latest_execution.complete
        architecture_state = (
            "NO_SOURCE" if not latest_execution else
            "ANALYSIS_INCOMPLETE" if latest_execution.complete is False and not compose_services(payload) else
            "NO_RELATIONSHIPS" if not _architecture_has_resources(payload) else
            "READY"
        )
        declared_resources = (payload.get("service_overview") or {}).get("rendered_resources") or payload.get("rendered_resources") or []
        applicable = bool(payload.get("helm_source_files") or declared_resources) and str(payload.get("artifact_type") or "helm").lower() == "helm"
        working_revision = latest_architecture_working_revision(db, service.id)
        architecture_verification_state = architecture_verification(
            applicable=applicable, declared_count=len(declared_resources), runs=validation_records,
            compose_declared_count=len(compose_services(payload)),
            execution_id=latest_execution.id if latest_execution and not working_revision else None,
            artifact_revision_id=working_revision.id if working_revision else None,
        )
        runtime_view = deployment_validation_view(architecture_verification_state.get("run"))
        if layout_width is not None:
            if not 240 <= layout_width <= 10000:
                raise HTTPException(422, detail="Invalid architecture canvas width")
            return JSONResponse(build_architecture_graph(payload, layout_width, runtime_view)["layouts"])
        return templates.TemplateResponse(request, "service_architecture.html", page_context(auth,
            view=view, architecture_graph=build_architecture_graph(payload, runtime_evidence=runtime_view), latest_execution=latest_execution,
            architecture_verification=architecture_verification_state,
            architecture_state=architecture_state,
            architecture_polling=bool(latest_validation and not latest_validation.get("terminal")),
            now=now, archive_pending=archive_pending,
        ))
    if artifacts:
        from .artifact_tab_queries import load_artifact_workspace
        from .evidence_reads import execution_metadata, original_helm_execution
        # Summary metadata selects the original; only its Helm sources are read (untracked).
        latest_execution = original_helm_execution(view_executions(execution_metadata(db, service.id), configuration))
        original_sources = db.scalar(select(Execution.raw_payload["helm_source_files"]).where(
            Execution.id == latest_execution.id)) if latest_execution else None
        original_files = dict(original_sources or {}) if isinstance(original_sources, dict) else {}
        artifact_rows = []
        persisted, latest_revisions, latest_validation_by_revision, service_images = load_artifact_workspace(
            db, service.id, show_assessment_profiles=auth.has("scan.ingest", service.id))
        for artifact, assessment_saved, assessment_archive_required in persisted:
            revision = latest_revisions.get(artifact.id)
            revision_files = revision.files if revision else {}
            chart_markers = [name for name in revision_files if str(name).endswith("Chart.yaml")]
            semantic_type = artifact.artifact_type
            if semantic_type == "helm_repository" and artifact.lifecycle_status != "active":
                semantic_type = "removed_repository"
            if semantic_type == "helm":
                semantic_type = "helm_chart" if len(chart_markers) == 1 else "legacy_helm_repository"
            source_reference = artifact.source_reference or ""
            parsed_source = urllib.parse.urlparse(source_reference)
            source_label = parsed_source.hostname or (
                "OCI" if (artifact.source_type or "").lower() == "oci" else
                "Upload" if (artifact.source_type or "").lower() == "upload" else
                source_reference or "Retained evidence"
            )
            artifact_rows.append({
                "artifact": artifact, "revision": revision, "files": revision_files,
                "chart_count": len(chart_markers), "semantic_type": semantic_type,
                "assessment_saved": assessment_saved, "assessment_archive_required": assessment_archive_required,
                "source_label": source_label,
                "validation": artifact_validation_summary(latest_validation_by_revision.get(revision.id) if revision else None),
            })
        helm_file_count = len(original_files) + sum(
            len(row["files"]) for row in artifact_rows if row["semantic_type"] in {"helm_chart", "legacy_helm_repository"}
        )
        image_inventory = []
        by_identity: dict[str, dict[str, Any]] = {}
        for image in service_images:
            identity = (image.image_digest or image.image_reference).casefold()
            row = by_identity.setdefault(identity, {"image": image, "references": [], "count": 0})
            row["references"].append(image.image_reference)
            row["count"] += 1
        for row in by_identity.values():
            row["references"] = sorted(set(row["references"]))
            image_inventory.append(row)
        image_inventory.sort(key=lambda row: row["image"].image_reference.casefold())
        artifact_rows.sort(key=lambda row: ((row["artifact"].chart_name or row["artifact"].artifact_name or "").casefold(), row["artifact"].id))
        repository_count = sum(row["semantic_type"] == "helm_repository" for row in artifact_rows)
        chart_count = sum(row["semantic_type"] == "helm_chart" for row in artifact_rows)
        manifest_count = sum(row["artifact"].artifact_type == "kubernetes" for row in artifact_rows)
        return templates.TemplateResponse(request, "service_artifacts.html", page_context(auth,
            service=service, view=view, now=now, archive_pending=archive_pending,
            original_execution=latest_execution, original_files=original_files,
            artifact_rows=artifact_rows, helm_file_count=helm_file_count, service_images=service_images,
            image_inventory=image_inventory,
            can_patch_images=patch_campaigns.can_patch(auth, service),
            image_patch_history=image_patch_history(db, service.id, service_images),
            repository_count=repository_count, chart_count=chart_count, manifest_count=manifest_count,
            can_edit=auth.has("service.edit", service.id),
            can_image_workflow=auth.has("service.edit", service.id),
            can_validate=auth.has("remediation.execute", service.id) and deployment_validation_enabled(),
        ))
    if remediations:
        if tab not in {"pipeline", "poams", "exceptions", "mitigations"}:
            raise HTTPException(422, detail="Unknown remediation tab")
        # Only the selected collection is loaded, counted and paged in the
        # database; every record remains reachable through pagination.
        from .remediation_list_queries import (REMEDIATION_PAGE_SIZES, active_image_references, exceptions_page,
                                               poam_entries_page, remediation_jobs_page)
        if page_size not in REMEDIATION_PAGE_SIZES:
            raise HTTPException(422, detail="Page size must be 25, 50, 100, or 250")
        poams, mitigations, exceptions, remediation_jobs = [], [], [], []
        if tab == "pipeline":
            remediation_jobs, remediation_pages = remediation_jobs_page(db, service.id, page, page_size)
        elif tab == "exceptions":
            exceptions, remediation_pages = exceptions_page(db, service, now, aware, page, page_size)
        else:
            entries, remediation_pages = poam_entries_page(db, service.id, mitigations=tab == "mitigations",
                                                           page=page, page_size=page_size)
            if tab == "mitigations":
                mitigations = entries
            else:
                poams = entries
        remediation_preview = {"pending": True}
        return templates.TemplateResponse(request, "service_remediations.html", page_context(auth,
            service=service, view=view, tab=tab, poams=poams, exceptions=exceptions, mitigations=mitigations,
            remediation_jobs=remediation_jobs, can_remediate=remediation_enabled(db) and auth.has("remediation.execute", service.id),
            remediation_enabled=remediation_enabled(db),
            remediation_preview=remediation_preview, oci_destinations=_remediation_destinations(db, service.id),
            **remediation_pages, pagination_base=f"/services/{urllib.parse.quote(service.service_key, safe='')}?"
                f"{urllib.parse.urlencode({'remediations': 'true', 'tab': tab, 'page_size': page_size})}",
            can_create_poam=auth.has("poam.request", service.id), now=now,
        ))
    if poam:
        from .poam_query import service_poam_page as load_poam_page, pagination_base as poam_pagination_base
        entries, pagination = load_poam_page(db, service.id, now, status_filter, sort_by, page, page_size)
        return templates.TemplateResponse(request, "poam_service.html", page_context(auth,
            service=service, view=view, embedded=True, entries=entries, can_create_poam=auth.has("poam.request", service.id),
            status_filter=status_filter, sort_by=sort_by, now=now, **pagination,
            pagination_base=poam_pagination_base(service.service_key, status_filter, sort_by, page_size),
            overdue_entry_ids={entry.id for entry in entries if entry.status == "active" and entry.due_date and aware(entry.due_date) < now},
        ))
    if activity:
        from .activity_queries import service_activity_page
        activity_result = service_activity_page(db, service.id, page=page, page_size=page_size)
        return templates.TemplateResponse(request, "service_activity.html", page_context(auth,
            service=service, view=view, **activity_result, embedded=True, now=now,
            pagination_base=f'/services/{service.service_key}?activity=true&page_size={page_size}',
        ))
    finding_groups = {
        "active": view["active"],
        "noncompliant": view["noncompliant"],
        # Keep the old query value working for bookmarked links.
        "overdue": view["noncompliant"],
        "exceptions": view["excepted"],
        "resolved": view["resolved"],
        "warnings": view["warning_items"],
    }
    # Raw findings must not silently inherit the risk-policy visibility filter.
    # Lifecycle and exceptions are still explicit, independent service states.
    from .native_vex import excluded_finding_ids
    native_excluded = excluded_finding_ids(db, service.id, now)
    finding_groups["vex_excluded"] = [f for f in service.findings
        if f.active and f.id in native_excluded and not active_exception(f, now)]
    if findings_view == "raw":
        finding_groups["active"] = [f for f in service.findings
            if f.active and f.id not in native_excluded and not active_exception(f, now)]
    severity = [part.strip() for value in severity for part in value.split(",") if part.strip()]
    all_policy_items = [*view["policy_findings"], *view["policy_excepted"], *view["policy_resolved"]]
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    severity_options = sorted({str(item.severity) for item in [*finding_groups["active"], *finding_groups["exceptions"], *finding_groups["resolved"], *all_policy_items] if getattr(item, "severity", None)}, key=lambda value: (severity_order.get(value.casefold(), 4), value.casefold()))
    requested_page = page
    sql_page = narrow_findings and not simplified and finding_state in {"active", "exceptions", "resolved", "vex_excluded"}
    if narrow_findings and simplified and (q.strip() or resource.strip()):
        from .findings_query import load_filter_support
        load_filter_support(db, service.id, finding_groups["active"])
    if not sql_page:
        finding_groups = _filter_service_finding_groups(finding_groups, query=q, severities=severity, resource=resource)
    policy_groups = {} if sql_page else _filter_service_finding_groups({
        "active": [*view["policy_findings"], *view["policy_noncompliant"]] if findings_view == "raw" else view["policy_findings"], "exceptions": view["policy_excepted"], "resolved": view["policy_resolved"],
    }, query=q, severities=severity, resource=resource)
    selected_findings_view = "simplified" if simplified else "raw"
    canonical_findings = bool(findings or findings_view)
    pagination_params = [("overview", "false"), ("finding_state", finding_state), ("finding_type", finding_type), ("page_size", page_size)]
    if canonical_findings:
        pagination_params.insert(1, ("findings_view", selected_findings_view))
    if simplified: pagination_params.append(("simplified", "true"))
    if q.strip(): pagination_params.append(("q", q.strip()))
    if resource.strip(): pagination_params.append(("resource", resource.strip()))
    pagination_params.extend(("severity", value) for value in severity)
    pagination_base = f"/services/{urllib.parse.quote(service_key, safe='') }?{urllib.parse.urlencode(pagination_params, doseq=True)}"
    clear_filters_url = f"/services/{urllib.parse.quote(service_key, safe='')}?overview=false&{'findings_view=' + selected_findings_view + '&' if canonical_findings else ''}finding_state={urllib.parse.quote(finding_state)}&finding_type={urllib.parse.quote(finding_type)}&page_size={page_size}"
    if finding_state not in finding_groups:
        raise HTTPException(400, detail="Unknown finding state")
    if finding_type not in {"all", "vulnerability", "configuration", "evidence", "watchlist"}:
        raise HTTPException(422, detail="Unknown finding type")
    if page_size not in {50, 100, 250}:
        raise HTTPException(422, detail="Page size must be 50, 100, or 250")
    if finding_state == "warnings":
        all_items = list(finding_groups["warnings"])
        if finding_type != "all":
            warning_types = {"vulnerability": "CVE", "configuration": "Configuration", "evidence": "Evidence", "watchlist": "Dependency Watchlist"}
            all_items = [item for item in all_items if item.get("type") == warning_types[finding_type]]
        total_items = len(all_items)
        total_pages = max(1, (total_items + page_size - 1) // page_size)
        page = max(1, min(page, total_pages))
        page_start = (page - 1) * page_size
        displayed_warning_items = all_items[page_start:page_start + page_size]
        from .exchange_routes import history_version_choices
        return templates.TemplateResponse(request, "service.html", page_context(auth,
            _date_configuration=configuration,
            remediation_enabled=remediation_enabled(db),
            view=view, history_versions=history_version_choices(db, service), findings=[], affected_images={}, policy_findings=[], noncompliance_items=[],
            warning_items=displayed_warning_items, now=now, active_exception=active_exception,
            finding_state=finding_state, groups=db.scalars(select(Group).order_by(Group.name)).all(),
            overdue_days=view["overdue_days"], saved=request.query_params.get("saved") == "1",
            page=page, page_size=page_size, total_items=total_items, total_pages=total_pages,
            finding_type=finding_type,
            query=q, resource=resource, severity=severity, severity_options=severity_options,
            pagination_base=pagination_base, clear_filters_url=clear_filters_url, selected_findings_view=selected_findings_view,
        ))
    all_findings = [] if sql_page else sorted(finding_groups[finding_state], key=lambda finding: (aware(finding.episode_started), finding.cve))
    policy_items = policy_groups.get(finding_state, [])
    mixed_state = finding_state in {"active", "exceptions", "resolved", "vex_excluded"}
    if mixed_state:
        active_entries = [("vulnerability", finding) for finding in all_findings]
        active_entries.extend(("configuration", item) for item in sorted(
            policy_items, key=lambda finding: (aware(finding.episode_started), finding.finding)
        ))
        if finding_type != "all":
            active_entries = [entry for entry in active_entries if entry[0] == finding_type]
        total_items = len(active_entries)
    else:
        all_items = view["noncompliance_items"] if finding_state in {"noncompliant", "overdue"} else all_findings
        all_items = _filter_service_finding_groups({"items": all_items}, query=q, severities=severity, resource=resource)["items"]
        if finding_type != "all":
            item_type = {"evidence": "Evidence", "configuration": "Configuration", "vulnerability": "CVE", "watchlist": "Dependency Watchlist"}[finding_type]
            all_items = [item for item in all_items if (item.get("type") if isinstance(item, dict) else "CVE") == item_type]
        total_items = len(all_items)
    total_pages = max(1, (total_items + page_size - 1) // page_size)
    page = max(1, min(page, total_pages))
    page_start = (page - 1) * page_size
    if mixed_state:
        displayed_entries = active_entries[page_start:page_start + page_size]
        findings = [item for kind, item in displayed_entries if kind == "vulnerability"]
        displayed_policy_findings = [item for kind, item in displayed_entries if kind == "configuration"]
        displayed_items = findings
    else:
        displayed_items = all_items[page_start:page_start + page_size]
        findings = [] if finding_state in {"noncompliant", "overdue"} else displayed_items
        displayed_policy_findings = []
    if sql_page:
        from .findings_sql import get_raw_finding_page
        result = get_raw_finding_page(db, service.id, view, now, state=finding_state,
            finding_type=finding_type, severities=severity, query=q, resource=resource,
            page=requested_page, page_size=page_size, raw_selector=findings_view == "raw")
        findings, displayed_policy_findings = result["findings"], result["policy_findings"]
        total_items, total_pages, page = result["total_items"], result["total_pages"], result["page"]
        displayed_items = findings
    latest_execution = max(view_executions(service.executions, configuration), key=lambda execution: (aware(execution.scanned_at), execution.id), default=None)
    if overview:
        raw_overview = latest_execution.raw_payload.get("service_overview", {}) if latest_execution and isinstance(latest_execution.raw_payload, dict) else {}
        # Copy: normalization must never edit the tracked, retained evidence.
        raw_overview = dict(raw_overview) if isinstance(raw_overview, dict) else {}
        latest_payload = latest_execution.raw_payload if latest_execution and isinstance(latest_execution.raw_payload, dict) else {}
        raw_overview.setdefault("source", "Helm rendered manifests" if latest_payload.get("policy_findings") else "Image metadata")
        overview_data = normalize_overview(
            raw_overview,
            skipped_images=latest_payload.get("skipped_images", []) or [],
            skipped_charts=latest_payload.get("skipped_charts", []) or [],
            findings_images=[{"image": item.get("image"), "digest": item.get("image_digest"), "discovered_from": item.get("discovered_from") or "Submitted"} for item in latest_payload.get("findings", []) if isinstance(item, dict) and item.get("image")],
            incomplete=bool(latest_execution and not latest_execution.complete),
            # The persisted scan overview is the source of truth for this
            # page.  Do not run docker manifest inspect while navigating.
            digest_resolver=None,
        )
        removable_keys = _current_removable_evidence_keys(latest_payload, latest_execution.complete) if latest_execution else set()
        for row in overview_data["missing_evidence"]:
            row["removable"] = _missing_evidence_key(row) in removable_keys
        architecture_execution = latest_architecture_execution(view_executions(service.executions, configuration))
        architecture_payload = dict(architecture_execution.raw_payload) if architecture_execution and isinstance(architecture_execution.raw_payload, dict) else {}
        architecture_overview = architecture_payload.get("service_overview") if isinstance(architecture_payload.get("service_overview"), dict) else {}
        declared_resources = architecture_overview.get("rendered_resources") or architecture_payload.get("rendered_resources") or []
        architecture_revision = latest_architecture_working_revision(db, service.id)
        architecture_verification_state = architecture_verification(
            applicable=bool(architecture_payload.get("helm_source_files") or declared_resources) and str(architecture_payload.get("artifact_type") or "helm").lower() == "helm",
            declared_count=len(declared_resources), runs=validation_records,
            compose_declared_count=len(compose_services(architecture_payload)),
            execution_id=architecture_execution.id if architecture_execution and not architecture_revision else None,
            artifact_revision_id=architecture_revision.id if architecture_revision else None,
        )
        architecture_graph = build_architecture_graph(architecture_payload, runtime_evidence=deployment_validation_view(architecture_verification_state.get("run")))
        from .exchange_routes import history_version_choices
        return templates.TemplateResponse(request, "service_overview.html", page_context(auth,
            view=view, history_versions=history_version_choices(db, service), overview_data=overview_data, latest_execution=latest_execution,
            artifact_provenance=provenance_for_execution(db, latest_execution.id) if latest_execution else [],
            service_pull_access={'service_id': service.id, 'public': service_pull_is_public(db, service.id)},
            deployment_validation=deployment_validation_view(architecture_verification_state.get("run")) or latest_validation,
            architecture_verification=architecture_verification_state, architecture_graph=architecture_graph,
            service_images=service.images,
            scan_schedule=service_scan_schedule.schedule_view(db, service, configuration["display_timezone"]),
            can_patch_images=patch_campaigns.can_patch(auth, service),
            image_patch_history=image_patch_history(db, service.id, service.images),
            now=now, finding_type=finding_type, archive_pending=archive_pending,
            groups=db.scalars(select(Group).order_by(Group.name)).all(),
        ))
    if simplified:
        from .findings_query import page_simplified_findings
        simplified_findings, simplified_pagination = page_simplified_findings(
            db, service.id, finding_groups["active"], latest_execution, view["due_dates"], requested_page, page_size)
        total_items = simplified_pagination["total_items"]
        total_pages = simplified_pagination["total_pages"]
        page = simplified_pagination["page"]
        groups = db.scalars(select(Group).order_by(Group.name)).all()
        from .exchange_routes import history_version_choices
        return templates.TemplateResponse(request, "service_simplified.html", page_context(auth,
            _date_configuration=configuration,
            view=view, history_versions=history_version_choices(db, service), simplified_findings=simplified_findings, now=now, finding_type=finding_type, archive_pending=archive_pending, groups=groups,
            query=q, resource=resource, severity=severity, severity_options=severity_options,
            pagination_base=pagination_base, clear_filters_url=clear_filters_url, selected_findings_view=selected_findings_view,
            page=page, page_size=page_size, total_items=total_items, total_pages=total_pages,
        ))
    groups = db.scalars(select(Group).order_by(Group.name)).all()
    affected_images = {}
    image_finding_ids = {finding.id for finding in findings}
    image_finding_ids.update(item["finding_id"] for item in displayed_items if isinstance(item, dict) and item.get("finding_id"))
    if narrow_findings:
        from .findings_query import load_page_support
        affected_images = load_page_support(db, service.id,
            [item for item in service.findings if item.id in image_finding_ids], latest_execution)
    for finding in service.findings:
        if narrow_findings or finding.id not in image_finding_ids:
            continue
        if finding.active and latest_execution:
            observations = [
                observation for observation in finding.observations
                if observation.execution_id == latest_execution.id
            ]
        else:
            latest_observation = max(finding.observations, key=lambda observation: observation.id, default=None)
            observations = [
                observation for observation in finding.observations
                if latest_observation and observation.execution_id == latest_observation.execution_id
            ]
        affected_images[finding.id] = sorted({observation.image for observation in observations})
    for item in displayed_items if finding_state in {"noncompliant", "overdue"} else []:
        if item["type"] == "CVE":
            item["images"] = affected_images.get(item["finding_id"], [])
        else:
            item["images"] = [item["evidence_image"]] if item.get("evidence_image") else []
    latest_payload = latest_execution.raw_payload if latest_execution and isinstance(latest_execution.raw_payload, dict) else {}
    remediation_classes = {item.id: classify_policy_finding(item, latest_payload) for item in displayed_policy_findings}
    from .exchange_routes import history_version_choices
    return templates.TemplateResponse(request, "service.html", page_context(auth,
        _date_configuration=configuration,
        remediation_enabled=remediation_enabled(db),
        view=view, history_versions=history_version_choices(db, service), findings=findings, affected_images=affected_images,
        policy_findings=displayed_policy_findings,
        noncompliance_items=displayed_items if finding_state in {"noncompliant", "overdue"} else [],
        now=now, active_exception=active_exception, finding_state=finding_state, groups=groups,
        overdue_days=view["overdue_days"], saved=request.query_params.get("saved") == "1",
        archive_pending=archive_pending,
        page=page, page_size=page_size, total_items=total_items, total_pages=total_pages,
        finding_type=finding_type, remediation_classes=remediation_classes,
        query=q, resource=resource, severity=severity, severity_options=severity_options,
        pagination_base=pagination_base, clear_filters_url=clear_filters_url, selected_findings_view=selected_findings_view,
    ))


@app.post("/services/{service_key}/artifacts/from-original")
def create_artifact_workspace(
    service_key: str, execution_id: int = Form(), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    execution = db.scalar(select(Execution).where(Execution.id == execution_id, Execution.service_id == service.id if service else False)) if service else None
    if not service or not execution:
        raise HTTPException(404, detail="Service evidence was not found")
    payload = execution.raw_payload if isinstance(execution.raw_payload, dict) else {}
    files = dict(payload.get("helm_source_files") or {})
    if not files:
        raise HTTPException(422, detail="No retained Helm source files are available")
    existing = db.scalar(select(ServiceArtifact).where(ServiceArtifact.service_id == service.id, ServiceArtifact.artifact_type == "helm"))
    if existing:
        return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)
    artifact = ServiceArtifact(service_id=service.id, artifact_type="helm", artifact_name="Helm chart",
                               source_execution_id=execution.id, source_reference=execution.execution_key)
    db.add(artifact); db.flush()
    db.add(_artifact_revision(files, artifact_id=artifact.id, number=1, label="ORIGINAL", user_id=auth.user.id))
    record_audit(db, auth, "artifact.workspace_created", "service_artifact", artifact.id,
                 service_id=service.id, artifact_type="helm", source_execution_id=execution.id)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/upload")
def upload_artifact_workspace(
    service_key: str, artifact_type: str = Form(default="helm"), files: list[UploadFile] = File(default=[]),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    check_csrf(auth, csrf_token)
    if artifact_type not in {"helm", "kubernetes"} or not files:
        raise HTTPException(422, detail="Choose a bounded Helm or Kubernetes text artifact")
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    source = {}
    total = 0
    for uploaded in files:
        name = _artifact_file_path(uploaded.filename or "")
        # UploadFile is synchronous under the TestClient and async under ASGI;
        # the route is intentionally kept sync, so use its underlying file.
        raw = uploaded.file.read()
        total += len(raw)
        if total > int(os.getenv("CATS_ARTIFACT_SOURCE_MAX_BYTES", str(100 * 1024 * 1024))):
            raise HTTPException(422, detail="Artifact source exceeds the configured size limit")
        try:
            source[name] = _artifact_text(raw.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise HTTPException(422, detail="Binary artifact files are not supported") from exc
    _persist_uploaded_artifact(
        db, auth, service, artifact_type, source, source_reference="upload",
        artifact_name=f"Uploaded {artifact_type.title()} artifact {uuid.uuid4().hex[:8]}",
    )
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/acquire")
def acquire_artifact_workspace(
    service_key: str,
    artifact_type: str = Form(),
    source_method: str = Form(default="upload"),
    source_reference: str = Form(default=""),
    files: list[UploadFile] = File(default=[]),
    csrf_token: str = Form(),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
    values: Annotated[str, Form()] = '',
    values_files: Annotated[list[UploadFile | str] | None, File()] = None,
):
    """Acquire first-class Helm or Kubernetes evidence into an immutable revision."""
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    documents = submitted_values(values, values_files or [])
    if documents and (artifact_type not in {'helm', 'helm_chart'} or source_method not in {'upload', 'oci'}):
        raise HTTPException(422, 'Assessment values require a concrete Helm chart')
    if artifact_type == "kubernetes":
        if source_method != "upload" or not files:
            raise HTTPException(422, detail="Choose one or more Kubernetes manifest files")
        source: dict[str, str] = {}
        total = 0
        for uploaded in files:
            name = _artifact_file_path(uploaded.filename or "")
            raw = uploaded.file.read()
            total += len(raw)
            if total > 10 * 1024 * 1024:
                raise HTTPException(413, detail="Kubernetes manifest source exceeds the configured 10 MB limit")
            try:
                source[name] = _artifact_text(raw.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise HTTPException(422, detail=f"Kubernetes manifest is not UTF-8 text: {name}") from exc
        _persist_uploaded_artifact(
            db, auth, service, "kubernetes", source, source_reference="upload",
            artifact_name=f"Uploaded Kubernetes artifact {uuid.uuid4().hex[:8]}",
        )
        db.commit()
        return RedirectResponse(f"/services/{service_key}?artifacts=true&artifact_added=kubernetes", status_code=303)

    if artifact_type not in {"helm", "helm_repository", "helm_chart"} or source_method not in {"repository", "oci", "upload"}:
        raise HTTPException(422, detail="Choose Helm Chart or Kubernetes Manifest and a supported source")
    configuration = get_global_configuration(db)
    certificates = parse_json(configuration.get("trusted_ca_certificates"), [])
    certificates = certificates if isinstance(certificates, list) else []
    if artifact_type == "helm_repository" or source_method == "repository":
        if source_method != "repository":
            raise HTTPException(422, detail="Helm repositories must use a repository URL")
        catalog = _discover_helm_repository(source_reference, certificates)
        safe_reference = catalog["repository_url"]
        parsed = urllib.parse.urlsplit(safe_reference)
        repository = ServiceArtifact(
            service_id=service.id, artifact_type="helm_repository",
            artifact_name=f"repository:{uuid.uuid4().hex[:12]}",
            source_reference=safe_reference, source_type="repository",
            source_metadata={}, last_refreshed_at=utcnow(),
        )
        db.add(repository); db.flush()
        charts = _reconcile_repository_catalog(db, auth, service, repository, catalog)
        record_audit(db, auth, "artifact.repository_added", "service_artifact", repository.id,
                     service_id=service.id, repository_url=safe_reference, chart_count=len(charts))
        db.commit()
        return RedirectResponse(f"/services/{service_key}?artifacts=true&artifact_added=repository", status_code=303)

    if source_method == "oci":
        try:
            reference = normalize_chart_reference(source_reference)
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        if not reference.startswith("oci://"):
            raise HTTPException(422, detail="Choose an OCI registry chart reference")
        archives = _download_public_chart(reference, certificates)
    else:
        if not files:
            raise HTTPException(422, detail="Choose a packaged Helm chart archive")
        archives = [(uploaded.file, uploaded.filename or "chart.tgz") for uploaded in files]
    profile = {} if documents else None
    source, chart_count = _retained_helm_sources(archives, assessment_profile=profile)
    chart_name, chart_version = _chart_identity(source)
    safe_reference = ((files[0].filename or "chart.tgz")[:240] if source_method == "upload"
                      else _safe_artifact_source_reference(source_reference, source_method))
    label = {"oci": "OCI Helm chart", "upload": "Uploaded Helm chart"}[source_method]
    artifact = _persist_uploaded_artifact(
        db, auth, service, "helm_chart", source, source_reference=safe_reference,
        artifact_name=f"chart:{uuid.uuid4().hex[:12]}", source_type=source_method,
        chart_name=chart_name, chart_version=chart_version,
        source_metadata={"source_type": source_method, "source": safe_reference,
                         "chart_name": chart_name, "chart_version": chart_version},
    )
    _save_chart_assessment(db, artifact.id, documents, profile)
    record_audit(
        db, auth, "artifact.helm_acquired", "service", service.id,
        service_id=service.id, source_method=source_method,
        chart_count=chart_count, chart_name=chart_name, chart_version=chart_version,
        archive_count=len(archives), file_count=len(source),
    )
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true&artifact_added=helm", status_code=303)


@app.post("/services/{service_key}/artifacts/charts/{artifact_id}/assess")
def assess_original_chart(service_key: str, artifact_id: int, csrf_token: str = Form(),
                          db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("scan.ingest", scoped=True)),
                          archive: Annotated[UploadFile | None, File()] = None):
    check_csrf(auth, csrf_token)
    from .service_ownership import active_service_predicate
    artifact = db.scalar(select(ServiceArtifact).join(Service).where(Service.service_key == service_key,
        active_service_predicate(), ServiceArtifact.id == artifact_id, ServiceArtifact.artifact_type == "helm_chart",
        ServiceArtifact.lifecycle_status == "active"))
    profile = db.get(ServiceChartAssessmentValues, artifact_id) if artifact else None
    if not profile:
        raise HTTPException(404, "Saved chart assessment not found")
    try:
        documents = open_values(f'artifact:{artifact_id}', profile.ciphertext)
    except ValueError:
        raise HTTPException(503, "Saved Helm assessment values are unavailable") from None
    with _scan_preparation_slot(), ExitStack() as cleanup:
        if profile.required_archive_digest:
            if not archive or archive_digest(archive.file) != profile.required_archive_digest:
                raise HTTPException(422, "Supply the original chart archive to include all files in this assessment")
            source, name = archive.file, archive.filename or "chart.tgz"
        else:
            original = db.scalar(select(ServiceArtifactRevision).where(ServiceArtifactRevision.artifact_id == artifact_id,
                ServiceArtifactRevision.revision_number == 1))
            if not original or not original.files:
                raise HTTPException(409, "The original chart revision is unavailable")
            source = cleanup.enter_context(tempfile.TemporaryFile())
            with ZipFile(source, "w", compression=ZIP_DEFLATED) as package:
                for path, text_value in original.files.items():
                    package.writestr(_artifact_file_path(path), text_value.encode("utf-8"))
            source.seek(0)
            name = "chart.zip"
        job_id = _start_public_scan("", chart_archives=[(source, name)], helm_values=documents,
            ingest_service_id=service_key, ingest_scope="evidence", owner_user_id=auth.user.id,
            trusted_ca_certificates=parse_json(get_global_configuration(db).get("trusted_ca_certificates"), []))
    return RedirectResponse(f"/scan?job_id={job_id}", status_code=303)


@app.post("/services/{service_key}/artifacts/repositories/{repository_id}/refresh")
def refresh_helm_repository(service_key: str, repository_id: int, csrf_token: str = Form(),
                            db: Session = Depends(get_db),
                            auth: AuthContext = Depends(require_permission("service.edit", scoped=True))):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    repository = db.scalar(select(ServiceArtifact).where(
        ServiceArtifact.id == repository_id, ServiceArtifact.service_id == service.id if service else False,
        ServiceArtifact.artifact_type == "helm_repository", ServiceArtifact.lifecycle_status == "active",
    )) if service else None
    if not repository:
        raise HTTPException(404, detail="Helm repository was not found")
    certificates = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
    catalog = _discover_helm_repository(repository.source_reference or "", certificates if isinstance(certificates, list) else [])
    _reconcile_repository_catalog(db, auth, service, repository, catalog)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true&repository_refreshed=1", status_code=303)


@app.post("/services/{service_key}/artifacts/repositories/{repository_id}/remove")
def remove_helm_repository(service_key: str, repository_id: int, csrf_token: str = Form(),
                           db: Session = Depends(get_db),
                           auth: AuthContext = Depends(require_permission("service.edit", scoped=True))):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    repository = db.scalar(select(ServiceArtifact).where(
        ServiceArtifact.id == repository_id, ServiceArtifact.service_id == service.id if service else False,
        ServiceArtifact.artifact_type == "helm_repository",
    )) if service else None
    if not repository:
        raise HTTPException(404, detail="Helm repository was not found")
    repository.lifecycle_status = "removed"
    repository.updated_at = utcnow()
    record_audit(db, auth, "artifact.repository_removed", "service_artifact", repository.id,
                 service_id=service.id, repository_url=repository.source_reference)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/charts/{chart_id}/materialize")
def materialize_helm_chart(service_key: str, chart_id: int, version: str = Form(default=""), csrf_token: str = Form(),
                           db: Session = Depends(get_db),
                           auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
                           values: Annotated[str, Form()] = '',
                           values_files: Annotated[list[UploadFile | str] | None, File()] = None):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    chart = db.scalar(select(ServiceArtifact).where(
        ServiceArtifact.id == chart_id, ServiceArtifact.service_id == service.id if service else False,
        ServiceArtifact.artifact_type == "helm_chart", ServiceArtifact.lifecycle_status == "active",
    ).options(selectinload(ServiceArtifact.revisions)).with_for_update()) if service else None
    if not chart:
        raise HTTPException(404, detail="Helm chart was not found")
    certificates = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
    _materialize_repository_chart(db, auth, chart, certificates if isinstance(certificates, list) else [], version,
                                  documents=submitted_values(values, values_files or []))
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true&chart_materialized={chart.id}", status_code=303)


@app.post("/services/{service_key}/artifacts/repositories/{repository_id}/scan")
def materialize_helm_repository(service_key: str, repository_id: int, csrf_token: str = Form(),
                                db: Session = Depends(get_db),
                                auth: AuthContext = Depends(require_permission("service.edit", scoped=True))):
    """Materialize every currently discovered chart for the existing full-repository scan path."""
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    repository = db.scalar(select(ServiceArtifact).where(
        ServiceArtifact.id == repository_id, ServiceArtifact.service_id == service.id if service else False,
        ServiceArtifact.artifact_type == "helm_repository", ServiceArtifact.lifecycle_status == "active",
    )) if service else None
    if not repository:
        raise HTTPException(404, detail="Helm repository was not found")
    charts = db.scalars(select(ServiceArtifact).where(
        ServiceArtifact.parent_repository_id == repository.id,
        ServiceArtifact.artifact_type == "helm_chart", ServiceArtifact.lifecycle_status == "active",
    ).options(selectinload(ServiceArtifact.revisions))).all()
    certificates = parse_json(get_global_configuration(db).get("trusted_ca_certificates"), [])
    for chart in charts:
        _materialize_repository_chart(db, auth, chart, certificates if isinstance(certificates, list) else [])
    record_audit(db, auth, "artifact.repository_scanned", "service_artifact", repository.id,
                 service_id=service.id, chart_count=len(charts))
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true&repository_materialized={len(charts)}", status_code=303)


@app.post("/services/{service_key}/artifacts/{artifact_id}/files")
def edit_artifact_file(
    service_key: str, artifact_id: int, path: str = Form(), content: str = Form(), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    artifact = db.scalar(select(ServiceArtifact).where(ServiceArtifact.id == artifact_id, ServiceArtifact.service_id == service.id if service else False).options(selectinload(ServiceArtifact.revisions))) if service else None
    if not artifact:
        raise HTTPException(404, detail="Artifact was not found")
    normalized = _artifact_file_path(path)
    latest = max(artifact.revisions, key=lambda item: item.revision_number, default=None)
    files = dict(latest.files if latest else {})
    files[normalized] = _artifact_text(content)
    revision_number = (latest.revision_number if latest else 0) + 1
    db.add(_artifact_revision(files, artifact_id=artifact.id, number=revision_number, label="WORKING", user_id=auth.user.id))
    artifact.updated_at = utcnow()
    record_audit(db, auth, "artifact.file_edited", "service_artifact", artifact.id,
                 service_id=service.id, path=normalized, revision=revision_number)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/images")
def add_artifact_image(
    service_key: str, image_reference: str = Form(min_length=1), image_digest: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    image = _ensure_service_image(db, service, _validate_image_reference(image_reference), _validate_image_digest(image_digest))
    if not image:
        raise HTTPException(422, detail="Image reference is required")
    record_audit(db, auth, "artifact.image_added", "service_image", image.id,
                 service_id=service.id, image=image.image_reference, digest=image.image_digest)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


def _validate_image_reference(value: str) -> str:
    """Accept a bounded OCI reference without ever treating it as a command."""
    reference = str(value or "").strip()
    if not reference or len(reference) > 512 or any(char.isspace() for char in reference) or "\x00" in reference:
        raise HTTPException(422, detail="Enter a valid OCI image reference")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/@:+-]*", reference):
        raise HTTPException(422, detail="Enter a valid OCI image reference")
    return reference


def _validate_image_digest(value: str) -> str | None:
    digest = str(value or "").strip()
    if not digest:
        return None
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
        raise HTTPException(422, detail="Image digest must be a sha256 digest")
    return digest.lower()


def _artifact_image_revision_event(db: Session, auth: AuthContext, service: Service, action: str, image: ServiceImage, **detail: Any) -> None:
    """Record direct workspace changes without rewriting immutable scan evidence."""
    record_audit(db, auth, action, "service_image", image.id,
                 service_id=service.id, image=image.image_reference,
                 digest=image.image_digest, artifact_revision="working", **detail)


@app.post("/services/{service_key}/artifacts/images/{image_id}/remove")
def remove_artifact_image(
    service_key: str, image_id: int, confirmation: str = Form(default=""), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    """Remove an image from the working inventory while retaining its lineage."""
    check_csrf(auth, csrf_token)
    service, image = _service_image_for_action(db, service_key, image_id)
    if image.lifecycle_status != "active":
        raise HTTPException(409, detail="Only an active image can be removed")
    if confirmation not in {"", image.image_reference, "remove"}:
        raise HTTPException(422, detail="Removal confirmation did not match")
    image.lifecycle_status = "removed"
    image.lifecycle_reason = "Removed from the working artifact revision"
    image.updated_at = utcnow()
    _artifact_image_revision_event(db, auth, service, "artifact.image_removed", image)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/images/{image_id}/replace")
def replace_artifact_image(
    service_key: str, image_id: int, replacement_reference: str = Form(min_length=1),
    replacement_digest: str = Form(default=""), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    """Create a replacement lineage row; the original image evidence is immutable."""
    check_csrf(auth, csrf_token)
    service, image = _service_image_for_action(db, service_key, image_id)
    if image.lifecycle_status != "active":
        raise HTTPException(409, detail="Only an active image can be replaced")
    reference = _validate_image_reference(replacement_reference)
    digest = _validate_image_digest(replacement_digest)
    if reference == image.image_reference and digest == image.image_digest:
        raise HTTPException(422, detail="Replacement image must be different from the current image")
    image.lifecycle_status = "replaced"
    image.lifecycle_reason = "Replaced in the working artifact revision"
    image.updated_at = utcnow()
    replacement = ServiceImage(
        service_id=service.id, image_reference=reference,
        image_digest=digest,
        lifecycle_status="active", replacement_of_id=image.id,
        lifecycle_reason="Working artifact replacement", requested_by_id=auth.user.id,
    )
    db.add(replacement)
    db.flush()
    _artifact_image_revision_event(db, auth, service, "artifact.image_replaced", image,
                                   replacement=reference, replacement_digest=replacement.image_digest,
                                   replacement_id=replacement.id)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true", status_code=303)


@app.post("/services/{service_key}/artifacts/images/{image_id}/scan")
def scan_artifact_image(
    service_key: str, image_id: int, csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    """Start the existing scanner for exactly one canonical image identity."""
    check_csrf(auth, csrf_token)
    service, image = _service_image_for_action(db, service_key, image_id)
    if image.lifecycle_status != "active":
        raise HTTPException(409, detail="Only an active image can be scanned")
    job_id = _start_public_scan(image.image_reference, ingest_service_id=service.service_key, owner_user_id=auth.user.id)
    image.scan_status = "queued"
    image.scan_job_id = job_id
    image.scan_error = None
    image.updated_at = utcnow()
    _artifact_image_revision_event(db, auth, service, "image_scan_started", image, scan_job_id=job_id)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true#container-images", status_code=303)


@app.post("/services/{service_key}/artifacts/images/scan-all")
def scan_all_artifact_images(
    service_key: str, csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    """Queue one existing scanner job per unique digest/reference identity."""
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.images)))
    if not service:
        raise HTTPException(404)
    seen: set[str] = set()
    queued = []
    for image in service.images:
        if image.lifecycle_status != "active":
            continue
        identity = (image.image_digest or image.image_reference).casefold()
        if identity in seen:
            continue
        seen.add(identity)
        job_id = _start_public_scan(image.image_reference, ingest_service_id=service.service_key, owner_user_id=auth.user.id)
        for duplicate in service.images:
            if duplicate.lifecycle_status == "active" and (duplicate.image_digest or duplicate.image_reference).casefold() == identity:
                duplicate.scan_status, duplicate.scan_job_id, duplicate.scan_error = "queued", job_id, None
                duplicate.updated_at = utcnow()
        queued.append({"image_id": image.id, "job_id": job_id})
        _artifact_image_revision_event(db, auth, service, "image_scan_started", image, scan_job_id=job_id, scan_all=True)
    db.commit()
    return RedirectResponse(f"/services/{service_key}?artifacts=true#container-images", status_code=303)


@app.get("/api/services/{service_key}/artifacts/images/status")
def artifact_image_status(service_key: str, db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    from .imported_services import uses_imported_evidence
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.images)))
    if not service:
        raise HTTPException(404)
    replica = uses_imported_evidence(db, service.id)
    rows = []
    for image in service.images:
        status_value = image.scan_status or "never_scanned"
        # Imported scanner state belongs to the publisher. Local job identities
        # and restart recovery must never rewrite that authoritative evidence.
        job = PUBLIC_JOBS.get(image.scan_job_id or "") if image.scan_job_id and not replica else None
        if job:
            if job.get("status") in {"queued", "running"}:
                status_value = "queued" if job.get("status") == "queued" else "scanning"
            elif job.get("status") == "complete":
                status_value = "scanned"
                image.scan_status = status_value
                image.last_scanned_at = image.last_scanned_at or utcnow()
            elif job.get("status") in {"error", "incomplete", "cancelled"}:
                status_value = "failed"
                image.scan_status = status_value
                image.scan_error = str(job.get("error") or job.get("status"))[:500]
        elif not replica and status_value in {"queued", "scanning"} and image.updated_at and aware(image.updated_at) < utcnow() - timedelta(hours=2):
            # PUBLIC_JOBS is intentionally ephemeral.  Do not leave a durable
            # inventory row claiming work is active after a process restart.
            status_value = "failed"
            image.scan_status = status_value
            image.scan_error = "The scanner job state expired before completion. Re-scan to try again."
        rows.append({"id": image.id, "status": status_value, "job_id": image.scan_job_id,
                     "last_scanned_at": image.last_scanned_at.isoformat() if image.last_scanned_at else None,
                     "error": image.scan_error})
    if not replica:
        db.commit()
    return {"images": rows}


@app.get("/services/{service_key}/exports/mitigations.xlsx")
@queued_export("mitigations")
def export_service_mitigations(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return workbook_response(_service_mitigations_book(service_key, db), f"{service_key}-mitigations.xlsx")


@app.get("/services/{service_key}/exports/findings.xlsx")
@queued_export("findings")
def export_service_findings(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return workbook_response(_service_findings_book(service_key, db), f"{service_key}-findings.xlsx")


@app.get("/services/{service_key}/exports/diagrams.zip")
@queued_export("diagrams")
def export_service_diagrams(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return Response(_service_diagrams_bytes(service_key, db), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{service_key}-diagrams.zip"'})


@app.get("/services/{service_key}/exports/sbom.json")
@queued_export("sbom")
def export_service_sbom_components(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return JSONResponse(_service_sbom_components(service_key, db), headers={
        "Content-Disposition": f'attachment; filename="{service_key}-sbom-components.json"'})


@app.get("/services/{service_key}/exports/raw-scanner-outputs.zip")
@queued_export("raw-scanner-outputs")
def export_service_raw_scanner_outputs(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return Response(_service_raw_scanner_bytes(service_key, db), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{service_key}-raw-scanner-outputs.zip"'})


@app.get("/services/{service_key}/exports/sboms.zip")
@queued_export("sboms")
def export_service_sboms(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    return Response(_service_sboms_bytes(service_key, db), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{service_key}-sboms.zip"'})


@app.get("/services/{service_key}/exports/{kind}.xlsx")
@queued_export("purpose")
def export_purpose_workbook(service_key: str, kind: str, db: Session = Depends(get_db),
                            auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    if kind not in PURPOSE_CATALOG:
        raise HTTPException(404)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if service is None:
        raise HTTPException(404)
    columns, _, _ = purpose_template_for_service(db, kind, service)
    return workbook_response(purpose_workbook_for(db, service, kind, columns),
                             f"{service.service_key}-{kind}.xlsx")


@app.get("/services/{service_key}/exports/all.zip")
@queued_export("all")
def export_service_all(service_key: str, db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    """Package the individual downloads, applying the same templates and permissions."""
    from .exchange_routes import bundle_export_data
    from starlette.background import BackgroundTask

    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if service is None:
        raise HTTPException(404)
    # The worker owns generation; spill within its reserved scratch budget.
    output = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    try:
        from .service_exports import write_all
        write_all(output, service, db, auth,
                  bundle_builder=lambda: bundle_export_data(service_key, db, auth, commit=False),
                  max_bytes=max(1, int(os.getenv("CATS_EXPORT_MAX_BYTES", str(256 * 1024 * 1024)))))
        output.seek(0)
    except BaseException:
        output.close()
        raise

    def chunks():
        try:
            while block := output.read(64 * 1024):
                yield block
        finally:
            output.close()

    return StreamingResponse(chunks(), media_type="application/zip", background=BackgroundTask(output.close),
        headers={"Content-Disposition": f'attachment; filename="{service_key}-exports.zip"'})


@app.get("/services/{service_key}/export.xlsx")
@queued_export("workbook")
def export_service(service_key: str, include_diagrams: bool = False, version: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.export", scoped=True))):
    if version:
        raise HTTPException(422, detail="This workbook is current-state only. Use the version-selected spreadsheet exchange for historical exports")
    now = utcnow()
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(
        selectinload(Service.findings).selectinload(Finding.exceptions),
        selectinload(Service.policy_findings).selectinload(PolicyFinding.exceptions),
        selectinload(Service.findings).selectinload(Finding.observations),
        selectinload(Service.executions).defer(Execution.raw_payload), selectinload(Service.archive_events), selectinload(Service.groups),
        selectinload(Service.images),
        selectinload(Service.poam_entries).selectinload(PoamEntry.finding),
        selectinload(Service.poam_entries).selectinload(PoamEntry.policy_finding),
        selectinload(Service.poam_entries).selectinload(PoamEntry.created_by),
        selectinload(Service.poam_entries).selectinload(PoamEntry.approved_by),
    ))
    if not service:
        raise HTTPException(404)
    configuration = configuration_for_service(db, service)
    view = service_view(service, now, configuration)
    latest_execution = max(service.executions, key=lambda execution: aware(execution.scanned_at), default=None)
    from sqlalchemy import String, cast
    # Keep the Python predicate below for its service_id-or-service_key fallback
    # semantics while preventing unrelated audit rows and actors from loading.
    if db.get_bind().dialect.name == "postgresql":
        unusual_detail = or_(*(func.json_typeof(AuditEvent.detail[key]).in_(("boolean", "array", "object"))
                              for key in ("service_id", "service_key")))
    else:
        unusual_detail = or_(*(func.json_type(AuditEvent.detail, f"$.{key}").in_(("true", "false", "array", "object"))
                              for key in ("service_id", "service_key")))
    audit_events = db.scalars(select(AuditEvent).where(or_(
        and_(AuditEvent.target_type == "service", AuditEvent.target_id == str(service.id)),
        cast(AuditEvent.detail["service_id"].as_string(), String).in_((str(service.id), service.service_key)),
        cast(AuditEvent.detail["service_key"].as_string(), String).in_((str(service.id), service.service_key)),
        unusual_detail,
    )).options(selectinload(AuditEvent.actor)).order_by(AuditEvent.created_at)).all()
    service_audit = []
    for event in audit_events:
        detail = event.detail if isinstance(event.detail, dict) else {}
        if event.target_type == "service" and str(event.target_id) == str(service.id):
            service_audit.append(event)
        elif str(detail.get("service_id") or detail.get("service_key")) in {str(service.id), service.service_key}:
            service_audit.append(event)
    histories = db.scalars(
        select(PoamHistory).join(PoamEntry, PoamEntry.id == PoamHistory.poam_id)
        .where(PoamEntry.service_id == service.id)
        .options(selectinload(PoamHistory.actor))
        .order_by(PoamHistory.created_at)
    ).all()
    from .poam_query import poam_export_entries
    workbook = build_service_workbook(
        service, view, configuration, now, latest_execution,
        activity_events=service_audit, poam_histories=histories,
        poam_entries=poam_export_entries(db, [service.id], now=now),
    )
    if not include_diagrams:
        return workbook_response(workbook, service_export_filename(service, now))
    archive = BytesIO()
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        workbook_bytes = BytesIO()
        workbook.save(workbook_bytes)
        bundle.writestr("service-export.xlsx", workbook_bytes.getvalue())
        graph = build_architecture_graph(latest_execution.raw_payload if latest_execution else {})
        for view_name in ("all", "configuration", "containers", "flow", "network", "storage"):
            bundle.writestr(f"architecture-{view_name}.svg", build_architecture_svg(graph, view_name))
        bundle.writestr("legacy-helm-diagram.svg", build_helm_diagram(service, latest_execution))
    archive.seek(0)
    filename = service_export_filename(service, now).rsplit(".", 1)[0] + ".zip"
    return StreamingResponse(archive, media_type="application/zip", headers={"Content-Disposition": f"attachment; filename={filename}"})


@app.get("/services/{service_key}/helm-diagram.svg")
@queued_export("helm_diagram", permission="service.view")
def export_service_helm_diagram(service_key: str, db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    from .activity_queries import latest_evidence_execution
    latest_execution = latest_evidence_execution(db, service.id)
    return Response(build_helm_diagram(service, latest_execution), media_type="image/svg+xml",
                    headers={"Content-Disposition": 'attachment; filename="helm-diagram.svg"'})


@app.get("/services/{service_key}/watchlist/{match_id}", response_class=HTMLResponse)
def watchlist_match_detail(service_key: str, match_id: int, request: Request,
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.view", scoped=True))):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    match = db.scalar(select(DependencyWatchlistMatch).where(
        DependencyWatchlistMatch.id == match_id, DependencyWatchlistMatch.service_id == service.id))
    if not match:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "watchlist_match.html", page_context(
        auth, service=service, match=match))


@app.get("/services/{service_key}/findings/{finding_id}", response_class=HTMLResponse)
def finding_detail(
    service_key: str, finding_id: int, request: Request,
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.view", scoped=True)),
):
    finding = db.scalar(select(Finding).where(Finding.id == finding_id).options(
        selectinload(Finding.service).selectinload(Service.executions),
        selectinload(Finding.service).selectinload(Service.groups),
        selectinload(Finding.observations),
        selectinload(Finding.exceptions),
    ))
    if not finding or finding.service.service_key != service_key:
        raise HTTPException(404)
    now = utcnow()
    configuration = configuration_for_service(db, finding.service)
    from .replica_findings import evidence_time
    now = evidence_time(configuration, now)
    risk = service_view(finding.service, now, configuration)["risk_metadata"].get(finding.id, {})
    latest_execution = max(view_executions(finding.service.executions, configuration), key=lambda execution: aware(execution.scanned_at), default=None)
    current_observations = [
        observation for observation in finding.observations
        if finding.active and latest_execution and observation.execution_id == latest_execution.id
    ]
    evidence_observations = [observation for observation in finding.observations
        if '_replica_execution_id' not in configuration or
        (latest_execution and observation.execution_id == latest_execution.id)]
    evidence_observation = current_observations[0] if current_observations else (
        max(evidence_observations, key=lambda observation: observation.id, default=None)
    )
    evidence = evidence_observation.evidence if evidence_observation else {}
    history = sorted(finding.observations, key=lambda observation: observation.id, reverse=True)
    due_days = max(1, int(configuration.get("overdue_days", "90")))
    if configuration.get("compliance_mode") == "raw":
        try:
            raw_rules = json.loads(configuration.get("raw_due_rules", "[]"))
            raw_days = {
                str(rule.get("severity", "")).lower(): max(1, int(rule.get("days", due_days)))
                for rule in raw_rules
            }
            due_days = raw_days.get(finding.severity.lower(), due_days)
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    return templates.TemplateResponse(request, "finding.html", page_context(auth,
        remediation_enabled=remediation_enabled(db),
        finding=finding, service=finding.service, now=now,
        age=(now - aware(finding.episode_started)).days if finding.active else None,
        exception=active_exception(finding, now), evidence=evidence,
        current_observations=current_observations, history=history,
        risk=risk,
        remediation_classification={"classification": "REVIEW REQUIRED", "reason": "Image patching and its Helm source update require a candidate job."},
        due_date=(aware(finding.episode_started) + timedelta(days=due_days) if finding.active else None),
    ))


@app.post("/findings/{finding_id}/exceptions")
def request_exception(
    finding_id: int, justification: str = Form(min_length=3), expires_at: datetime = Form(),
    ticket: str = Form(default=""), bulk_scope: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("exception.request", scoped=True)),
):
    check_csrf(auth, csrf_token)
    finding = db.scalar(select(Finding).where(Finding.id == finding_id).options(selectinload(Finding.service).selectinload(Service.groups)))
    if not finding:
        raise HTTPException(404)
    bulk_group = cybersecurity_group(finding.service) if bulk_scope == "group" else None
    if bulk_scope == "group" and not bulk_group:
        raise HTTPException(422, detail="This service does not have one unambiguous Cybersecurity group scope")
    expires_at = aware(expires_at)
    now = utcnow()
    if expires_at <= now:
        raise HTTPException(422, detail="Expiration must be in the future")
    maximum_exception = int(configuration_for_service(db, finding.service).get("exception_max_days", "365"))
    if maximum_exception and expires_at > now + timedelta(days=maximum_exception):
        raise HTTPException(422, detail=f"Exception expiration cannot exceed {maximum_exception} days")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.request_type == "exception", WorkflowRequest.finding_id == finding.id,
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="An exception request is already pending")
    workflow = WorkflowRequest(
        request_type="exception", service_id=finding.service_id, finding_id=finding.id,
        requested_by_id=auth.user.id, justification=justification,
        requested_expires_at=expires_at, ticket=ticket or None,
        bulk_group_id=bulk_group.id if bulk_group else None,
    )
    db.add(workflow)
    db.flush()
    record_audit(db, auth, "exception.requested", "workflow_request", workflow.id, service_id=finding.service_id)
    db.commit()
    return RedirectResponse(f"/services/{finding.service.service_key}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/policy-findings/{policy_finding_id}/exceptions")
def request_policy_exception(
    policy_finding_id: int, justification: str = Form(min_length=3), expires_at: datetime = Form(),
    ticket: str = Form(default=""), bulk_scope: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    finding = db.scalar(select(PolicyFinding).where(PolicyFinding.id == policy_finding_id).options(
        selectinload(PolicyFinding.service).selectinload(Service.groups)
    ))
    if not finding:
        raise HTTPException(404)
    if not auth.has("exception.request", finding.service_id):
        raise HTTPException(403, detail="Permission denied")
    bulk_group = cybersecurity_group(finding.service) if bulk_scope == "group" else None
    if bulk_scope == "group" and not bulk_group:
        raise HTTPException(422, detail="This service does not have one unambiguous Cybersecurity group scope")
    expires_at = aware(expires_at)
    now = utcnow()
    if expires_at <= now:
        raise HTTPException(422, detail="Expiration must be in the future")
    maximum_exception = int(configuration_for_service(db, finding.service).get("exception_max_days", "365"))
    if maximum_exception and expires_at > now + timedelta(days=maximum_exception):
        raise HTTPException(422, detail=f"Exception expiration cannot exceed {maximum_exception} days")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.request_type == "exception",
        WorkflowRequest.policy_finding_id == finding.id,
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="An exception request is already pending")
    workflow = WorkflowRequest(
        request_type="exception", service_id=finding.service_id,
        policy_finding_id=finding.id, requested_by_id=auth.user.id,
        justification=justification, requested_expires_at=expires_at,
        ticket=ticket.strip() or None, bulk_group_id=bulk_group.id if bulk_group else None,
    )
    db.add(workflow)
    db.flush()
    record_audit(db, auth, "exception.requested", "workflow_request", workflow.id,
                 service_id=finding.service_id, finding_type="configuration")
    db.commit()
    return RedirectResponse(f"/services/{finding.service.service_key}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/findings/{finding_id}/poams")
def request_poam(
    finding_id: int, title: str = Form(min_length=3), remediation: str = Form(min_length=3),
    due_date: str = Form(default=""), ticket: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("poam.request", scoped=True)),
):
    """Create a pending vulnerability POA&M entry for Cybersecurity review."""
    check_csrf(auth, csrf_token)
    finding = db.scalar(select(Finding).where(Finding.id == finding_id).options(selectinload(Finding.service).selectinload(Service.groups)))
    if not finding:
        raise HTTPException(404)
    from .native_vex import finding_excluded
    if db.scalar(select(finding_excluded(finding.id, utcnow()))):
        raise HTTPException(409, detail="Verified VEX Not Affected evidence excludes this finding from new actionable POA&M entries")
    due_date = optional_form_datetime(due_date, "POA&M due date")
    if due_date is not None:
        if due_date <= utcnow():
            raise HTTPException(422, detail="POA&M due date must be in the future")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.request_type == "poam", WorkflowRequest.finding_id == finding.id,
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="A POA&M request is already pending")
    entry = PoamEntry(
        service_id=finding.service_id, finding_id=finding.id, item_type="vulnerability",
        title=title.strip(), description=f"Vulnerability finding {finding.cve}",
        remediation=remediation.strip(), due_date=due_date, ticket=ticket or None,
        created_by_id=auth.user.id,
    )
    db.add(entry)
    db.flush()
    workflow = WorkflowRequest(
        request_type="poam", service_id=finding.service_id, finding_id=finding.id,
        poam_id=entry.id, requested_by_id=auth.user.id,
        justification=f"{entry.title}\n{entry.description}\nRemediation: {entry.remediation}",
        requested_expires_at=due_date, ticket=ticket or None,
    )
    db.add(workflow)
    db.flush()
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="requested", note="Submitted for Cybersecurity approval"))
    record_audit(db, auth, "poam.requested", "workflow_request", workflow.id, service_id=finding.service_id)
    db.commit()
    return RedirectResponse(f"/services/{finding.service.service_key}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/policy-findings/{policy_finding_id}/poams")
def request_policy_poam(
    policy_finding_id: int, title: str = Form(min_length=3), remediation: str = Form(min_length=3),
    due_date: str = Form(default=""), ticket: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    finding = db.scalar(select(PolicyFinding).where(PolicyFinding.id == policy_finding_id).options(
        selectinload(PolicyFinding.service).selectinload(Service.groups)
    ))
    if not finding:
        raise HTTPException(404)
    if not auth.has("poam.request", finding.service_id):
        raise HTTPException(403, detail="Permission denied")
    due_date = optional_form_datetime(due_date, "POA&M due date")
    if due_date is not None and due_date <= utcnow():
        raise HTTPException(422, detail="POA&M due date must be in the future")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.request_type == "poam",
        WorkflowRequest.policy_finding_id == finding.id,
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="A POA&M request is already pending")
    source_detail = finding.description or finding.title
    detail = f"Configuration finding {finding.finding}"
    if source_detail:
        detail = f"{detail}: {source_detail}"
    entry = PoamEntry(
        service_id=finding.service_id, policy_finding_id=finding.id,
        item_type="configuration", title=title.strip(), description=detail,
        remediation=remediation.strip(), due_date=due_date,
        ticket=ticket.strip() or None, created_by_id=auth.user.id,
    )
    db.add(entry)
    db.flush()
    workflow = WorkflowRequest(
        request_type="poam", service_id=finding.service_id,
        policy_finding_id=finding.id, poam_id=entry.id,
        requested_by_id=auth.user.id,
        justification=f"{entry.title}\n{entry.description}\nRemediation: {entry.remediation}",
        requested_expires_at=due_date, ticket=entry.ticket,
    )
    db.add(workflow)
    db.flush()
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id,
                       action="requested", note="Submitted for Cybersecurity approval"))
    record_audit(db, auth, "poam.requested", "workflow_request", workflow.id,
                 service_id=finding.service_id, finding_type="configuration")
    db.commit()
    return RedirectResponse(f"/services/{finding.service.service_key}", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/poam", response_class=HTMLResponse)
def poam_page(request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    allowed = auth.accessible_service_ids("service.view")
    service_query = select(Service).options(selectinload(Service.groups)).order_by(Service.name)
    if allowed is not None:
        service_query = service_query.where(Service.id.in_(allowed))
    visible_services = db.scalars(service_query).all()
    visible_ids = [service.id for service in visible_services]
    counts = {
        service_id: {"total": 0, "active": 0, "pending": 0, "overdue": 0}
        for service_id in visible_ids
    }
    if visible_ids:
        instant = utcnow()
        from .poam_query import poam_service_summaries
        summaries = poam_service_summaries(db, visible_ids, instant)
        for summary in summaries:
            counts[summary["service_id"]] = {key: int(summary[key] or 0)
                for key in ("total", "active", "pending", "overdue")}
    service_summaries = [{"service": service, **counts[service.id]} for service in visible_services]
    services = [service for service in visible_services if auth.has("poam.request", service.id)]
    return templates.TemplateResponse(request, "poam.html", page_context(
        auth, service_summaries=service_summaries, poam_services=services,
    ))


@app.get("/remediations", response_class=HTMLResponse)
def remediations_page(
    request: Request, tab: str = "poams", page: int = 1, page_size: int = 50,
    service: str = "", identifier: str = "", title: str = "", status_filter: str = "all",
    owner: str = "", severity: str = "", due_from: str = "", due_to: str = "",
    expiration_from: str = "", expiration_to: str = "", sort: str = "actionable", direction: str = "asc",
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    """Enterprise remediation oversight, scoped and paginated in the database."""
    if tab not in {"poams", "exceptions", "mitigations"}:
        raise HTTPException(422, detail="Unknown remediation tab")
    if page_size not in {25, 50, 100}:
        raise HTTPException(422, detail="Page size must be 25, 50, or 100")
    page = max(1, page)
    allowed = auth.accessible_service_ids("service.view")
    service_query = select(Service).order_by(Service.name)
    if allowed is not None:
        service_query = service_query.where(Service.id.in_(allowed))
    services = db.scalars(service_query).all()
    visible_ids = [item.id for item in services]
    service_filter_ids = set(visible_ids)
    service_term = service.strip()
    if service_term:
        lowered = service_term.casefold()
        service_filter_ids = {item.id for item in services if lowered in item.name.casefold() or lowered in item.service_key.casefold() or service_term == str(item.id)}
    now = utcnow()
    def parse_date(value: str):
        if not value:
            return None
        try:
            return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(422, detail="Dates must use ISO format")
    parsed_due_from, parsed_due_to = parse_date(due_from), parse_date(due_to)
    parsed_exp_from, parsed_exp_to = parse_date(expiration_from), parse_date(expiration_to)
    identifier_term, title_term, owner_term = identifier.strip(), title.strip(), owner.strip()
    severity_term = severity.strip()
    status_values = {"all", "active", "pending_approval", "completed", "rejected", "overdue", "expired", "revoked"}
    if status_filter not in status_values:
        raise HTTPException(422, detail="Unknown remediation status")
    def apply_poam_filters(query, item_type=None):
        query = query.where(PoamEntry.service_id.in_(service_filter_ids or {-1}))
        if item_type:
            query = query.where(PoamEntry.item_type == item_type)
        else:
            query = query.where(PoamEntry.item_type != "mitigation")
        if status_filter not in {"all", "overdue"}:
            query = query.where(PoamEntry.status == status_filter)
        if status_filter == "overdue":
            query = query.where(PoamEntry.status == "active", PoamEntry.due_date.is_not(None), PoamEntry.due_date < now)
        if title_term:
            query = query.where(PoamEntry.title.ilike(f"%{title_term}%"))
        if owner_term:
            query = query.join(User, User.id == PoamEntry.created_by_id).where(User.display_name.ilike(f"%{owner_term}%"))
        if parsed_due_from:
            query = query.where(PoamEntry.due_date >= parsed_due_from)
        if parsed_due_to:
            query = query.where(PoamEntry.due_date <= parsed_due_to)
        if identifier_term or severity_term:
            query = query.outerjoin(Finding, Finding.id == PoamEntry.finding_id).outerjoin(PolicyFinding, PolicyFinding.id == PoamEntry.policy_finding_id)
            if identifier_term:
                query = query.where(or_(Finding.cve.ilike(f"%{identifier_term}%"), PolicyFinding.finding.ilike(f"%{identifier_term}%")))
            if severity_term:
                query = query.where(or_(Finding.severity == severity_term, PolicyFinding.severity == severity_term))
        return query
    def poam_order(query):
        descending = direction.lower() == "desc"
        if sort in {"due", "actionable"}:
            return query.order_by(PoamEntry.due_date.desc() if descending else PoamEntry.due_date.asc(), PoamEntry.created_at.desc())
        if sort == "status":
            return query.order_by(PoamEntry.status.desc() if descending else PoamEntry.status.asc(), PoamEntry.created_at.desc())
        return query.order_by(PoamEntry.created_at.asc() if not descending else PoamEntry.created_at.desc())
    poams, mitigations, exceptions = [], [], []
    total_items = 0
    if tab in {"poams", "mitigations"}:
        base = apply_poam_filters(select(PoamEntry).options(
            selectinload(PoamEntry.service), selectinload(PoamEntry.finding), selectinload(PoamEntry.policy_finding),
            selectinload(PoamEntry.created_by), selectinload(PoamEntry.approved_by),
        ), "mitigation" if tab == "mitigations" else None)
        total_items = db.scalar(select(func.count()).select_from(base.order_by(None).subquery())) or 0
        rows = db.scalars(poam_order(base).offset((page - 1) * page_size).limit(page_size)).all()
        if tab == "mitigations":
            mitigations = rows
        else:
            poams = rows
    else:
        def exception_state_clause(model):
            if status_filter == "active": return and_(model.revoked_at.is_(None), model.starts_at <= now, model.expires_at > now)
            if status_filter == "expired": return and_(model.revoked_at.is_(None), model.expires_at <= now)
            if status_filter == "revoked": return model.revoked_at.is_not(None)
            if status_filter == "pending_approval": return false()
            return true()
        vul_query = select(ExceptionRecord).join(Finding).where(Finding.service_id.in_(service_filter_ids or {-1}), exception_state_clause(ExceptionRecord)).options(selectinload(ExceptionRecord.finding).selectinload(Finding.service)).order_by(ExceptionRecord.created_at.desc())
        cfg_query = select(PolicyExceptionRecord).join(PolicyFinding).where(PolicyFinding.service_id.in_(service_filter_ids or {-1}), exception_state_clause(PolicyExceptionRecord)).options(selectinload(PolicyExceptionRecord.policy_finding).selectinload(PolicyFinding.service)).order_by(PolicyExceptionRecord.created_at.desc())
        if identifier_term:
            vul_query = vul_query.where(Finding.cve.ilike(f"%{identifier_term}%")); cfg_query = cfg_query.where(PolicyFinding.finding.ilike(f"%{identifier_term}%"))
        if severity_term:
            vul_query = vul_query.where(Finding.severity == severity_term); cfg_query = cfg_query.where(PolicyFinding.severity == severity_term)
        if owner_term:
            vul_query = vul_query.where(ExceptionRecord.approved_by.ilike(f"%{owner_term}%")); cfg_query = cfg_query.where(PolicyExceptionRecord.approved_by.ilike(f"%{owner_term}%"))
        if parsed_exp_from:
            vul_query = vul_query.where(ExceptionRecord.expires_at >= parsed_exp_from); cfg_query = cfg_query.where(PolicyExceptionRecord.expires_at >= parsed_exp_from)
        if parsed_exp_to:
            vul_query = vul_query.where(ExceptionRecord.expires_at <= parsed_exp_to); cfg_query = cfg_query.where(PolicyExceptionRecord.expires_at <= parsed_exp_to)
        from sqlalchemy import literal, union_all
        pending_query = select(WorkflowRequest).where(
            WorkflowRequest.service_id.in_(service_filter_ids or {-1}),
            WorkflowRequest.request_type == "exception", WorkflowRequest.status == "pending",
            or_(WorkflowRequest.finding_id.in_(select(Finding.id)),
                WorkflowRequest.policy_finding_id.in_(select(PolicyFinding.id))),
        ).options(selectinload(WorkflowRequest.service), selectinload(WorkflowRequest.finding),
                  selectinload(WorkflowRequest.policy_finding))
        if status_filter not in {"all", "pending_approval"}:
            pending_query = pending_query.where(false())
        if identifier_term:
            pending_query = pending_query.where(or_(WorkflowRequest.finding_id.in_(select(Finding.id).where(Finding.cve.ilike(f"%{identifier_term}%"))), WorkflowRequest.policy_finding_id.in_(select(PolicyFinding.id).where(PolicyFinding.finding.ilike(f"%{identifier_term}%")))))
        # Select one mixed page before hydrating any exception evidence graphs.
        def exception_ids(query, model, kind):
            return query.order_by(None).with_only_columns(
                model.id.label("record_id"), literal(kind).label("record_type"),
                model.created_at.label("created_at"), maintain_column_froms=True,
            )
        combined = union_all(exception_ids(vul_query, ExceptionRecord, "vulnerability"),
                             exception_ids(cfg_query, PolicyExceptionRecord, "configuration"),
                             exception_ids(pending_query, WorkflowRequest, "pending")).subquery()
        total_items = db.scalar(select(func.count()).select_from(combined)) or 0
        page = min(page, max(1, (total_items + page_size - 1) // page_size))
        selected = db.execute(select(combined.c.record_id, combined.c.record_type).order_by(
            combined.c.created_at.desc(), combined.c.record_type, combined.c.record_id,
        ).offset((page - 1) * page_size).limit(page_size)).all()
        ids_by_type = {kind: [row.record_id for row in selected if row.record_type == kind]
                       for kind in ("vulnerability", "configuration", "pending")}
        for record in db.scalars(vul_query.where(ExceptionRecord.id.in_(ids_by_type["vulnerability"]))).all():
            finding = record.finding; state = "Revoked" if record.revoked_at else ("Expired" if aware(record.expires_at) < now else "Active")
            exceptions.append({"kind":"Vulnerability", "item":finding.cve, "service":finding.service, "severity":finding.severity, "status":state, "expires_at":record.expires_at, "days_remaining":max(0,(aware(record.expires_at)-now).days) if state == "Active" else 0, "approved_by":record.approved_by, "created_at":record.created_at, "justification":record.justification, "record_id":record.id, "revoke_href":f"/exceptions/{record.id}/revoke", "href":f"/services/{finding.service.service_key}/findings/{finding.id}"})
        for record in db.scalars(cfg_query.where(PolicyExceptionRecord.id.in_(ids_by_type["configuration"]))).all():
            finding = record.policy_finding; state = "Revoked" if record.revoked_at else ("Expired" if aware(record.expires_at) < now else "Active")
            exceptions.append({"kind":"Configuration", "item":finding.finding, "service":finding.service, "severity":finding.severity, "status":state, "expires_at":record.expires_at, "days_remaining":max(0,(aware(record.expires_at)-now).days) if state == "Active" else 0, "approved_by":record.approved_by, "created_at":record.created_at, "justification":record.justification, "record_id":record.id, "revoke_href":f"/policy-exceptions/{record.id}/revoke", "href":f"/services/{finding.service.service_key}?finding_state=exceptions&finding_type=configuration"})
        for workflow in db.scalars(pending_query.where(WorkflowRequest.id.in_(ids_by_type["pending"]))).all():
            target = workflow.finding or workflow.policy_finding
            if not target:
                continue
            is_vulnerability = bool(workflow.finding)
            exceptions.append({"kind": "Vulnerability" if is_vulnerability else "Configuration", "item": target.cve if is_vulnerability else target.finding, "service": workflow.service, "severity": target.severity, "status": "Pending", "expires_at": workflow.requested_expires_at, "days_remaining": 0, "approved_by": "Pending review", "created_at": workflow.created_at, "justification": workflow.justification, "record_id": workflow.id, "href": f"/services/{workflow.service.service_key}/findings/{target.id}" if is_vulnerability else f"/services/{workflow.service.service_key}?finding_state=exceptions&finding_type=configuration"})
        positions = {(row.record_type, row.record_id): index for index, row in enumerate(selected)}
        exceptions.sort(key=lambda item: positions[(
            "pending" if item["status"] == "Pending" else
            "vulnerability" if item["kind"] == "Vulnerability" else "configuration",
            item["record_id"],
        )])
    active_poams = db.scalar(select(func.count(PoamEntry.id)).where(PoamEntry.service_id.in_(service_filter_ids or {-1}), PoamEntry.item_type != "mitigation", PoamEntry.status == "active")) or 0
    overdue_poams = db.scalar(select(func.count(PoamEntry.id)).where(PoamEntry.service_id.in_(service_filter_ids or {-1}), PoamEntry.item_type != "mitigation", PoamEntry.status == "active", PoamEntry.due_date < now)) or 0
    active_exceptions = db.scalar(select(func.count(ExceptionRecord.id)).join(Finding).where(Finding.service_id.in_(service_filter_ids or {-1}), ExceptionRecord.revoked_at.is_(None), ExceptionRecord.starts_at <= now, ExceptionRecord.expires_at > now)) or 0
    active_exceptions += db.scalar(select(func.count(PolicyExceptionRecord.id)).join(PolicyFinding).where(PolicyFinding.service_id.in_(service_filter_ids or {-1}), PolicyExceptionRecord.revoked_at.is_(None), PolicyExceptionRecord.starts_at <= now, PolicyExceptionRecord.expires_at > now)) or 0
    expiring_exceptions = db.scalar(select(func.count(ExceptionRecord.id)).join(Finding).where(Finding.service_id.in_(service_filter_ids or {-1}), ExceptionRecord.revoked_at.is_(None), ExceptionRecord.starts_at <= now, ExceptionRecord.expires_at > now, ExceptionRecord.expires_at <= now + timedelta(days=30))) or 0
    expiring_exceptions += db.scalar(select(func.count(PolicyExceptionRecord.id)).join(PolicyFinding).where(PolicyFinding.service_id.in_(service_filter_ids or {-1}), PolicyExceptionRecord.revoked_at.is_(None), PolicyExceptionRecord.starts_at <= now, PolicyExceptionRecord.expires_at > now, PolicyExceptionRecord.expires_at <= now + timedelta(days=30))) or 0
    active_mitigations = db.scalar(select(func.count(PoamEntry.id)).where(PoamEntry.service_id.in_(service_filter_ids or {-1}), PoamEntry.item_type == "mitigation", PoamEntry.status == "active")) or 0
    page_count = max(1, (total_items + page_size - 1) // page_size)
    page = min(page, page_count)
    pagination_params = [("tab", tab), ("page_size", page_size), ("service", service), ("identifier", identifier), ("title", title), ("status_filter", status_filter), ("owner", owner), ("severity", severity), ("due_from", due_from), ("due_to", due_to), ("expiration_from", expiration_from), ("expiration_to", expiration_to), ("sort", sort), ("direction", direction)]
    pagination_base = "/remediations?" + urllib.parse.urlencode([(key, value) for key, value in pagination_params if value not in (None, "")])
    return templates.TemplateResponse(request, "remediations.html", page_context(auth,
        tab=tab, services=services, poams=poams, exceptions=exceptions, mitigations=mitigations, now=now,
        poam_services=[item for item in services if auth.has("poam.request", item.id)],
        summary={"poams": active_poams, "poams_overdue": overdue_poams, "exceptions": active_exceptions, "exceptions_soon": expiring_exceptions, "mitigations": active_mitigations},
        filters={"service": service, "identifier": identifier, "title": title, "status_filter": status_filter, "owner": owner, "severity": severity, "due_from": due_from, "due_to": due_to, "expiration_from": expiration_from, "expiration_to": expiration_to, "sort": sort, "direction": direction, "page_size": page_size},
        page=page, page_count=page_count, total_items=total_items,
        pagination_base=pagination_base,
    ))


@app.get("/poam/services/{service_key}", response_class=HTMLResponse)
def service_poam_page(
    service_key: str, request: Request, status_filter: str = "all", sort_by: str = "newest", db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user), page: int = 1, page_size: int = 50,
):
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.groups)))
    if not service:
        raise HTTPException(404)
    if not auth.has("service.view", service.id):
        raise HTTPException(403, detail="Permission denied for this service")
    # Keep the legacy URL as a compatibility alias; the canonical experience
    # is the POA&M tab embedded in the service workspace.
    from .poam_query import pagination_base as poam_pagination_base
    return RedirectResponse(poam_pagination_base(service.service_key, status_filter, sort_by, page_size)
                            + "&page=" + str(page), status_code=303)


def poam_workbook(entries: list[PoamEntry]) -> Workbook:
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "POA&M"
    sheet.append(["Service ID", "Service", "Type", "Title", "Description", "Finding", "Remediation",
                  "Due Date", "Status", "Ticket", "Created By", "Approved By", "Approved At"])
    for entry in entries:
        sheet.append([entry.service.service_key, entry.service.name, entry.item_type.replace("_", " ").title(),
                      entry.title, entry.description,
                      entry.finding.cve if entry.finding else (entry.policy_finding.finding if entry.policy_finding else None),
                      entry.remediation, excel_datetime(entry.due_date), entry.status.replace("_", " ").title(),
                      entry.ticket, entry.created_by.display_name if entry.created_by else None,
                      entry.approved_by.display_name if entry.approved_by else None, excel_datetime(entry.approved_at)])
    from .exchange import literal
    for row in sheet.iter_rows(min_row=2):
        for cell in row:
            literal(cell, cell.value)
    for column in ("H", "M"):
        for cell in sheet[column][1:]:
            cell.number_format = "yyyy-mm-dd hh:mm"
    format_sheet(sheet)
    return workbook


def scoped_poam_export_entries(db: Session, auth: AuthContext, service_id: int | None = None, status_filter: str = "all", service_term: str = "", due_overdue: bool = False) -> list[PoamEntry]:
    allowed = auth.accessible_service_ids("service.export")
    if allowed == set():
        raise HTTPException(403, detail="Permission denied")
    from .poam_query import poam_export_entries
    service_ids = set(allowed) if allowed is not None else None
    if service_id is not None:
        service_ids = {service_id} if service_ids is None else service_ids & {service_id}
    if service_term:
        service_ids = set(portfolio_service_ids(db, service_ids, service_term))
    return poam_export_entries(db, service_ids, status_filter=status_filter, due_overdue=due_overdue)



@app.get("/poam/export.xlsx")
@queued_export("poams")
def export_all_poams(service: str = "", status_filter: str = "all", due_overdue: bool = False, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    return workbook_response(poam_workbook(scoped_poam_export_entries(db, auth, status_filter=status_filter, service_term=service, due_overdue=due_overdue)), f"cats-poam-{utcnow():%Y%m%d}.xlsx")


@app.get("/poam/services/{service_key}/export.xlsx")
@queued_export("service_poams")
def export_service_poams(service_key: str, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    if not auth.has("service.export", service.id):
        raise HTTPException(403, detail="Permission denied")
    return workbook_response(poam_workbook(scoped_poam_export_entries(db, auth, service.id)),
                             f"cats-{service.service_key}-poam-{utcnow():%Y%m%d}.xlsx")


@app.post("/poam")
def create_poam(
    service_id: int = Form(), item_type: str = Form(), title: str = Form(min_length=3),
    description: str = Form(min_length=3), remediation: str = Form(min_length=3),
    due_date: str = Form(default=""), ticket: str = Form(default=""),
    finding_id: str = Form(default=""), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.id == service_id).options(selectinload(Service.groups)))
    if not service or not auth.has("poam.request", service.id):
        raise HTTPException(403, detail="Permission denied for this service")
    if item_type not in {"vulnerability", "missing_evidence", "missing_requirement", "mitigation"}:
        raise HTTPException(422, detail="Unsupported POA&M item type")
    try:
        parsed_finding_id = int(finding_id) if finding_id.strip() else None
    except ValueError as exc:
        raise HTTPException(422, detail="Finding ID must be a whole number") from exc
    finding = db.get(Finding, parsed_finding_id) if parsed_finding_id else None
    if finding and finding.service_id != service.id:
        raise HTTPException(422, detail="Finding does not belong to the selected service")
    if item_type == "vulnerability" and not finding:
        raise HTTPException(422, detail="A vulnerability POA&M requires a finding ID")
    if finding:
        from .native_vex import finding_excluded
        if db.scalar(select(finding_excluded(finding.id, utcnow()))):
            raise HTTPException(409, detail="Verified VEX Not Affected evidence excludes this finding from new actionable POA&M entries")
    due_date = optional_form_datetime(due_date, "POA&M due date")
    if due_date is not None:
        if due_date <= utcnow():
            raise HTTPException(422, detail="POA&M due date must be in the future")
    entry = PoamEntry(
        service_id=service.id, finding_id=finding.id if finding else None, item_type=item_type,
        title=title.strip(), description=description.strip(), remediation=remediation.strip(),
        due_date=due_date, ticket=ticket.strip() or None, created_by_id=auth.user.id,
    )
    db.add(entry)
    db.flush()
    workflow = WorkflowRequest(
        request_type="poam", service_id=service.id, finding_id=entry.finding_id,
        poam_id=entry.id, requested_by_id=auth.user.id,
        justification=f"{entry.title}\n{entry.description}\nRemediation: {entry.remediation}",
        requested_expires_at=due_date, ticket=entry.ticket,
    )
    db.add(workflow)
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="requested", note="Submitted for Cybersecurity approval"))
    db.flush()
    record_audit(db, auth, "poam.requested", "poam_entry", entry.id, service_id=service.id, item_type=item_type)
    db.commit()
    return RedirectResponse(f"/poam/services/{service.service_key}", status_code=303)


@app.post("/services/{service_key}/mitigations")
def create_mitigation(
    service_key: str, title: str = Form(min_length=3), description: str = Form(min_length=3),
    remediation: str = Form(min_length=3), due_date: str = Form(default=""), ticket: str = Form(default=""),
    finding_id: str = Form(default=""), policy_finding_id: str = Form(default=""), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("poam.request", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.groups)))
    if not service:
        raise HTTPException(404)
    def optional_id(raw: str, label: str):
        if not raw.strip():
            return None
        try:
            return int(raw)
        except ValueError as exc:
            raise HTTPException(422, detail=f"{label} must be a whole number") from exc
    parsed_finding_id = optional_id(finding_id, "Finding ID")
    parsed_policy_id = optional_id(policy_finding_id, "Configuration finding ID")
    if parsed_finding_id and (not (finding := db.get(Finding, parsed_finding_id)) or finding.service_id != service.id):
        raise HTTPException(422, detail="Finding does not belong to this service")
    if parsed_policy_id and (not (policy := db.get(PolicyFinding, parsed_policy_id)) or policy.service_id != service.id):
        raise HTTPException(422, detail="Configuration finding does not belong to this service")
    due = optional_form_datetime(due_date, "Mitigation due date")
    if due and due <= utcnow():
        raise HTTPException(422, detail="Mitigation due date must be in the future")
    entry = PoamEntry(service_id=service.id, finding_id=parsed_finding_id, policy_finding_id=parsed_policy_id,
                      item_type="mitigation", title=title.strip(), description=description.strip(),
                      remediation=remediation.strip(), due_date=due, ticket=ticket.strip() or None,
                      created_by_id=auth.user.id)
    db.add(entry); db.flush()
    workflow = WorkflowRequest(request_type="poam", service_id=service.id, finding_id=parsed_finding_id,
                               policy_finding_id=parsed_policy_id, poam_id=entry.id, requested_by_id=auth.user.id,
                               justification=f"{entry.title}\n{entry.description}\nRemediation: {entry.remediation}",
                               requested_expires_at=due, ticket=entry.ticket)
    db.add(workflow); db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="requested",
                                         note="Mitigation submitted for Cybersecurity approval"))
    record_audit(db, auth, "mitigation.requested", "poam_entry", entry.id, service_id=service.id)
    db.commit()
    return RedirectResponse(f"/services/{service.service_key}", status_code=303)


def scoped_poam(db: Session, auth: AuthContext, poam_id: int, permission: str = "service.view") -> PoamEntry:
    entry = db.scalar(select(PoamEntry).where(PoamEntry.id == poam_id).options(
        selectinload(PoamEntry.service).selectinload(Service.groups), selectinload(PoamEntry.finding), selectinload(PoamEntry.policy_finding),
        selectinload(PoamEntry.created_by), selectinload(PoamEntry.approved_by),
    ))
    if not entry:
        raise HTTPException(404)
    if not auth.has(permission, entry.service_id):
        raise HTTPException(403, detail="Permission denied for this POA&M")
    return entry


@app.get("/poam/entries/{poam_id}", response_class=HTMLResponse)
def poam_entry_page(poam_id: int, request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    entry = scoped_poam(db, auth, poam_id)
    history = db.scalars(select(PoamHistory).where(PoamHistory.poam_id == entry.id).options(
        selectinload(PoamHistory.actor)
    ).order_by(PoamHistory.created_at.desc())).all()
    pending_change = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.poam_id == entry.id, WorkflowRequest.status == "pending",
        WorkflowRequest.request_type.in_(["poam_update", "poam_complete", "poam_reopen"]),
    ))
    return templates.TemplateResponse(request, "poam_entry.html", page_context(
        auth, entry=entry, history=history, pending_change=pending_change,
        can_change=auth.has("poam.request", entry.service_id), now=utcnow(),
        is_overdue=bool(entry.status == "active" and entry.due_date and aware(entry.due_date) < utcnow()),
    ))


def create_poam_change(db: Session, auth: AuthContext, entry: PoamEntry, change_type: str, proposed: dict, justification: str):
    pending = db.scalar(select(WorkflowRequest.id).where(
        WorkflowRequest.poam_id == entry.id, WorkflowRequest.status == "pending",
        WorkflowRequest.request_type.in_(["poam_update", "poam_complete", "poam_reopen"]),
    ))
    if pending:
        raise HTTPException(409, detail="A POA&M change is already pending approval")
    workflow = WorkflowRequest(
        request_type=f"poam_{change_type}", service_id=entry.service_id, finding_id=entry.finding_id,
        policy_finding_id=entry.policy_finding_id,
        poam_id=entry.id, requested_by_id=auth.user.id, justification=justification,
    )
    db.add(workflow)
    db.flush()
    db.add(PoamChangeRequest(workflow_id=workflow.id, poam_id=entry.id, change_type=change_type, proposed=proposed))
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action=f"{change_type}_requested", note=justification, detail=proposed))
    record_audit(db, auth, f"poam.{change_type}_requested", "poam_entry", entry.id, service_id=entry.service_id)
    db.commit()


@app.post("/poam/entries/{poam_id}/update")
def request_poam_update(
    poam_id: int, title: str = Form(min_length=3), description: str = Form(min_length=3),
    remediation: str = Form(min_length=3), due_date: str = Form(default=""),
    ticket: str = Form(default=""), reason: str = Form(min_length=3), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id, "poam.request")
    due_date = optional_form_datetime(due_date, "POA&M due date")
    proposed = {"title": title.strip(), "description": description.strip(), "remediation": remediation.strip(),
                "due_date": due_date.isoformat() if due_date else None, "ticket": ticket.strip() or None}
    create_poam_change(db, auth, entry, "update", proposed, reason.strip())
    return RedirectResponse(f"/poam/entries/{entry.id}", status_code=303)


@app.post("/poam/entries/{poam_id}/complete")
def request_poam_completion(
    poam_id: int, closure_note: str = Form(min_length=3), evidence_reference: str = Form(min_length=3),
    csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id, "poam.request")
    if entry.status != "active":
        raise HTTPException(409, detail="Only active POA&M entries can be completed")
    proposed = {"closure_note": closure_note.strip(), "evidence_reference": evidence_reference.strip()}
    create_poam_change(db, auth, entry, "complete", proposed, closure_note.strip())
    return RedirectResponse(f"/poam/entries/{entry.id}", status_code=303)


@app.post("/poam/entries/{poam_id}/reopen")
def request_poam_reopen(
    poam_id: int, reason: str = Form(min_length=3), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id, "poam.request")
    if entry.status != "completed":
        raise HTTPException(409, detail="Only completed POA&M entries can be reopened")
    create_poam_change(db, auth, entry, "reopen", {}, reason.strip())
    return RedirectResponse(f"/poam/entries/{entry.id}", status_code=303)


@app.post("/poam/entries/{poam_id}/comments")
def add_poam_comment(
    poam_id: int, comment: str = Form(min_length=3), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id)
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="comment", note=comment.strip()))
    record_audit(db, auth, "poam.comment_added", "poam_entry", entry.id, service_id=entry.service_id)
    db.commit()
    return RedirectResponse(f"/poam/entries/{entry.id}", status_code=303)


def _missing_evidence_key(row: dict) -> tuple[str, str, str]:
    return (str(row.get("type") or "Other").strip().lower(), str(row.get("item") or row.get("reference") or row.get("name") or row.get("image") or row.get("chart") or row.get("resource") or "").strip(), str(row.get("source_file") or row.get("source_path") or row.get("filepath") or row.get("file") or row.get("chart_path") or row.get("values_file") or row.get("template") or row.get("provenance") or row.get("source") or row.get("resource_path") or "").strip())


def _evidence_source_key(value: object, field: str, overview: dict) -> tuple[str, str, str] | None:
    """Use the same normalization as the displayed Missing Evidence table."""
    if field == "skipped_images":
        rows = normalize_overview({"images": overview.get("images") or overview.get("container_images") or []},
                                  skipped_images=[value])["missing_evidence"]
    elif field == "skipped_charts":
        rows = normalize_overview({}, skipped_charts=[value])["missing_evidence"]
    elif field == "dependencies":
        rows = normalize_overview({"dependencies": [value]})["missing_evidence"]
    else:
        rows = normalize_overview({"missing_evidence": [value]})["missing_evidence"]
    return _missing_evidence_key(rows[0]) if rows else None


def _current_removable_evidence_keys(payload: dict, complete: bool) -> set[tuple[str, str, str]]:
    overview = payload.get("service_overview") or {}
    if not isinstance(overview, dict):
        overview = {}
    keys = set()
    for container, field in ((overview, "missing_evidence"), (overview, "evidence"),
                             (payload, "skipped_images"), (payload, "skipped_charts")):
        values = container.get(field)
        if not isinstance(values, list):
            continue
        for value in values:
            key = _evidence_source_key(value, field, overview)
            if key:
                keys.add(key)
    from .helm_coverage import coverage_gaps
    mandatory = {_missing_evidence_key(row) for row in coverage_gaps(overview)}
    if not complete and not keys and not mandatory:
        keys.add(("other", "Assessment", ""))
    for value in overview.get("dependencies") or []:
        key = _evidence_source_key(value, "dependencies", overview)
        if key:
            keys.add(key)
    return keys - mandatory


@app.post("/services/{service_key}/missing-evidence/remove")
def remove_missing_evidence(
    request: Request,
    service_key: str, evidence_type: str = Form(), item: str = Form(), source_file: str = Form(default=""),
    csrf_token: str = Form(), execution_id: int | None = Form(default=None),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.executions)))
    if not service:
        raise HTTPException(404)
    if not auth.has("evidence.remove", service.id):
        raise HTTPException(403, detail="Permission denied")
    latest = max(service.executions, key=lambda execution: (aware(execution.scanned_at), execution.id), default=None)
    def stale():
        if _api_error_request(request):
            raise HTTPException(409, detail="That evidence observation is no longer current. The service evidence has changed since this page was loaded.")
        return RedirectResponse(f"/services/{service.service_key}?overview=true&evidence_notice=stale", status_code=303)
    if latest and execution_id is not None and latest.id != execution_id:
        return stale()
    if not latest or not isinstance(latest.raw_payload, dict):
        return stale()
    payload = dict(latest.raw_payload)
    overview = dict(payload.get("service_overview") or {})
    target = (str(evidence_type).strip().lower(), str(item).strip(), str(source_file).strip())
    displayed = normalize_overview(overview, skipped_images=payload.get("skipped_images") or [],
                                   skipped_charts=payload.get("skipped_charts") or [],
                                   incomplete=not latest.complete)["missing_evidence"]
    if (target not in {_missing_evidence_key(row) for row in displayed}
            or target not in _current_removable_evidence_keys(payload, latest.complete)):
        return stale()
    removed = False
    # The assessment-level row is a derived observation used only when an
    # incomplete execution has no concrete evidence item.  It has no list
    # entry to delete, so removing it resolves the current execution's
    # incomplete state.  A future execution is authoritative and can recreate
    # the row if it is incomplete again.
    if target == ("other", "Assessment", "") and target in _current_removable_evidence_keys(payload, latest.complete):
        latest.complete = True
        payload["incomplete"] = False
        removed = True
    for container, field in ((overview, "missing_evidence"), (overview, "evidence"),
                             (overview, "dependencies"), (payload, "skipped_images"), (payload, "skipped_charts")):
        values = container.get(field)
        if not isinstance(values, list):
            continue
        kept = []
        for value in values:
            candidate = _evidence_source_key(value, field, overview)
            if candidate == target:
                removed = True
            else:
                kept.append(value)
        container[field] = kept
    if not removed:
        return stale()
    payload["service_overview"] = overview
    latest.raw_payload = payload
    record_audit(db, auth, "missing_evidence.removed", "service", service.id,
                 service_id=service.id, evidence_type=evidence_type, item=item, source_file=source_file)
    db.commit()
    return RedirectResponse(f"/services/{service.service_key}?overview=true", status_code=303)


def _safe_remediation_return(value: str, fallback: str) -> str:
    """Accept only local remediation/service paths supplied by our forms."""
    raw = (value or "").strip()
    if not raw or raw.startswith("//"):
        return fallback
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith(("/remediations", "/services/")):
        return fallback
    if parsed.path.startswith("/services/") and "remediations=true" not in parsed.query:
        return fallback
    return raw


@app.post("/poam/entries/{poam_id}/revoke")
def revoke_poam_entry(poam_id: int, return_to: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id, "poam.review")
    if entry.status not in {"active", "pending"}:
        raise HTTPException(409, detail="Only active or pending remediation entries can be revoked")
    entry.status = "revoked"
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="revoked", note="Revoked by authorized reviewer"))
    record_audit(db, auth, "poam.revoked", "poam_entry", entry.id, service_id=entry.service_id)
    db.commit()
    fallback = f"/services/{entry.service.service_key}?remediations=true&tab={'mitigations' if entry.item_type == 'mitigation' else 'poams'}"
    return RedirectResponse(_safe_remediation_return(return_to, fallback), status_code=303)


@app.post("/poam/entries/{poam_id}/close")
def close_poam_entry(poam_id: int, return_to: str = Form(default=""), closure_note: str = Form(default="Closed by authorized reviewer"), csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    check_csrf(auth, csrf_token)
    entry = scoped_poam(db, auth, poam_id, "poam.review")
    if entry.status != "active":
        raise HTTPException(409, detail="Only active remediation entries can be closed")
    entry.status = "completed"
    db.add(PoamHistory(poam_id=entry.id, actor_user_id=auth.user.id, action="completed", note=closure_note.strip()[:2000] or "Closed by authorized reviewer"))
    record_audit(db, auth, "poam.completed", "poam_entry", entry.id, service_id=entry.service_id)
    db.commit()
    fallback = f"/services/{entry.service.service_key}?remediations=true&tab={'mitigations' if entry.item_type == 'mitigation' else 'poams'}"
    return RedirectResponse(_safe_remediation_return(return_to, fallback), status_code=303)


@app.post("/exceptions/{exception_id}/revoke")
def revoke_exception(
    exception_id: int, return_to: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("exception.revoke", scoped=True)),
):
    check_csrf(auth, csrf_token)
    record = db.get(ExceptionRecord, exception_id)
    if not record:
        raise HTTPException(404)
    if record.revoked_at is not None:
        raise HTTPException(409, detail="Exception is already revoked")
    record.revoked_at = utcnow()
    record_audit(db, auth, "exception.revoked", "exception", record.id, service_id=record.finding.service_id)
    db.commit()
    fallback = f"/services/{record.finding.service.service_key}?remediations=true&tab=exceptions"
    return RedirectResponse(_safe_remediation_return(return_to, fallback), status_code=303)


@app.post("/policy-exceptions/{policy_exception_id}/revoke")
def revoke_policy_exception(
    policy_exception_id: int, return_to: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    record = db.scalar(select(PolicyExceptionRecord).where(
        PolicyExceptionRecord.id == policy_exception_id
    ).options(selectinload(PolicyExceptionRecord.policy_finding).selectinload(PolicyFinding.service)))
    if not record:
        raise HTTPException(404)
    if not auth.has("exception.revoke", record.policy_finding.service_id):
        raise HTTPException(403, detail="Permission denied")
    if record.revoked_at is not None:
        raise HTTPException(409, detail="Exception is already revoked")
    record.revoked_at = utcnow()
    record_audit(db, auth, "exception.revoked", "policy_exception", record.id,
                 service_id=record.policy_finding.service_id, finding_type="configuration")
    db.commit()
    fallback = f"/services/{record.policy_finding.service.service_key}?remediations=true&tab=exceptions"
    return RedirectResponse(_safe_remediation_return(return_to, fallback), status_code=303)


@app.post("/services/{service_key}/archive")
def request_archive(
    service_key: str, reason: str = Form(min_length=3), ticket: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("archive.request", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.archive_events)))
    if not service:
        raise HTTPException(404)
    if archive_state(service):
        raise HTTPException(409, detail="Service is already archived")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.request_type == "archive", WorkflowRequest.service_id == service.id,
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="An archive request is already pending")
    workflow = WorkflowRequest(request_type="archive", service_id=service.id,
                               requested_by_id=auth.user.id, justification=reason, ticket=ticket or None)
    db.add(workflow)
    db.flush()
    record_audit(db, auth, "archive.requested", "workflow_request", workflow.id, service_id=service.id)
    db.commit()
    return RedirectResponse(f"/services/{service.service_key}", status_code=303)


def _service_image_for_action(db: Session, service_key: str, image_id: int) -> tuple[Service, ServiceImage]:
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.images)))
    image = db.scalar(select(ServiceImage).where(ServiceImage.id == image_id, ServiceImage.service_id == service.id if service else False)) if service else None
    if not service or not image:
        raise HTTPException(404, detail="Container image was not found")
    return service, image


@app.post("/services/{service_key}/scan-schedule")
def save_service_scan_schedule(service_key: str, csrf_token: str = Form(), cadence: str = Form(),
    timezone: str = Form("UTC"), weekday: int = Form(0), time_of_day: str | None = Form(None),
    weekdays: list[int] | None = Form(None), monthly_mode: str = Form("weekday"),
    week_of_month: int = Form(1), day_of_month: int = Form(1), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.edit", scoped=True))):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404, detail="Service was not found")
    schedule = service_scan_schedule.configure_schedule(db, service, auth, cadence, timezone, weekday,
        time_of_day=time_of_day, weekdays=weekdays, monthly_mode=monthly_mode,
        week_of_month=week_of_month, day_of_month=day_of_month)
    record_audit(db, auth, "service.scan_schedule_changed", "service", service.id,
                 service_id=service.id, cadence=cadence, timezone=timezone, weekday=schedule["weekday"],
                 recurrence={key: schedule[key] for key in
                             ("time_of_day", "weekdays", "monthly_mode", "week_of_month", "day_of_month")})
    db.commit()
    return RedirectResponse(f"/services/{service_key}?overview=true&schedule_saved=1#scan-schedule", status_code=303)


@app.post("/services/{service_key}/images/{image_id}/remove")
def request_image_removal(
    service_key: str, image_id: int, reason: str = Form(min_length=3), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("archive.request", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service, image = _service_image_for_action(db, service_key, image_id)
    if image.lifecycle_status != "active":
        raise HTTPException(409, detail="Only an active image can be removed")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.service_image_id == image.id,
        WorkflowRequest.request_type == "image_remove",
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="An image-removal request is already pending")
    workflow = WorkflowRequest(
        request_type="image_remove", service_id=service.id, service_image_id=image.id,
        requested_by_id=auth.user.id, justification=reason.strip(),
    )
    db.add(workflow)
    db.flush()
    record_audit(db, auth, "image_removal.requested", "workflow_request", workflow.id,
                 service_id=service.id, image_id=image.id, image=image.image_reference, reason=reason.strip())
    db.commit()
    return RedirectResponse("/requests", status_code=303)


@app.post("/services/{service_key}/images/{image_id}/replace")
def request_image_replacement(
    service_key: str, image_id: int, replacement_reference: str = Form(min_length=1), reason: str = Form(min_length=3),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("archive.request", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service, image = _service_image_for_action(db, service_key, image_id)
    if image.lifecycle_status != "active":
        raise HTTPException(409, detail="Only an active image can be replaced")
    replacement_reference = replacement_reference.strip()
    if replacement_reference == image.image_reference:
        raise HTTPException(422, detail="Replacement image must be different from the current image")
    pending = db.scalar(select(WorkflowRequest).where(
        WorkflowRequest.service_image_id == image.id,
        WorkflowRequest.request_type == "image_replace",
        WorkflowRequest.status == "pending",
    ))
    if pending:
        raise HTTPException(409, detail="An image-replacement request is already pending")
    workflow = WorkflowRequest(
        request_type="image_replace", service_id=service.id, service_image_id=image.id,
        replacement_reference=replacement_reference, requested_by_id=auth.user.id,
        justification=reason.strip(),
    )
    db.add(workflow)
    db.flush()
    record_audit(db, auth, "image_replacement.requested", "workflow_request", workflow.id,
                 service_id=service.id, image_id=image.id, image=image.image_reference,
                 replacement=replacement_reference, reason=reason.strip())
    db.commit()
    return RedirectResponse("/requests", status_code=303)


@app.post("/services/{service_key}/restore")
def restore_service(
    service_key: str, reason: str = Form(min_length=3), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("service.restore", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).options(selectinload(Service.archive_events)))
    if not service:
        raise HTTPException(404)
    if not archive_state(service):
        raise HTTPException(409, detail="Service is not archived")
    db.add(ServiceArchiveEvent(service=service, action="restore", reason=reason, performed_by=auth.user.username))
    record_audit(db, auth, "service.restored", "service", service.id, service_id=service.id, reason=reason)
    db.commit()
    return RedirectResponse(f"/services/{service_key}", status_code=303)


@app.post("/services/{service_key}/delete")
def delete_service(
    service_key: str, confirmation: str = Form(), reason: str = Form(min_length=3),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.delete", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key).with_for_update().options(
        selectinload(Service.archive_events)
    ))
    if not service:
        raise HTTPException(404)
    if db.scalar(select(cyber_approvals.CyberApproval.id).where(
        cyber_approvals.CyberApproval.service_id == service.id).limit(1)):
        raise HTTPException(409, detail="This service has retained Cyber approval records. Archive it to preserve its approval history.")
    if confirmation != f"delete {service.name}":
        raise HTTPException(422, detail="Type delete followed by the exact service name to confirm")
    if db.scalar(select(topic_intake_models.TopicProject.id).where(topic_intake_models.TopicProject.service_id == service.id)):
        raise HTTPException(409, detail="This service has a GitLab project binding and retained Discovery evidence. Archive it to preserve that history.")
    if db.scalar(select(DurableJob.id).where(DurableJob.service_id == service.id, DurableJob.status.in_(["queued", "running"]))):
        raise HTTPException(409, detail="Wait for active background jobs to finish or cancel queued plans/exports before deletion")
    patch_jobs = db.scalars(select(PatchExecution).where(PatchExecution.service_id == service.id)).all()
    remediation_jobs = db.scalars(select(RemediationExecution).where(RemediationExecution.service_id == service.id)).all()
    remediation_ids = [job.id for job in remediation_jobs]
    if any(job.status in {"queued", "running"} or getattr(job, "verification_status", "") in {"queued", "running"} for job in [*patch_jobs, *remediation_jobs]) or (remediation_ids and db.scalar(select(DeliveryAttempt.id).where(DeliveryAttempt.remediation_id.in_(remediation_ids), DeliveryAttempt.status.in_(["queued", "running"])))):
        raise HTTPException(409, detail="Wait for active patch, remediation and delivery jobs to finish before deleting this service")
    if db.scalar(select(DeploymentValidationRun.id).where(DeploymentValidationRun.service_id == service.id, DeploymentValidationRun.status.in_(["QUEUED", "RUNNING"]))) or db.scalar(select(ServiceImage.id).where(ServiceImage.service_id == service.id, ServiceImage.scan_status.in_(["queued", "scanning"]))):
        raise HTTPException(409, detail="Wait for active service scans and validation to finish before deletion")
    artifact_submissions.clear_service_submissions(db, service.id)
    job_directories = [(PATCH_JOB_ROOT, job.job_key) for job in patch_jobs] + [(REMEDIATION_JOB_ROOT, job.job_key) for job in remediation_jobs]
    for root, key in job_directories:
        target = (root / key).resolve()
        if target.parent != root.resolve() or (root / key).is_symlink():
            raise HTTPException(409, detail="Unsafe stored job path; service was not deleted")
    from .models import (BundlePreview, DependencyWatchlistMatch, OidcClaimMapping, ServiceMetadata, InventoryRecord, ExchangePreview, ServiceTransferProvenance, FindingClassification, FindingClassificationState, FindingClassificationChange, ServicePosture)
    db.execute(delete(BundlePreview).where(BundlePreview.target_key == service.service_key))
    if remediation_ids:
        db.execute(delete(DeliveryAttempt).where(DeliveryAttempt.remediation_id.in_(remediation_ids)))
    for model in (DependencyWatchlistMatch, OidcClaimMapping, ServiceMetadata, InventoryRecord, ExchangePreview, ServiceTransferProvenance, FindingClassification, FindingClassificationState, FindingClassificationChange, ServicePosture, service_scan_schedule.ServiceScanSchedule, oci_models.OCIServicePullAccess):
        db.execute(delete(model).where(model.service_id == service.id))
    finding_ids = list(db.scalars(select(Finding.id).where(Finding.service_id == service.id)))
    policy_finding_ids = list(db.scalars(select(PolicyFinding.id).where(PolicyFinding.service_id == service.id)))
    poam_ids = list(db.scalars(select(PoamEntry.id).where(PoamEntry.service_id == service.id)))
    if poam_ids:
        db.execute(delete(PoamChangeRequest).where(PoamChangeRequest.poam_id.in_(poam_ids)))
        db.execute(delete(PoamHistory).where(PoamHistory.poam_id.in_(poam_ids)))
    db.execute(delete(WorkflowRequest).where(WorkflowRequest.service_id == service.id))
    from .models import WorkflowImportBatch
    db.execute(delete(WorkflowImportBatch).where(WorkflowImportBatch.service_id == service.id))
    db.execute(delete(PoamEntry).where(PoamEntry.service_id == service.id))
    if finding_ids:
        db.execute(delete(FindingObservation).where(FindingObservation.finding_id.in_(finding_ids)))
        db.execute(delete(ExceptionRecord).where(ExceptionRecord.finding_id.in_(finding_ids)))
        db.execute(delete(Finding).where(Finding.id.in_(finding_ids)))
    if policy_finding_ids:
        db.execute(delete(PolicyExceptionRecord).where(PolicyExceptionRecord.policy_finding_id.in_(policy_finding_ids)))
        db.execute(delete(PolicyFinding).where(PolicyFinding.id.in_(policy_finding_ids)))
    db.execute(delete(access_requests.ServiceAccessRequest).where(access_requests.ServiceAccessRequest.service_id == service.id))
    db.execute(delete(project_credentials.ProjectCredential).where(project_credentials.ProjectCredential.service_id == service.id))
    runtime_models.forget_service(db, service.id)
    db.execute(delete(UserRoleAssignment).where(UserRoleAssignment.service_id == service.id))
    db.execute(delete(RemediationExecution).where(RemediationExecution.service_id == service.id))
    db.execute(delete(PatchExecution).where(PatchExecution.service_id == service.id))
    db.execute(delete(DeploymentValidationRun).where(DeploymentValidationRun.service_id == service.id))
    artifact_ids = list(db.scalars(select(ServiceArtifact.id).where(ServiceArtifact.service_id == service.id)))
    if artifact_ids:
        db.execute(delete(ServiceChartAssessmentValues).where(ServiceChartAssessmentValues.artifact_id.in_(artifact_ids)))
        db.execute(delete(ServiceArtifactRevision).where(ServiceArtifactRevision.artifact_id.in_(artifact_ids)))
        db.execute(delete(ServiceArtifact).where(ServiceArtifact.id.in_(artifact_ids)))
    from .models import DependencyProjection, DependencyProjectionRow, ExecutionSummary
    deleted_execution_ids = select(Execution.id).where(Execution.service_id == service.id)
    # Fence removed service work and remove references before retained evidence.
    # Portfolio exports retain their frozen scope and fail access after deletion.
    db.execute(delete(DurableJob).where(or_(DurableJob.service_id == service.id,
        DurableJob.source_execution_id.in_(deleted_execution_ids))))
    # SQLite deployments may disable foreign-key cascades; derived evidence
    # must still be removed alongside its authoritative executions.
    from .models import ExecutionOverview
    for derived_model in (DependencyProjectionRow, DependencyProjection, ExecutionSummary, ExecutionOverview):
        db.execute(delete(derived_model).where(derived_model.execution_id.in_(deleted_execution_ids)))
    db.execute(delete(Execution).where(Execution.service_id == service.id))
    service.current_version_id = None
    db.flush()
    db.execute(delete(ServiceVersion).where(ServiceVersion.service_id == service.id))
    db.execute(delete(ServiceImage).where(ServiceImage.service_id == service.id))
    db.execute(delete(ServiceArchiveEvent).where(ServiceArchiveEvent.service_id == service.id))
    db.add(ServiceDeletionAudit(service_key=service.service_key, service_name=service.name,
                                reason=reason, deleted_by=auth.user.username))
    record_audit(db, auth, "service.deleted", "service", service.id, service_key=service.service_key, reason=reason)
    # Remove retained local outputs before committing; errors roll back database deletion.
    for root, key in job_directories:
        target = root / key
        if target.exists():
            shutil.rmtree(target)
    db.delete(service)
    db.commit()
    return RedirectResponse("/?deleted=1", status_code=303)


@app.get("/requests", response_class=HTMLResponse)
def requests_page(request: Request, request_type: str = "all", batch_id: int | None = None, db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    allowed = auth.accessible_service_ids("service.view")
    query = select(WorkflowRequest).options(
        selectinload(WorkflowRequest.service), selectinload(WorkflowRequest.finding),
        selectinload(WorkflowRequest.finding).selectinload(Finding.exceptions),
        selectinload(WorkflowRequest.policy_finding).selectinload(PolicyFinding.exceptions),
        selectinload(WorkflowRequest.requested_by), selectinload(WorkflowRequest.reviewed_by),
        selectinload(WorkflowRequest.service_image), selectinload(WorkflowRequest.poam),
        selectinload(WorkflowRequest.import_batch), selectinload(WorkflowRequest.bulk_group),
    ).order_by(WorkflowRequest.created_at.desc())
    if allowed is not None:
        query = query.where(WorkflowRequest.service_id.in_(allowed))
    if batch_id is not None:
        query = query.where(WorkflowRequest.import_batch_id == batch_id)
    if request_type == "poam":
        query = query.where(WorkflowRequest.request_type.like("poam%"))
    elif request_type in {"exception", "archive"}:
        query = query.where(WorkflowRequest.request_type == request_type)
    elif request_type != "all":
        raise HTTPException(422, detail="Unknown request filter")
    workflows = db.scalars(query).all()
    if batch_id is not None and not workflows:
        raise HTTPException(404, detail="Import batch not found")
    from .review_imports import batch_summaries
    import_batches = batch_summaries(workflows)
    now = utcnow()
    workflow_statuses = {}
    for item in workflows:
        display_status = item.status
        exception_subject = item.finding or item.policy_finding
        if item.request_type == "exception" and item.status == "approved" and exception_subject:
            matching = [exception for exception in exception_subject.exceptions
                        if item.reviewed_at and aware(exception.created_at) >= aware(item.reviewed_at)]
            exception = max(matching, key=lambda value: aware(value.created_at), default=None)
            if exception and exception.revoked_at:
                display_status = "revoked"
            elif exception and aware(exception.expires_at) <= now:
                display_status = "expired"
        workflow_statuses[item.id] = display_status
    return templates.TemplateResponse(request, "requests.html", page_context(
        auth, workflows=workflows if batch_id is not None else [item for item in workflows if not item.import_batch_id],
        workflow_statuses=workflow_statuses, request_type_filter=request_type,
        import_batches=import_batches, selected_import_batch=import_batches[0] if batch_id is not None else None,
    ))


@app.post("/requests/{workflow_id}/review")
def review_request(
    workflow_id: int, decision: str = Form(), review_reason: str = Form(default=""),
    apply_bulk: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_user),
):
    check_csrf(auth, csrf_token)
    workflow = db.get(WorkflowRequest, workflow_id)
    if not workflow:
        raise HTTPException(404)
    permission = "poam.review" if workflow.request_type.startswith("poam") else {
        "exception": "exception.review", "archive": "archive.review",
        "image_remove": "archive.review", "image_replace": "archive.review",
    }.get(workflow.request_type, "archive.review")
    if not auth.has(permission, workflow.service_id):
        raise HTTPException(403, detail="Permission denied")
    if workflow.status != "pending":
        raise HTTPException(409, detail="Request has already been reviewed")
    if workflow.requested_by_id == auth.user.id:
        raise HTTPException(409, detail="Requesters cannot approve or reject their own requests")
    if decision not in {"approved", "rejected"}:
        raise HTTPException(422, detail="Decision must be approved or rejected")
    if decision == "rejected" and len(review_reason.strip()) < 3:
        raise HTTPException(422, detail="A rejection reason is required")
    if decision == "approved" and workflow.bulk_group_id and apply_bulk != "yes":
        raise HTTPException(422, detail="Confirm the group-wide exception scope before approving")
    if decision == "approved" and workflow.request_type == "exception" and workflow.import_batch_id:
        source = db.get(PolicyFinding, workflow.policy_finding_id) if workflow.policy_finding_id else db.get(Finding, workflow.finding_id)
        if not source or source.service_id != workflow.service_id or not source.active:
            raise HTTPException(409, detail="Imported exception target is no longer active in this service")
        if active_exception(source, utcnow()):
            raise HTTPException(409, detail="An approved exception is already active for this finding; revoke or let it expire before approving another")
        if not workflow.requested_expires_at or aware(workflow.requested_expires_at) <= utcnow():
            raise HTTPException(409, detail="Requested exception expiration has passed; submit a new request")
    claimed = db.execute(update(WorkflowRequest).where(WorkflowRequest.id == workflow.id,
        WorkflowRequest.status == "pending").values(status=decision), execution_options={"synchronize_session": False})
    if claimed.rowcount != 1:
        raise HTTPException(409, detail="Request has already been reviewed")
    workflow.status = decision
    workflow.reviewed_by_id = auth.user.id
    workflow.review_reason = review_reason.strip() or None
    workflow.reviewed_at = utcnow()
    if workflow.request_type == "poam" and workflow.poam_id:
        poam = db.get(PoamEntry, workflow.poam_id)
        if not poam:
            raise HTTPException(409, detail="POA&M entry is missing")
        poam.status = "active" if decision == "approved" else "rejected"
        if decision == "approved":
            poam.approved_by_id = auth.user.id
            poam.approved_at = workflow.reviewed_at
        db.add(PoamHistory(poam_id=poam.id, actor_user_id=auth.user.id, action=decision,
                           note=workflow.review_reason, detail={"request_type": "creation"}))
    elif workflow.request_type in {"poam_update", "poam_complete", "poam_reopen"} and workflow.poam_id:
        poam = db.get(PoamEntry, workflow.poam_id)
        change = db.scalar(select(PoamChangeRequest).where(PoamChangeRequest.workflow_id == workflow.id))
        if not poam or not change:
            raise HTTPException(409, detail="POA&M change request is missing")
        if decision == "approved":
            if change.change_type == "update":
                for field in ("title", "description", "remediation", "ticket"):
                    setattr(poam, field, change.proposed.get(field))
                raw_due = change.proposed.get("due_date")
                poam.due_date = datetime.fromisoformat(raw_due) if raw_due else None
                if "supplemental_fields" in change.proposed:
                    poam.supplemental_fields = change.proposed["supplemental_fields"]
            elif change.change_type == "complete":
                poam.status = "completed"
            elif change.change_type == "reopen":
                poam.status = "active"
            poam.approved_by_id = auth.user.id
            poam.approved_at = workflow.reviewed_at
        db.add(PoamHistory(poam_id=poam.id, actor_user_id=auth.user.id,
                           action=f"{change.change_type}_{decision}", note=workflow.review_reason,
                           detail=change.proposed))
    if decision == "approved" and workflow.request_type == "exception":
        from .imported_services import imported_service_predicate
        bulk_service_ids = None
        if workflow.bulk_group_id and apply_bulk == "yes":
            bulk_service_ids = db.scalars(select(ServiceGroup.service_id).where(
                ServiceGroup.group_id == workflow.bulk_group_id
            )).all()
        if workflow.policy_finding_id:
            source = db.get(PolicyFinding, workflow.policy_finding_id)
            query = select(PolicyFinding).options(selectinload(PolicyFinding.exceptions)).where(
                PolicyFinding.identity_key == source.identity_key,
                PolicyFinding.active.is_(True),
                ~imported_service_predicate(PolicyFinding.service_id),
            )
            if bulk_service_ids is not None:
                query = query.where(PolicyFinding.service_id.in_(bulk_service_ids))
            elif workflow.import_batch_id:
                query = query.where(PolicyFinding.id == workflow.policy_finding_id, PolicyFinding.service_id == workflow.service_id)
            for target in db.scalars(query).all():
                if auth.has('exception.review', target.service_id) and not active_exception(target, utcnow()):
                    db.add(PolicyExceptionRecord(
                        policy_finding_id=target.id,
                        justification=workflow.justification, approved_by=auth.user.username,
                        expires_at=workflow.requested_expires_at, ticket=workflow.ticket,
                    ))
        else:
            source = db.get(Finding, workflow.finding_id)
            query = select(Finding).options(selectinload(Finding.exceptions)).where(
                Finding.cve == source.cve, Finding.active.is_(True),
                ~imported_service_predicate(Finding.service_id),
            )
            if bulk_service_ids is not None:
                query = query.where(Finding.service_id.in_(bulk_service_ids))
            elif workflow.import_batch_id:
                query = query.where(Finding.id == workflow.finding_id, Finding.service_id == workflow.service_id)
            for target in db.scalars(query).all():
                if auth.has('exception.review', target.service_id) and not active_exception(target, utcnow()):
                    db.add(ExceptionRecord(
                        finding_id=target.id, justification=workflow.justification,
                        approved_by=auth.user.username, expires_at=workflow.requested_expires_at,
                        ticket=workflow.ticket,
                    ))
    elif decision == "approved" and workflow.request_type == "archive":
        service = db.scalar(select(Service).where(Service.id == workflow.service_id).options(selectinload(Service.archive_events)))
        if archive_state(service):
            raise HTTPException(409, detail="Service is already archived")
        db.add(ServiceArchiveEvent(
            service_id=workflow.service_id, action="archive", reason=workflow.justification,
            performed_by=auth.user.username, ticket=workflow.ticket,
        ))
    elif decision == "approved" and workflow.request_type in {"image_remove", "image_replace"}:
        image = db.get(ServiceImage, workflow.service_image_id) if workflow.service_image_id else None
        if not image:
            raise HTTPException(409, detail="The requested service image no longer exists")
        image.lifecycle_status = "removed" if workflow.request_type == "image_remove" else "replaced"
        image.lifecycle_reason = workflow.justification
        image.approved_by_id = auth.user.id
        image.updated_at = utcnow()
        if workflow.request_type == "image_replace":
            replacement_reference = (workflow.replacement_reference or "").strip()
            if not replacement_reference:
                raise HTTPException(422, detail="Replacement image reference is missing")
            replacement = ServiceImage(
                service_id=workflow.service_id, image_reference=replacement_reference,
                lifecycle_status="active", replacement_of_id=image.id,
                lifecycle_reason=workflow.justification,
                requested_by_id=workflow.requested_by_id, approved_by_id=auth.user.id,
            )
            db.add(replacement)
            db.flush()
        _reconcile_image_scope(db, image.service, image.image_reference, set(), workflow.reviewed_at or utcnow())
        record_audit(db, auth,
                     "image_removed" if workflow.request_type == "image_remove" else "image_replaced",
                     "service_image", image.id, service_id=workflow.service_id,
                     image=image.image_reference, replacement=workflow.replacement_reference,
                     reason=workflow.justification)
    record_audit(db, auth, f"{workflow.request_type}.{decision}", "workflow_request", workflow.id,
                 service_id=workflow.service_id, review_reason=workflow.review_reason)
    db.commit()
    return RedirectResponse(f"/requests?batch_id={workflow.import_batch_id}" if workflow.import_batch_id else "/requests", status_code=303)


@app.get("/audit")
def audit_legacy_page(auth: AuthContext = Depends(require_permission("audit.view"))):
    return RedirectResponse("/admin/audit", status_code=303)


@app.get("/admin/audit", response_class=HTMLResponse)
def audit_page(request: Request, group_id: str = "", show: int = 10, page: int = 1, page_size: int = 10, action: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("audit.view"))):
    groups = manageable_groups(db, auth) if auth.has("config.manage") else []
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth) if groups else None
    configuration = get_configuration(db, selected_group_id)
    # Logging level is a runtime setting owned by the global Audit Policy.
    # Keep retention/integration group-aware, but always show the global level.
    configuration["log_level"] = get_global_configuration(db).get("log_level", configuration.get("log_level", "INFO"))
    try:
        retention_days = int(configuration.get("audit_retention_days", "365") or "365")
    except ValueError:
        retention_days = 365
    from .activity_queries import global_activity_page
    cutoff = utcnow() - timedelta(days=retention_days) if retention_days > 0 else None
    values = global_activity_page(db, cutoff=cutoff, action=action, page=page, page_size=(200 if request.query_params.get("full") == "true" else (show if "show" in request.query_params else page_size)))
    from urllib.parse import urlencode
    pagination_base = '/admin/audit?' + urlencode({'group_id': group_id, 'page_size': values['page_size'], 'action': action})
    return templates.TemplateResponse(request, "audit.html", page_context(
        auth, **values, groups=groups, selected_group_id=selected_group_id,
        may_manage_log_forwarding=audit_forward_routes.may_manage_log_forwarding(auth),
        may_view_log_relay=replica_audit_reporter.may_view_log_relay(auth),
        configuration=configuration, saved=request.query_params.get("saved") == "1",
        pagination_base=pagination_base,
    ))

@app.get("/admin/general-policy", response_class=HTMLResponse)
def general_policy_page(request: Request, group_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_user)):
    if not auth.has("audit.view") and not auth.has("config.manage"):
        raise HTTPException(status_code=403, detail="Permission denied")
    groups = manageable_groups(db, auth) if auth.has("config.manage") else []
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth) if groups else None
    configuration = get_configuration(db, selected_group_id)
    configuration[release_validity.PORTAL_SETTING] = release_validity.settings_for_group(db, selected_group_id).get(release_validity.PORTAL_SETTING, os.environ.get(release_validity.SETTING, "90"))
    global_configuration = get_global_configuration(db)
    configuration["log_level"] = global_configuration.get("log_level", configuration.get("log_level", "INFO"))
    group_poam_policy = db.scalar(select(PortalSetting.value).where(
        PortalSetting.key == scoped_setting_key(poam_compliance.SETTING, selected_group_id),
        PortalSetting.group_id == selected_group_id)) if selected_group_id else None
    try:
        retention_days = int(configuration.get("audit_retention_days", "365") or "365")
    except ValueError:
        retention_days = 365
    query = select(AuditEvent).options(selectinload(AuditEvent.actor)).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    if retention_days > 0:
        query = query.where(AuditEvent.created_at >= utcnow() - timedelta(days=retention_days))
    retained_count = int(db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0)
    events = db.scalars(query.limit(10)).all()
    return templates.TemplateResponse(request, "general_policy.html", page_context(
        auth, events=events, groups=groups, selected_group_id=selected_group_id,
        may_manage_log_forwarding=audit_forward_routes.may_manage_log_forwarding(auth),
        may_view_log_relay=replica_audit_reporter.may_view_log_relay(auth),
        selected_group=db.get(Group, selected_group_id) if selected_group_id is not None else None,
        export_templates=[{"kind": kind, "name": PURPOSE_NAMES[kind],
                           "source": purpose_template_policy(db, kind, selected_group_id)[1],
                           "mode": purpose_template_policy(db, kind, selected_group_id)[2],
                           "enabled_count": sum(c["enabled"] for c in purpose_template_policy(db, kind, selected_group_id)[0])}
                          for kind in PURPOSE_CATALOG],
        configuration=configuration, cyber_warning_policy=parse_json(global_configuration.get("cyber_warning_policy"), {}),
        may_manage_global_policy=auth.can_manage_group(None),
        global_poam_policy=global_configuration[poam_compliance.SETTING],
        group_poam_policy=group_poam_policy or "inherit",
        saved=request.query_params.get("saved") == "1",
        retained_count=retained_count, shown_count=len(events),
    ))


@app.post("/admin/poam-policy")
def save_poam_policy(
    approved_poams_compliant: str = Form(), group_id: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    scope = requested_group_scope(group_id, db, auth)
    if scope is not None and not db.get(Group, scope):
        raise HTTPException(404, detail="Group not found")
    if approved_poams_compliant not in {"true", "false"} and not (scope and approved_poams_compliant == "inherit"):
        raise HTTPException(422, detail="Invalid POA&M compliance policy")
    key = scoped_setting_key(poam_compliance.SETTING, scope)
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == key))
    if approved_poams_compliant == "inherit":
        if setting:
            db.delete(setting)
    else:
        if not setting:
            setting = PortalSetting(key=key, group_id=scope)
            db.add(setting)
        setting.value = approved_poams_compliant
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "poam_policy.updated", "group" if scope else "portal", str(scope or "global"),
                 changed=[poam_compliance.SETTING], group_id=scope, mode=approved_poams_compliant)
    db.commit()
    suffix = f"&group_id={scope}" if scope else ""
    return RedirectResponse(f"/admin/general-policy?saved=1{suffix}", status_code=303)


@app.post("/admin/audit-policy")
def save_audit_policy(
    audit_retention_days: str = Form(default="365"), audit_tool_integration: str = Form(default="planned"),
    log_level: str = Form(default="INFO"),
    group_id: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    try:
        retention = int(audit_retention_days)
    except ValueError as exc:
        raise HTTPException(422, detail="Audit retention must be a number") from exc
    if retention < 0 or retention > 3650:
        raise HTTPException(422, detail="Audit retention must be between 0 and 3650 days")
    if audit_tool_integration not in {"planned"}:
        raise HTTPException(422, detail="Unsupported audit integration")
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise HTTPException(422, detail="Unsupported logging level")
    values = {"audit_retention_days": str(retention), "audit_tool_integration": audit_tool_integration, "log_level": log_level}
    for key, value in values.items():
        # Logging controls are runtime-wide even though retention/tool integration
        # may retain their existing group policy scope for backwards compatibility.
        target_group_id = None if key == "log_level" else selected_group_id
        storage_key = scoped_setting_key(key, target_group_id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=target_group_id)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "audit_policy.updated", "group" if selected_group_id else "portal", str(selected_group_id or "global"), changed=list(values))
    db.commit()
    suffix = f"&group_id={selected_group_id}" if selected_group_id else ""
    return RedirectResponse(f"/admin/general-policy?saved=1{suffix}", status_code=303)


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_account_operator)):
    scoped = not auth.has("user.manage")
    allowed_groups = manageable_groups(db, auth)
    group_ids = {group.id for group in allowed_groups}
    users = db.scalars(select(User).options(
        selectinload(User.role_assignments).selectinload(UserRoleAssignment.role),
        selectinload(User.role_assignments).selectinload(UserRoleAssignment.service),
        selectinload(User.role_assignments).selectinload(UserRoleAssignment.group),
    ).order_by(User.username)).all()
    roles = db.scalars(select(Role).order_by(Role.system.desc(), Role.name)).all()
    services = db.scalars(select(Service).options(
        selectinload(Service.groups), selectinload(Service.archive_events),
    ).order_by(Service.name)).all()
    groups = db.scalars(select(Group).order_by(Group.name)).all()
    stage_groups = allowed_groups
    if scoped:
        groups = allowed_groups
        services = [service for service in services if service.groups and {g.id for g in service.groups} <= group_ids]
        roles = [role for role in roles if any(scoped_role_allowed(auth, role, gid) for gid in group_ids)]
        users = [user for user in users if any(scoped_assignment_visible(a, group_ids)
                 for a in AuthContext(user, auth.session).effective_assignments)]
    from .account_models import OidcAccountIdentity
    oidc_users = set(db.scalars(select(OidcAccountIdentity.user_id).where(
        OidcAccountIdentity.user_id.in_([user.id for user in users]))))
    group_summaries = [
        {
            "group": group,
            "active_services": sum(1 for service in group.services if not archive_state(service)),
            "service_count": len(group.services),
        }
        for group in groups
    ]
    user_rows = []
    for user in users:
        assignments = []
        permissions = set()
        user_auth = AuthContext(user, auth.session)
        effective = user_auth.effective_assignments
        for assignment in user.role_assignments:
            if scoped and not scoped_assignment_visible(assignment, group_ids):
                continue
            active = assignment in effective
            assignment_permissions = [p for p in (assignment.role.permissions or [])
                                      if (assignment.service_id is None and assignment.group_id is None)
                                      or p not in APPLICATION_PERMISSIONS]
            if active:
                permissions.update(assignment_permissions)
            assignments.append({
                "role": assignment.role.name,
                "group": assignment.group.name if assignment.group else "Global",
                "service": assignment.service.name if assignment.service else (
                    "All services in group" if assignment.group else "All services"
                ),
                "id": assignment.id,
                "source": assignment.source,
                "may_remove": (auth.has("role.manage") or (scoped and may_remove_scoped_assignment(auth, assignment, group_ids)))
                              and assignment.source != "oidc" and not assignment.oidc_mapping_id,
                "active": active,
                "permissions": assignment_permissions if active else [],
            })
        eligible_roles = [{"role": entry.mapping.role.name, "mapping_id": entry.mapping_id,
                           "active": entry.mapping.enabled, "mode": entry.mapping.scope_mode}
                          for entry in user.oidc_eligibilities if entry.mapping]
        if scoped:
            eligible_roles = []
        user_rows.append({"user": user, "assignments": assignments, "permissions": sorted(permissions),
                          "eligibility": eligible_roles,
                          "sign_in_methods": (["local"] if user.password_hash else []) + (["oidc"] if user.id in oidc_users else []),
                          "application_permissions": [] if scoped else [p for p in PERMISSIONS if user_auth.has(p)]})
    return templates.TemplateResponse(request, "admin.html", page_context(
        auth, users=users, user_rows=user_rows, roles=roles, services=services, groups=groups,
        group_summaries=group_summaries, permission_catalog=PERMISSIONS, stage_groups=stage_groups,
        saved=request.query_params.get("saved") == "1",
        may_assign_roles=auth.has("role.manage") or scoped,
    ))


@app.get("/admin/staging", response_class=HTMLResponse)
def staging_page(request: Request, db: Session = Depends(get_db), auth: AuthContext = Depends(require_account_operator)):
    return templates.TemplateResponse(request, "staging.html", page_context(
        auth, stage_groups=manageable_groups(db, auth), saved=request.query_params.get("saved") == "1",
    ))


@app.post("/admin/services/stage")
def stage_service(
    service_id: str = Form(), group_id: str = Form(default=""), csrf_token: str = Form(),
    next_path: str = Form(default="/admin/staging"),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_account_operator),
):
    check_csrf(auth, csrf_token)
    service_key = service_id.strip()
    if not service_key or len(service_key) > 120:
        raise HTTPException(422, detail="A valid service ID is required")
    if db.scalar(select(Service).where(Service.service_key == service_key)):
        raise HTTPException(409, detail="That service is already staged or registered")
    groups = manageable_groups(db, auth)
    if len(groups) == 1 and not group_id:
        selected_group = groups[0]
    else:
        try:
            selected_id = int(group_id)
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, detail="Select a group for this staged service") from exc
        selected_group = next((group for group in groups if group.id == selected_id), None)
        if not selected_group:
            raise HTTPException(403, detail="You cannot stage a service in that group")
    service = Service(
        service_key=service_key, name=f"Staged — {service_key}", lifecycle_status="staged",
        staging_original_name=service_key, staging_name_generated=True,
    )
    service.groups.append(selected_group)
    db.add(service)
    db.flush()
    record_audit(db, auth, "service.staged", "service", service.id,
                 service_key=service_key, group_id=selected_group.id,
                 previous_name=service_key, name=service.name)
    db.commit()
    # Return to the page that opened the staging modal. Only local paths are
    # accepted so this cannot become an open redirect.
    target = next_path.strip() or "/admin/staging"
    if not target.startswith("/") or target.startswith("//") or target.startswith("/\\"):
        target = "/admin/staging"
    elif target.split("?", 1)[0] == "/api/dashboard/services":
        # Pages built before the return path was corrected sent their data URL.
        target = "/" + target[len("/api/dashboard/services"):]
    elif target.startswith("/api/"):
        target = "/admin/staging"
    separator = "&" if "?" in target else "?"
    return RedirectResponse(f"{target}{separator}saved=1", status_code=303)


@app.post("/admin/services/{service_key}")
def edit_service(
    service_key: str, request: Request, name: str = Form(), description: str = Form(default=""), owner: str = Form(default=""), poc: str = Form(default=""),
    manual_version: str = Form(default=""), group_ids: list[int] = Form(default=[]), return_to: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("service.edit", scoped=True)),
):
    check_csrf(auth, csrf_token)
    service = db.scalar(select(Service).where(Service.service_key == service_key))
    if not service:
        raise HTTPException(404)
    if not name.strip():
        raise HTTPException(422, detail="Service name is required")
    if len(group_ids) != 1:
        raise HTTPException(422, detail="Select exactly one owning group")
    owning_group = db.get(Group, group_ids[0])
    if owning_group is None:
        raise HTTPException(422, detail="The selected owning group does not exist")
    previous_group_ids = {group.id for group in service.groups}
    if previous_group_ids != {owning_group.id}:
        # Editing metadata does not itself grant permission to transfer a service.
        if not auth.can_manage_group(owning_group.id) or not all(auth.can_manage_group(group_id) for group_id in previous_group_ids) or (not previous_group_ids and not auth.can_manage_group(None)):
            raise HTTPException(403, detail="Changing ownership requires administration of both the current and destination groups; unassigned services require a global administrator")
    previous = {
        "name": service.name, "description": service.description, "owner": service.owner,
        "poc": service.poc, "manual_version": service.manual_version,
        "group_ids": sorted(group.id for group in service.groups),
    }
    service.name = name.strip()[:240]
    service.description = description.strip()[:2000] or None
    service.owner = owner.strip()[:240] or None
    service.poc = poc.strip()[:240] or None
    service.manual_version = manual_version.strip()[:120] or None
    service.groups = [owning_group]
    current = {
        "name": service.name, "description": service.description, "owner": service.owner,
        "poc": service.poc, "manual_version": service.manual_version,
        "group_ids": sorted(group.id for group in service.groups),
    }
    record_audit(db, auth, "service.metadata_updated", "service", service.id,
                 service_key=service.service_key, changed=[key for key in previous if previous[key] != current[key]])
    db.commit()
    # The service key is the stable route identity: editing the display name
    # must not change it. Preserve only local URLs within this service workspace.
    fallback_path = f"/services/{service.service_key}"
    # Older rendered pages do not carry return_to; the same-origin Referer is
    # a compatible fallback while newly rendered Findings pages post it explicitly.
    requested_destination = return_to.strip() or request.headers.get("referer", "")
    parsed_return = urllib.parse.urlsplit(requested_destination)
    allowed_prefix = fallback_path
    return_path = parsed_return.path
    if (
        not return_path.startswith("/") or return_path.startswith("//")
        or not (return_path == allowed_prefix or return_path.startswith(f"{allowed_prefix}/"))
    ):
        return_path = fallback_path
        return_query: list[tuple[str, str]] = []
    else:
        return_query = urllib.parse.parse_qsl(parsed_return.query, keep_blank_values=True)
    return_query = [(key, value) for key, value in return_query if key != "saved"]
    return_query.append(("saved", "1"))
    destination = urllib.parse.urlunsplit(("", "", return_path, urllib.parse.urlencode(return_query), ""))
    return RedirectResponse(destination, status_code=303)


@app.post("/admin/groups")
def create_group(
    name: str = Form(), description: str = Form(default=""), csrf_token: str = Form(), from_setup: bool = Form(False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("role.manage")),
):
    check_csrf(auth, csrf_token)
    if from_setup:
        require_initial_setup(auth)
    name = name.strip()[:120]
    if not name or db.scalar(select(Group).where(Group.name == name)):
        raise HTTPException(409, detail="Group name is invalid or already exists")
    group = Group(name=name, description=description.strip())
    db.add(group)
    db.flush()
    record_audit(db, auth, "group.created", "group", group.id, name=name)
    db.commit()
    if from_setup:
        return RedirectResponse("/admin/initial-setup?step=groups", status_code=303)
    return RedirectResponse("/admin?saved=1", status_code=303)


def storage_admin(auth: AuthContext = Depends(require_global_config_scope)):
    if not may_run_setup(auth):
        raise HTTPException(403, "Storage requires a global administrator on the main deployment.")
    return auth


@app.get("/admin/storage", response_class=HTMLResponse)
def storage_page(request: Request, auth: AuthContext = Depends(storage_admin)):
    return templates.TemplateResponse(request, "storage.html", page_context(auth))


@app.get("/api/admin/storage")
def storage_overview(offset: int = 0, db: Session = Depends(get_db), auth: AuthContext = Depends(storage_admin)):
    return storage_policy.snapshot(db, max(0, offset))


@app.post("/api/admin/storage")
def storage_action(action: str = Form(), csrf_token: str = Form(), policy: str = Form(""),
                   revision: int = Form(), archive_id: str = Form(""),
                   db: Session = Depends(get_db), auth: AuthContext = Depends(storage_admin)):
    check_csrf(auth, csrf_token)
    state = storage_policy.get_state(db, lock=True)
    if revision != state.revision:
        raise HTTPException(409, "Storage settings changed. Reload this page before continuing.")
    if action == "save":
        try:
            parsed = storage_policy.Policy.model_validate_json(policy)
        except ValueError:
            raise HTTPException(422, "Check the category rules, archive prefix and increasing disk thresholds.") from None
        if any(r.action == "archive" for r in parsed.rules.values()):
            if not state.destinations.get(parsed.backend, {}).get("configured"):
                raise HTTPException(409, "Configure archive storage on the cleanup worker first.")
        state.policy = parsed.model_dump()
        state.revision += 1
    elif action in ("preview", "cleanup", "restore"):
        if not storage_policy.enabled():
            raise HTTPException(409, "Enable the cleanup worker before requesting a run.")
        if not state.heartbeat or utcnow() - aware(state.heartbeat) > timedelta(seconds=90):
            raise HTTPException(409, "Wait for the cleanup worker to check in before starting a run.")
        runs = storage_policy.StorageRun
        if db.scalar(select(runs.id).where(runs.status.in_(("running", "queued"))).limit(1)):
            raise HTTPException(409, "A storage operation is already in progress.")
        if action == "restore":
            receipt = db.get(storage_policy.StorageArchive, archive_id)
            if not receipt or receipt.restored_at:
                raise HTTPException(409, "This archive cannot be restored.")
        db.add(runs(action=action, archive_id=archive_id if action == "restore" else None, actor=auth.user.username))
    else:
        raise HTTPException(422, "Unknown storage operation")
    record_audit(db, auth, "storage." + action, "portal", archive_id if action == "restore" else "global")
    db.commit()
    return {"ok": True}


@app.get("/admin/initial-setup", response_class=HTMLResponse)
def initial_setup(request: Request, step: str = "", db: Session = Depends(get_db),
                  auth: AuthContext = Depends(require_initial_setup)):
    if step and step not in INITIAL_SETUP_STEPS:
        raise HTTPException(422, detail="Unknown setup step")
    configuration = get_global_configuration(db)
    current = configuration.get("initial_setup")
    pending = current in INITIAL_SETUP_STEPS
    registries = configured_registries(configuration)
    for registry in registries:
        # Legacy endpoints may contain credentials, including in the generated name.
        try:
            _validate_endpoint(registry["endpoint"])
        except HTTPException:
            registry.update(display_name="Check endpoint in Settings", endpoint="")
    return templates.TemplateResponse(request, "initial_setup.html", page_context(
        auth, step=step or (current if pending else INITIAL_SETUP_STEPS[0]), pending=pending,
        certificates=_json_setting(configuration, "trusted_ca_certificates", []),
        registries=registries, groups=db.scalars(select(Group).order_by(Group.name)).all(),
        automatic=daily_security_data.enabled(db),
        security_data_sources={row.key: row for row in db.scalars(select(SecurityDataSource))},
        security_data_defaults=DEFAULT_SOURCES,
    ))


async def _setup_source_fields(request: Request) -> dict[str, str]:
    # Empty fields deliberately restore defaults. Missing fields must never clear saved mirrors.
    form = await request.form()
    return {key: form[key] for key in DEFAULT_SOURCES if isinstance(form.get(key), str)}


@app.post("/admin/initial-setup")
def save_initial_setup(
    csrf_token: str = Form(), step: str = Form(), save_sources: bool = Form(False),
    automatic: bool = Form(False), sources: dict[str, str] = Depends(_setup_source_fields),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_initial_setup),
):
    check_csrf(auth, csrf_token)
    if step not in (*INITIAL_SETUP_STEPS, "complete"):
        raise HTTPException(422, detail="Unknown setup step")
    if save_sources:
        daily_security_data.save_setup_sources(db, auth, sources, automatic, _set_config_value)
    state = db.scalar(select(PortalSetting).where(PortalSetting.key == "initial_setup").with_for_update())
    # Revisiting the guide or submitting an old tab must never re-enable the redirect.
    if step == "complete" and (state is None or state.value != "complete"):
        _set_config_value(db, auth, "initial_setup", step, None)
        record_audit(db, auth, "setup.completed", "portal", "global")
    elif state is not None and state.value in INITIAL_SETUP_STEPS:
        _set_config_value(db, auth, "initial_setup", step, None)
    db.commit()
    return RedirectResponse("/" if step == "complete" else f"/admin/initial-setup?step={step}", status_code=303)


@app.get("/admin/configuration", response_class=HTMLResponse)
def configuration_page(request: Request, edit_os_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    configuration = get_global_configuration(db)
    certificates = parse_json(configuration.get("trusted_ca_certificates"), [])
    raw_repository_policies = parse_json(configuration.get("repository_policies"), {})
    repository_policies = (
        {str(key).lower(): normalize_policy(value) for key, value in raw_repository_policies.items()}
        if isinstance(raw_repository_policies, dict) else {}
    )
    custom_os = parse_json(configuration.get("os_definitions"), {})
    timezones = supported_display_timezones()
    oidc = configured_oidc(configuration)
    public_url = os.getenv("CATS_PUBLIC_URL", str(request.base_url).rstrip("/"))
    oidc["redirect_uri"] = oidc.get("redirect_uri") or f"{public_url}/auth/oidc/callback"
    oidc["post_logout_redirect_uri"] = oidc.get("post_logout_redirect_uri") or f"{public_url}/login"
    validator_raw = parse_json(configuration.get("validator_configuration"), {})
    validator_display = {"endpoint": validator_raw.get("endpoint") or "",
        "client_certificate_configured": bool(validator_raw.get("client_certificate")),
        "client_key_configured": secret_configured(validator_raw.get("client_key") or ""),
        "ca_configured": bool(validator_raw.get("ca_certificate"))}
    return templates.TemplateResponse(request, "configuration.html", page_context(
        auth,
        may_run_setup=may_run_setup(auth),
        configuration=configuration,
        saved=request.query_params.get("saved") == "1",
        timezones=timezones,
        date_formats=[("%d %b %Y", "31 Jul 2026"), ("%Y-%m-%d", "2026-07-31"), ("%m/%d/%Y", "07/31/2026")],
        time_formats=[("%H:%M UTC", "24-hour time (UTC)"), ("%I:%M %p UTC", "12-hour time (UTC)")],
        certificates=certificates, repository_policies=repository_policies,
        custom_os=custom_os,
        oidc=oidc, public_url=public_url, registries=configured_registries(configuration),
        oidc_mappings=db.scalars(select(OidcClaimMapping).order_by(OidcClaimMapping.id)).all(),
        oidc_roles=db.scalars(select(Role).order_by(Role.name)).all(),
        oidc_groups=db.scalars(select(Group).order_by(Group.name)).all(),
        oidc_services=db.scalars(select(Service).order_by(Service.name)).all(),
        security_data_sources={row.key: row for row in db.scalars(select(SecurityDataSource))},
        security_data_defaults=DEFAULT_SOURCES,
        intelligence_status=intelligence_status(),
        purpose_templates=[{"kind": kind, "name": PURPOSE_NAMES[kind],
                            "customized": purpose_template_for(db, kind)[1]} for kind in PURPOSE_CATALOG],
        validator=validator_display, validator_result=request.query_params.get("validator_result", ""),
        cyber_warning_policy=parse_json(configuration.get("cyber_warning_policy"), {}),
        signing=signing.public_metadata(configuration),
        os_definitions={**OS_DEFINITIONS, **custom_os}, package_managers=sorted(PACKAGE_MANAGERS),
        edit_os_id=edit_os_id.strip().lower(),
        repository_result=request.query_params.get("repository_result", ""),
        oidc_result=request.query_params.get("oidc_result", ""),
    ))


@app.post("/admin/general-policy/group-parent")
def update_group_parent(group_id: str, parent_id: str = Form(""), csrf_token: str = Form(),
                        db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    check_csrf(auth, csrf_token)
    scope = requested_group_scope(group_id, db, auth)
    if scope is None:
        raise HTTPException(422, detail="Choose a group")
    group = db.get(Group, scope)
    if group is None:
        raise HTTPException(404)
    try:
        parent = db.get(Group, int(parent_id)) if parent_id else None
    except ValueError as exc:
        raise HTTPException(422, detail="Invalid parent group") from exc
    if parent_id and parent is None:
        raise HTTPException(422, detail="Parent group not found")
    if parent is not None and not auth.can_manage_group(parent.id):
        raise HTTPException(403, detail="Parent group is outside your configuration scope")
    ancestor = parent
    visited = {scope}
    while ancestor is not None:
        if ancestor.id in visited:
            raise HTTPException(422, detail="Group inheritance would create a cycle")
        visited.add(ancestor.id)
        ancestor = db.get(Group, ancestor.parent_id) if ancestor.parent_id else None
    group.parent_id = parent.id if parent else None
    record_audit(db, auth, "group.parent.updated", "group", scope, parent_id=group.parent_id)
    db.commit()
    return RedirectResponse(f"/admin/general-policy?group_id={scope}&saved=1", status_code=303)


@app.get("/admin/configuration/export-templates/{kind}", response_class=HTMLResponse)
@app.get("/admin/general-policy/export-templates/{kind}", response_class=HTMLResponse)
def purpose_template_page(kind: str, request: Request, group_id: str = "", db: Session = Depends(get_db),
                          auth: AuthContext = Depends(require_config_scope)):
    if kind not in PURPOSE_CATALOG:
        raise HTTPException(404)
    scope = requested_group_scope(group_id, db, auth)
    columns, source, mode = purpose_template_policy(db, kind, scope)
    labels = dict(PURPOSE_CATALOG[kind])
    defaults = dict(PURPOSE_CATALOG[kind])
    return templates.TemplateResponse(request, "purpose_export_template.html", page_context(
        auth, kind=kind, name=PURPOSE_NAMES[kind], columns=columns, labels=labels,
        defaults=defaults, source=source, mode=mode, group_id=scope,
        saved=request.query_params.get("saved") == "1"))


@app.post("/admin/configuration/export-templates/{kind}")
@app.post("/admin/general-policy/export-templates/{kind}")
def purpose_template_update(kind: str, field: list[str] = Form(), heading: list[str] = Form(),
                            enabled: list[str] | None = Form(None), csrf_token: str = Form(), group_id: str = "",
                            db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    check_csrf(auth, csrf_token)
    if kind not in PURPOSE_CATALOG:
        raise HTTPException(404)
    scope = requested_group_scope(group_id, db, auth)
    if len(field) != len(heading):
        raise HTTPException(422, detail="Template fields and headings do not match")
    try:
        columns = validate_purpose_template(kind, [
            {"field": name, "heading": label, "enabled": name in (enabled or [])}
            for name, label in zip(field, heading)])
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from None
    key = purpose_policy_key(kind, scope) if scope is not None else purpose_setting_key(kind)
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == key))
    if setting is None:
        setting = PortalSetting(key=key, group_id=scope)
        db.add(setting)
    setting.value = json.dumps({"mode": "custom", "columns": columns} if scope is not None else columns, separators=(",", ":"))
    setting.updated_by_id = auth.user.id
    setting.updated_at = utcnow()
    record_audit(db, auth, "export_template.updated", "portal_setting", key,
                 template=kind, group_id=scope, enabled_fields=sum(c["enabled"] for c in columns))
    db.commit()
    return RedirectResponse(f"/admin/general-policy/export-templates/{kind}?group_id={scope or ''}&saved=1", status_code=303)


@app.post("/admin/configuration/export-templates/{kind}/reset")
@app.post("/admin/general-policy/export-templates/{kind}/reset")
def purpose_template_reset(kind: str, csrf_token: str = Form(), group_id: str = "", mode: str = Form("inherit"),
                           db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    check_csrf(auth, csrf_token)
    if kind not in PURPOSE_CATALOG:
        raise HTTPException(404)
    scope = requested_group_scope(group_id, db, auth)
    if scope is not None and mode not in {"inherit", "default"}:
        raise HTTPException(422, detail="Invalid template policy")
    key = purpose_policy_key(kind, scope) if scope is not None else purpose_setting_key(kind)
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == key))
    if setting is not None and (scope is None or mode == "inherit"):
        db.delete(setting)
    elif scope is not None and mode == "default":
        if setting is None:
            setting = PortalSetting(key=key, group_id=scope)
            db.add(setting)
        setting.value = '{"mode":"default"}'
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "export_template.policy" if scope is not None else "export_template.reset",
                 "portal_setting", key, template=kind, group_id=scope, mode=mode)
    db.commit()
    return RedirectResponse(f"/admin/general-policy/export-templates/{kind}?group_id={scope or ''}&saved=1", status_code=303)


@app.get("/admin/compliance", response_class=HTMLResponse)
def compliance_page(request: Request, group_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    groups = manageable_groups(db, auth)
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth)
    configuration = get_configuration(db, selected_group_id)
    try:
        epss_rules = json.loads(configuration.get("epss_rules", "[]"))
    except (TypeError, ValueError):
        epss_rules = []
    if not epss_rules:
        epss_rules = [{"severity": "Any", "threshold": configuration.get("epss_threshold", "0.90"), "noncompliant": True}]
    try:
        raw_due_rules = json.loads(configuration.get("raw_due_rules", "[]"))
    except (TypeError, ValueError):
        raw_due_rules = []
    return templates.TemplateResponse(request, "compliance.html", page_context(
        auth, configuration=configuration, epss_rules=epss_rules, raw_due_rules=raw_due_rules,
        saved=request.query_params.get("saved") == "1", groups=groups, selected_group_id=selected_group_id,
    ))


@app.get("/admin/compliance-frameworks", response_class=HTMLResponse)
def compliance_frameworks_page(request: Request, group_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    groups = manageable_groups(db, auth)
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth)
    return templates.TemplateResponse(request, "compliance_frameworks.html", page_context(
        auth, configuration=get_configuration(db, selected_group_id),
        saved=request.query_params.get("saved") == "1", groups=groups,
        selected_group_id=selected_group_id,
    ))


@app.get("/admin/evidence-policy", response_class=HTMLResponse)
def evidence_policy_page(request: Request, group_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    groups = manageable_groups(db, auth)
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth)
    return templates.TemplateResponse(request, "evidence_policy.html", page_context(
        auth, configuration=get_configuration(db, selected_group_id),
        saved=request.query_params.get("saved") == "1", groups=groups,
        selected_group_id=selected_group_id,
    ))


@app.get("/admin/workflow-policy", response_class=HTMLResponse)
def workflow_policy_page(request: Request, group_id: str = "", db: Session = Depends(get_db), auth: AuthContext = Depends(require_config_scope)):
    groups = manageable_groups(db, auth)
    selected_group_id = requested_group_scope(group_id or (str(groups[0].id) if groups else None), db, auth)
    configuration = get_configuration(db, selected_group_id)
    configuration[release_validity.PORTAL_SETTING] = release_validity.settings_for_group(db, selected_group_id).get(release_validity.PORTAL_SETTING, os.environ.get(release_validity.SETTING, "90"))
    return templates.TemplateResponse(request, "workflow_policy.html", page_context(
        auth, configuration=configuration,
        cyber_warning_policy=parse_json(get_global_configuration(db).get("cyber_warning_policy"), {}),
        saved=request.query_params.get("saved") == "1", groups=groups,
        selected_group_id=selected_group_id,
    ))


@app.get("/unclaimed-services", response_class=HTMLResponse)
def unclaimed_services_page(request: Request, auth: AuthContext = Depends(require_user)):
    from .topic_intake_claims import may_view_unclaimed

    if not may_view_unclaimed(auth):
        raise HTTPException(403, detail="Access to the unclaimed service queue is required")
    return templates.TemplateResponse(request, "unclaimed_services.html", page_context(auth))


@app.get("/admin/dependency-watchlist", response_class=HTMLResponse)
def dependency_watchlist_page(request: Request, q: str = "", page: int = 1,
                             db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    from .remediation_list_queries import page_window
    from .settings_worker import editable_watchlist_entry, latest_watchlist_refresh

    model = DependencyWatchlistEntry
    query = q.strip()
    needle = query.lower()
    filters = [editable_watchlist_entry()]
    if needle:
        filters.append(or_(*(func.lower(column).contains(needle, autoescape=True) for column in
                             (model.purl, model.name, model.ecosystem, model.version_constraint))))
    total = db.scalar(select(func.count(model.id)).where(*filters)) or 0
    page_size = 50
    page, pages, offset = page_window(total, page, page_size)
    entries = db.scalars(select(model).where(*filters).order_by(model.id).offset(offset).limit(page_size)).all()
    return templates.TemplateResponse(request, "dependency_watchlist.html", page_context(
        auth, entries=entries, entry_page=page, entry_pages=pages, entry_page_size=page_size, entry_total=total,
        entry_query=query, refresh_job=latest_watchlist_refresh(db), saved=request.query_params.get("saved") == "1"))


@app.get("/api/v1/settings/watchlist-refresh")
def dependency_watchlist_refresh_status(db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    from .settings_worker import latest_watchlist_refresh

    job = latest_watchlist_refresh(db)
    revision = json.dumps([job.get(field) for field in ("id", "status", "progress", "stage")]) if job else ""
    return {"job": job, "revision": revision}


@app.post("/admin/dependency-watchlist")
def save_dependency_watchlist(
    csrf_token: str = Form(), entry_id: int = Form(default=0), action: str = Form(default="save"),
    purl: str = Form(default=""), ecosystem: str = Form(default=""), name: str = Form(default=""),
    version_constraint: str = Form(default=""), enabled: bool = Form(default=False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    from .models import PendingWatchlistDeletion
    from .settings_worker import editable_watchlist_entry, queue_watchlist_refresh
    check_csrf(auth, csrf_token)
    entry = db.scalar(select(DependencyWatchlistEntry).where(
        DependencyWatchlistEntry.id == entry_id, editable_watchlist_entry()).with_for_update(key_share=True)) if entry_id else None
    if entry_id and not entry:
        raise HTTPException(404, detail="Watchlist entry not found")
    if action == "delete":
        if not entry:
            raise HTTPException(404, detail="Watchlist entry not found")
        entry.enabled = False
        db.add(PendingWatchlistDeletion(entry_id=entry.id))
        record_audit(db, auth, "watchlist.deleted", "watchlist_entry", entry_id)
    elif action == "save":
        try:
            parsed = parse_watchlist_entries(yaml.safe_dump([{"purl": purl, "ecosystem": ecosystem,
                "name": name, "version_constraint": version_constraint}]), "yaml")[0]
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        if not entry:
            entry = DependencyWatchlistEntry()
            db.add(entry)
        for key, value in parsed.items():
            setattr(entry, key, value)
        entry.enabled = enabled
        db.flush()
        record_audit(db, auth, "watchlist.saved", "watchlist_entry", entry.id,
                     purl=entry.purl, ecosystem=entry.ecosystem, name=entry.name,
                     version_constraint=entry.version_constraint, enabled=enabled)
    else:
        raise HTTPException(422, detail="Unknown watchlist action")
    db.flush()
    queue_watchlist_refresh(db, auth.user.id)
    db.commit()
    return RedirectResponse("/admin/dependency-watchlist?saved=1", status_code=303)


@app.post("/admin/dependency-watchlist/refresh")
def retry_dependency_watchlist_refresh(csrf_token: str = Form(), db: Session = Depends(get_db),
                                      auth: AuthContext = Depends(require_global_config_scope)):
    from .settings_worker import queue_watchlist_refresh
    check_csrf(auth, csrf_token)
    job = queue_watchlist_refresh(db, auth.user.id, rules_changed=False)
    record_audit(db, auth, "watchlist.refresh_requested", "job", job.id)
    db.commit()
    return RedirectResponse("/admin/dependency-watchlist", status_code=303)


@app.post("/admin/dependency-watchlist/import")
def import_dependency_watchlist(
    csrf_token: str = Form(), file: UploadFile = File(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_global_config_scope),
):
    from .settings_worker import queue_watchlist_refresh
    check_csrf(auth, csrf_token)
    suffix = Path(file.filename or "").suffix.lower().lstrip(".")
    content = file.file.read(1024 * 1024 + 1)
    try:
        entries = parse_watchlist_entries(content.decode("utf-8-sig"), suffix)
    except (ValueError, UnicodeError, yaml.YAMLError) as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    if entries:
        db.execute(insert(DependencyWatchlistEntry), [{**item, "enabled": True} for item in entries])
    queue_watchlist_refresh(db, auth.user.id)
    record_audit(db, auth, "watchlist.imported", "watchlist", "global", count=len(entries), format=suffix)
    db.commit()
    return RedirectResponse("/admin/dependency-watchlist?saved=1", status_code=303)


@app.post("/admin/configuration")
def save_configuration(
    display_timezone: str = Form(), date_format: str = Form(), time_format: str = Form(),
    identity_mode: str = Form(), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    if display_timezone not in set(supported_display_timezones()):
        raise HTTPException(422, detail="Unknown display timezone")
    if date_format not in {"%d %b %Y", "%Y-%m-%d", "%m/%d/%Y"}:
        raise HTTPException(422, detail="Unsupported date format")
    if time_format not in {"%H:%M UTC", "%I:%M %p UTC"}:
        raise HTTPException(422, detail="Unsupported time format")
    if identity_mode not in {"local", "oidc", "both"}:
        raise HTTPException(422, detail="Unsupported identity mode")
    values = {
        "display_timezone": display_timezone, "date_format": date_format,
        "time_format": time_format,
        "identity_mode": identity_mode,
    }
    for key, value in values.items():
        storage_key = scoped_setting_key(key, None)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=None)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "configuration.updated", "portal", "global", changed=list(values))
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.get("/api/announcements/current", tags=["Announcements"])
def current_announcement(response: Response, db: Session = Depends(get_db),
                         auth: AuthContext = Depends(require_user)) -> announcements.Notice | None:
    response.headers["Cache-Control"] = "private, no-store"
    return announcements.current(db, auth.user.id)


@app.post("/account/announcements/{notice_id}/read")
def read_announcement(request: Request, notice_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
                      auth: AuthContext = Depends(require_user)):
    check_csrf(auth, csrf_token)
    notice = announcements.current(db, auth.user.id)
    if notice and notice["id"] == notice_id and notice["unread"]:
        announcements.mark_read(db, notice_id, auth.user.id)
        db.commit()
        notice["unread"] = False
    if "application/json" in request.headers.get("accept", ""):
        return JSONResponse(notice, headers={"Cache-Control": "private, no-store"})
    return RedirectResponse("/account/access", status_code=303)


@app.post("/admin/configuration/announcements")
def publish_announcement(title: str = Form(max_length=120), message: str = Form(max_length=2000),
                         expires_at: str = Form(""), csrf_token: str = Form(),
                         db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    title, message = title.strip(), message.strip()
    if not title or not message:
        raise HTTPException(422, detail="Enter a title and message for the announcement")
    expiry = optional_form_datetime(expires_at, "Announcement expiry")
    if expiry and expiry <= utcnow():
        raise HTTPException(422, detail="Announcement expiry must be in the future")
    notice = announcements.PortalAnnouncement(title=title, message=message,
                                              expires_at=expiry.astimezone(timezone.utc) if expiry else None)
    db.add(notice)
    db.flush()
    record_audit(db, auth, "announcement.published", "portal_announcement", notice.id, title=title)
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1#general", status_code=303)


@app.post("/admin/configuration/announcements/{notice_id}/withdraw")
def withdraw_announcement(notice_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
                          auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    notice = db.get(announcements.PortalAnnouncement, notice_id)
    if notice is None:
        raise HTTPException(404, detail="Announcement not found")
    if not notice.withdrawn:
        notice.withdrawn = True
        record_audit(db, auth, "announcement.withdrawn", "portal_announcement", notice.id)
        db.commit()
    return RedirectResponse("/admin/configuration?saved=1#general", status_code=303)


@app.post("/admin/configuration/remediation")
def save_remediation_configuration(csrf_token: str = Form(), enabled: bool = Form(False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == "remediation_enabled"))
    if setting is None:
        setting = PortalSetting(key="remediation_enabled", group_id=None)
        db.add(setting)
    setting.value = "true" if enabled else "false"
    setting.updated_by_id = auth.user.id
    setting.updated_at = utcnow()
    record_audit(db, auth, "remediation.feature_toggled", "portal", "global", enabled=enabled)
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/oidc")
def save_oidc_configuration(
    request: Request, csrf_token: str = Form(), provider_name: str = Form(default=""), issuer: str = Form(default=""),
    client_id: str = Form(default=""), client_secret: str = Form(default=""), scopes: str = Form(default="openid profile email"),
    username_claim: str = Form(default="preferred_username"), email_claim: str = Form(default="email"),
    groups_claim: str = Form(default=""), roles_claim: str = Form(default=""),
    redirect_uri: str = Form(default=""), post_logout_redirect_uri: str = Form(default=""), browser_issuer: str = Form(default=""),
    action: str = Form(default="save"),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    issuer = issuer.strip().rstrip("/")
    browser_issuer = browser_issuer.strip().rstrip("/")
    parsed = urllib.parse.urlparse(issuer)
    if not issuer or parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise HTTPException(422, detail="OIDC issuer must be a valid HTTP(S) URL")
    # Remote HTTP issuers are rejected by default because OIDC discovery and
    # token exchange would otherwise expose credentials on the network.  A
    # local development Keycloak on a LAN address can be explicitly enabled
    # with CATS_OIDC_ALLOW_INSECURE_HTTP=true; production remains HTTPS-only.
    allow_insecure_http = os.getenv("CATS_OIDC_ALLOW_INSECURE_HTTP", "").strip().lower() in {"1", "true", "yes", "on"}
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"} and not allow_insecure_http:
        raise HTTPException(422, detail="OIDC issuer must use HTTPS outside local development")
    if browser_issuer:
        browser_parsed = urllib.parse.urlparse(browser_issuer)
        if browser_parsed.scheme not in {"https", "http"} or not browser_parsed.netloc:
            raise HTTPException(422, detail="Browser issuer must be a valid HTTP(S) URL")
    if not client_id.strip():
        raise HTTPException(422, detail="OIDC client ID is required")
    scopes = " ".join(scopes.split())
    if "openid" not in scopes.split():
        scopes = "openid " + scopes
    current = parse_json(get_global_configuration(db).get("oidc_configuration"), {})
    if not isinstance(current, dict): current = {}
    public_url = os.getenv("CATS_PUBLIC_URL", str(request.base_url).rstrip("/"))
    redirect_uri = redirect_uri.strip() or f"{public_url}/auth/oidc/callback"
    post_logout_redirect_uri = post_logout_redirect_uri.strip() or f"{public_url}/login"
    current.update({"provider_name": provider_name.strip()[:120], "issuer": issuer, "client_id": client_id.strip()[:240],
                    "scopes": scopes[:500], "username_claim": username_claim.strip()[:120] or "preferred_username",
                    "email_claim": email_claim.strip()[:120] or "email", "groups_claim": groups_claim.strip()[:120] or "groups",
                    "roles_claim": roles_claim.strip()[:180] or "realm_access.roles", "redirect_uri": redirect_uri.strip()[:500],
                    "post_logout_redirect_uri": post_logout_redirect_uri[:500], "browser_issuer": browser_issuer[:500]})
    if client_secret.strip():
        current["client_secret"] = encrypt_secret(client_secret.strip())
    _set_config_value(db, auth, "oidc_configuration", json.dumps(current), None)
    record_audit(db, auth, "configuration.oidc_updated", "portal", "global", provider=current.get("provider_name"), issuer=issuer)
    db.commit()
    if action == "test":
        # Test the values submitted in this form, after saving the non-secret
        # settings.  This keeps the form populated when discovery fails while
        # ensuring the client secret remains encrypted and is never echoed.
        try:
            from .auth import oidc_discovery
            oidc_discovery(current, configured_ca_bundle(get_global_configuration(db)))
            result = "OIDC discovery succeeded"
        except Exception as exc:
            diagnostic = capture_failure(f"OIDC discovery failed ({type(exc).__name__})",
                component="Authentication / OIDC", operation="Test saved OIDC configuration")
            result = f"OIDC discovery failed ({type(exc).__name__}); diagnostic {diagnostic['error_id']}"
        return RedirectResponse(f"/admin/configuration?saved=1&oidc_result={urllib.parse.quote(result)}", status_code=303)
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/oidc-mappings/discover")
def discover_oidc_mappings(
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    from .oidc_directory import OidcDirectoryError, discover_oidc_directory

    configuration = get_global_configuration(db)
    connection = dict(_json_setting(configuration, "oidc_configuration", {}))
    if connection.get("client_secret"):
        try:
            connection["client_secret"] = decrypt_secret(connection["client_secret"])
        except Exception:
            raise HTTPException(422, detail="The saved OIDC client secret could not be read. Save the client secret again.") from None
    try:
        result = discover_oidc_directory(connection, configured_ca_bundle(configuration))
    except OidcDirectoryError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=422, headers={"Cache-Control": "no-store"})
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@app.post("/admin/configuration/oidc-mappings")
def save_oidc_claim_mapping(
    csrf_token: str = Form(), mapping_id: int = Form(default=0), action: str = Form(default="save"),
    claim_path: str = Form(default=""), expected_value: str = Form(default=""),
    role_id: int = Form(default=0), scope: str = Form(default=""), scope_id: int = Form(default=0),
    enabled: bool = Form(default=False), preview_token: str = Form(default=""), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    mapping = db.get(OidcClaimMapping, mapping_id) if mapping_id else None
    if mapping_id and mapping is None:
        raise HTTPException(404, detail="OIDC mapping not found")
    if action == "delete":
        if mapping is None:
            raise HTTPException(404, detail="OIDC mapping not found")
        from .managed_scope import retire_mapping_projection
        retire_mapping_projection(db, mapping)
        db.flush()
        db.delete(mapping)
        record_audit(db, auth, "oidc.mapping_deleted", "oidc_mapping", mapping_id)
    elif action in {"save", "preview"}:
        claim_path = claim_path.strip()
        expected_value = expected_value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", claim_path) or len(claim_path) > 240:
            raise HTTPException(422, detail="Invalid claim path")
        if not expected_value or len(expected_value) > 300:
            raise HTTPException(422, detail="Expected claim value is required")
        if not db.get(Role, role_id):
            raise HTTPException(422, detail="Mapped CATS role does not exist")
        if scope in {"global", "cats_managed"}:
            service_id = group_id = None
        elif scope == "service" and db.get(Service, scope_id):
            service_id, group_id = scope_id, None
        elif scope == "group" and db.get(Group, scope_id):
            service_id, group_id = None, scope_id
        else:
            raise HTTPException(422, detail="A valid CATS-managed, global, service, or group scope is required")
        proposed = dict(claim_path=claim_path, expected_value=expected_value, role_id=role_id,
                        scope_mode="cats_managed" if scope == "cats_managed" else "fixed",
                        global_scope=scope == "global", service_id=service_id, group_id=group_id, enabled=enabled)
        if mapping is not None:
            from .managed_scope import mapping_preview, retire_mapping_projection
            preview = mapping_preview(db, mapping, proposed)
            if action == "preview":
                return JSONResponse(preview, headers={"Cache-Control": "no-store"})
            if preview_token != preview["token"]:
                raise HTTPException(409, detail="Preview the resulting access before saving this mapping; access may have changed")
            preserve = ((mapping.claim_path, mapping.expected_value, mapping.role_id) == (claim_path, expected_value, role_id)
                        and scope == "cats_managed" and enabled)
            retire_mapping_projection(db, mapping, preserve_eligibility=preserve)
        elif action == "preview":
            return JSONResponse({"token": "", "users": [], "note": "New mapping: claims are synchronized on the next OIDC login. CATS-managed roles without assigned scope grant no access."})
        if mapping is None:
            mapping = OidcClaimMapping()
            db.add(mapping)
        mapping.claim_path, mapping.expected_value, mapping.role_id = claim_path, expected_value, role_id
        mapping.global_scope, mapping.service_id, mapping.group_id = scope == "global", service_id, group_id
        mapping.scope_mode = proposed["scope_mode"]
        mapping.enabled = enabled
        db.flush()
        record_audit(db, auth, "oidc.mapping_saved", "oidc_mapping", mapping.id,
            claim_path=claim_path, expected_value=expected_value, role_id=role_id,
            scope=scope, scope_id=scope_id if scope != "global" else None, enabled=enabled)
    else:
        raise HTTPException(422, detail="Unknown mapping action")
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/cyber-warning-policy")
def save_cyber_warning_policy(csrf_token: str = Form(), conditions: list[str] = Form(default=[]),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    known = {"critical_high", "kev", "watchlist", "poam", "kind", "missing_evidence"}
    if set(conditions) - known:
        raise HTTPException(422, detail="Unknown warning condition")
    policy = {key: key in conditions for key in sorted(known)}
    _set_config_value(db, auth, "cyber_warning_policy", json.dumps(policy), None)
    record_audit(db, auth, "cyber_warning_policy.updated", "portal", "global", conditions=policy)
    db.commit()
    return RedirectResponse("/admin/general-policy?saved=1", status_code=303)


@app.post("/admin/configuration/validator")
def save_validator_configuration(
    csrf_token: str = Form(), endpoint: str = Form(default=""), client_certificate: str = Form(default=""),
    client_key: str = Form(default=""), ca_certificate: str = Form(default=""), action: str = Form(default="save"),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    current = parse_json(get_global_configuration(db).get("validator_configuration"), {})
    if action == "save":
        endpoint = endpoint.strip().rstrip("/")
        parsed = urllib.parse.urlparse(endpoint)
        if endpoint and (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password):
            raise HTTPException(422, detail="Validator endpoint must be credential-free HTTPS")
        current["endpoint"] = endpoint
        if client_certificate.strip():
            if len(client_certificate) > 65536 or "BEGIN CERTIFICATE" not in client_certificate:
                raise HTTPException(422, detail="Client certificate must be PEM")
            current["client_certificate"] = client_certificate.strip()
        if ca_certificate.strip():
            if len(ca_certificate) > 65536 or "BEGIN CERTIFICATE" not in ca_certificate:
                raise HTTPException(422, detail="Validator CA must be PEM")
            current["ca_certificate"] = ca_certificate.strip()
        if client_key.strip():
            if len(client_key) > 65536 or "PRIVATE KEY" not in client_key:
                raise HTTPException(422, detail="Client key must be PEM")
            current["client_key"] = encrypt_secret(client_key.strip())
        _set_config_value(db, auth, "validator_configuration", json.dumps(current), None)
        record_audit(db, auth, "validator.configuration_updated", "portal", "global",
                     endpoint=endpoint, client_certificate_changed=bool(client_certificate),
                     client_key_changed=bool(client_key), ca_changed=bool(ca_certificate))
        db.commit()
        return RedirectResponse("/admin/configuration?saved=1", status_code=303)
    if action != "test":
        raise HTTPException(422, detail="Unknown validator action")
    try:
        result = validator_health(current)
        if result.get("schema_version") != VALIDATION_PACKAGE_VERSION:
            raise ValueError("Validator schema version is incompatible")
        message = f"Connected; mTLS verified; ready={bool(result.get('ready'))}; active={result.get('active_jobs')}/{result.get('max_jobs')}; schema={result.get('schema_version')}"
    except Exception as exc:
        message = f"Connection failed: {type(exc).__name__}"
        diagnostic = capture_failure(exc, component="Validator", operation="Test validator connection",
            context={"failed_stage": "validator connection test"})
        message += f"; diagnostic {diagnostic['error_id']}"
    record_audit(db, auth, "validator.connection_tested", "portal", "global", success=message.startswith("Connected"))
    db.commit()
    return RedirectResponse("/admin/configuration?validator_result=" + urllib.parse.quote(message), status_code=303)


@app.post("/admin/configuration/security-data/automatic")
def save_security_data_automatic_refresh(csrf_token: str = Form(), enabled: bool = Form(False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    _set_config_value(db, auth, "security_data_auto_refresh", "true" if enabled else "false", None)
    record_audit(db, auth, "security_data.automatic_refresh_changed", "portal", "global", enabled=enabled)
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1#data", status_code=303)


@app.post("/admin/configuration/security-data/{source_key}")
def manage_security_data_source(source_key: str, csrf_token: str = Form(), action: str = Form(),
    source: str = Form(default=""), file: UploadFile | None = File(default=None),
    grype_listing: UploadFile | None = File(default=None),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    if source_key not in SECURITY_DATA_KEYS or action not in {"save", "refresh", "upload"}:
        raise HTTPException(422, detail="Unknown security data action")
    has_listing = grype_listing is not None and bool(grype_listing.filename)
    if has_listing and (source_key != "grype" or action != "upload"):
        raise HTTPException(422, detail="Use latest.json with a manual Grype database upload")
    if action == "save":
        daily_security_data.save_source(db, auth, source_key, source)
    else:
        record = daily_security_data.lock_source(db, source_key)
        if action == "upload" and (file is None or not file.filename):
            if source_key == "grype":
                raise HTTPException(422, detail="Select the Grype database archive (.tar.zst) to upload")
            raise HTTPException(422, detail="Upload a database or feed file")
        upload = None
        if action == "upload":
            upload = file.file if source_key == "grype" else file.file.read(MAX_SECURITY_DATA_UPLOAD + 1)
        listing = grype_listing.file.read(MAX_GRYPE_LISTING + 1) if has_listing else None
        daily_security_data.refresh_source(db, record, auth=auth, upload=upload, grype_listing=listing,
                                          refresh=refresh_security_data)
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1#data", status_code=303)


@app.post("/admin/configuration/oidc-test")
def test_oidc_configuration(csrf_token: str = Form(), db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    check_csrf(auth, csrf_token)
    config = parse_json(get_global_configuration(db).get("oidc_configuration"), {})
    try:
        from .auth import oidc_discovery
        oidc_discovery(config, configured_ca_bundle(get_global_configuration(db)))
        result = "OIDC discovery succeeded"
    except Exception as exc:
        diagnostic = capture_failure(f"OIDC discovery failed ({type(exc).__name__})",
            component="Authentication / OIDC", operation="Test OIDC configuration")
        result = f"OIDC discovery failed ({type(exc).__name__}); diagnostic {diagnostic['error_id']}"
    return RedirectResponse(f"/admin/configuration?saved=1&oidc_result={urllib.parse.quote(result)}", status_code=303)


@app.get("/admin/configuration/registries")
def registry_settings(db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    if is_replica():
        raise HTTPException(403, detail="Scanning and patching are unavailable in replica mode")
    return {"items": configured_registries(get_global_configuration(db))}


@app.post("/admin/configuration/registries")
def save_registry_configuration(
    csrf_token: str = Form(), from_setup: bool = Form(False), registry_id: str = Form(default=""), display_name: str = Form(default=""),
    endpoint: str = Form(default=""), namespace: str = Form(default=""), auth_mode: str = Form(default="none"),
    use_for_remediation: bool = Form(default=False),
    username: str = Form(default=""), password: str = Form(default=""), action: str = Form(default="save"),
    from_registry: bool = Form(False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    if from_setup:
        require_initial_setup(auth)
    configuration = get_global_configuration(db)
    registries = parse_json(configuration.get("oci_registries"), [])
    if not isinstance(registries, list): registries = []
    registry_id = registry_id.strip() or uuid.uuid4().hex[:12]
    existing = next((item for item in registries if str(item.get("id")) == registry_id), None)
    if action == "create":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", registry_id):
            raise HTTPException(422, detail="Start the registry ID with a letter or number and use only letters, numbers, periods, underscores or hyphens")
        if existing is not None:
            raise HTTPException(409, detail="This registry ID is already in use. Choose another ID or edit the existing registry.")
    elif action == "update" and existing is None:
        raise HTTPException(404, detail="This registry was removed. Refresh the page before making more changes.")
    if action == "delete":
        registries = [item for item in registries if str(item.get("id")) != registry_id]
    else:
        endpoint = _validate_endpoint(endpoint)
        if from_setup:
            parsed = urllib.parse.urlsplit(endpoint)
            if parsed.scheme != "https" or parsed.path:
                raise HTTPException(422, detail="Enter an HTTPS registry host and put the project path in Namespace")
            if auth_mode == "credentials" and not (username.strip() and password.strip()):
                raise HTTPException(422, detail="Enter both a registry username and a password or token")
        if auth_mode not in {"none", "credentials"}:
            raise HTTPException(422, detail="Unsupported registry authentication mode")
        if from_registry:
            if not display_name.strip() or len(display_name.strip()) > 120:
                raise HTTPException(422, detail="Enter a registry name of up to 120 characters")
            parsed = urllib.parse.urlsplit(endpoint)
            if parsed.path or (auth_mode == "credentials" and parsed.scheme != "https"):
                raise HTTPException(422, detail="Enter a registry host, put the project in the prefix and use HTTPS for credentials")
            namespace = namespace.strip().strip("/")
            if len(namespace) > 240 or (namespace and not re.fullmatch(r"[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*", namespace)):
                raise HTTPException(422, detail="Enter a lowercase repository or project prefix without a tag or digest")
        if auth_mode == "credentials":
            retained = existing and existing.get("password") and existing.get("endpoint") == endpoint
            if not username.strip() or (not password.strip() and not retained):
                raise HTTPException(422, detail="Enter a username and password or token for this registry endpoint")
        if existing is None:
            existing = {"id": registry_id}
            registries.append(existing)
        existing.update({"display_name": display_name.strip()[:120] or endpoint, "endpoint": endpoint,
                         "namespace": namespace.strip()[:240], "auth_mode": auth_mode, "username": username.strip()[:240],
                         "use_for_remediation": bool(use_for_remediation)})
        if use_for_remediation:
            for item in registries:
                if item is not existing:
                    item["use_for_remediation"] = False
        if auth_mode == "none":
            existing.update(username="", password="")
        elif password.strip():
            existing["password"] = encrypt_secret(password.strip())
        existing.setdefault("password", "")
        existing.update(status="Not tested", status_detail="")
    _set_config_value(db, auth, "oci_registries", json.dumps(registries), None)
    record_audit(db, auth, "configuration.oci_registry_updated", "portal", "global", registry_id=registry_id, registry_action=action)
    db.commit()
    if from_registry:
        return {"items": configured_registries({"oci_registries": json.dumps(registries)})}
    if from_setup:
        return RedirectResponse("/admin/initial-setup?step=registries", status_code=303)
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/registry-test")
def test_registry_configuration(
    registry_id: str = Form(), csrf_token: str = Form(), from_setup: bool = Form(False),
    from_registry: bool = Form(False),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    if from_setup:
        require_initial_setup(auth)
    configuration = get_global_configuration(db)
    registries = parse_json(configuration.get("oci_registries"), [])
    item = next((entry for entry in registries if str(entry.get("id")) == registry_id), None)
    if not item:
        raise HTTPException(404, detail="Registry was not found")
    status_text, detail = "Reachable", "Registry endpoint responded"
    try:
        request = urllib.request.Request(str(item.get("endpoint")) + "/v2/", method="GET")
        if item.get("auth_mode") == "credentials" and item.get("username") and item.get("password"):
            import base64
            token = base64.b64encode(f"{item['username']}:{decrypt_secret(item['password'])}".encode()).decode()
            request.add_unredirected_header("Authorization", f"Basic {token}")
        ca_bundle = configured_ca_bundle(configuration)
        if ca_bundle:
            import ssl
            context = ssl.create_default_context()
            context.load_verify_locations(cadata=ca_bundle)
            with urllib.request.urlopen(request, timeout=10, context=context) as response:
                if response.status >= 400: raise RuntimeError(f"HTTP {response.status}")
        else:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status >= 400: raise RuntimeError(f"HTTP {response.status}")
    except Exception as exc:
        diagnostic = capture_failure(exc, component="OCI registry", operation="Test registry connection",
            resource={"registry_id": registry_id}, context={"failed_stage": "registry connection test"})
        status_text, detail = "Unavailable", f"{sanitize(str(exc))[:140]}; diagnostic {diagnostic['error_id']}"
    for entry in registries:
        if str(entry.get("id")) == registry_id:
            entry["status"], entry["status_detail"] = status_text, detail[:240]
    _set_config_value(db, auth, "oci_registries", json.dumps(registries), None)
    record_audit(db, auth, "configuration.oci_registry_tested", "portal", "global", registry_id=registry_id, status=status_text)
    db.commit()
    if from_registry:
        return {"items": configured_registries({"oci_registries": json.dumps(registries)}), "message": detail}
    if from_setup:
        return RedirectResponse("/admin/initial-setup?step=registries", status_code=303)
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


def _set_config_value(db: Session, auth: AuthContext, key: str, value: str, group_id: int | None) -> None:
    storage_key = scoped_setting_key(key, group_id)
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
    if not setting:
        setting = PortalSetting(key=storage_key, group_id=group_id); db.add(setting)
    setting.value = value; setting.updated_by_id = auth.user.id; setting.updated_at = utcnow()


@app.post("/admin/configuration/signing")
def save_signing_configuration(
    csrf_token: str = Form(), private_key: UploadFile | None = File(None),
    public_key: UploadFile | None = File(None), key_password: str = Form(""),
    enabled: bool = Form(False), action: str = Form("save"),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    try:
        from .oci_lifecycle import retain_public_key
        from .release_key_rotation import lock_configuration, prepare_configuration
        lock_configuration(db)
        previous = {}
        # Keep public verification material available after rotation/removal.
        try:
            previous = signing.configuration(get_global_configuration(db))
            retain_public_key(db, previous)
        except ValueError:
            pass  # A malformed old key must not prevent administrators repairing it.
        current = {} if action == "remove" or (private_key and private_key.filename) else signing.configuration(get_global_configuration(db))
        if action == "remove":
            current = {}
        elif action == "save":
            if private_key and private_key.filename:
                private = private_key.file.read(signing.MAX_KEY_BYTES + 1)
                public = public_key.file.read(signing.MAX_KEY_BYTES + 1) if public_key and public_key.filename else b""
                current = signing.store_keys(private, public, key_password, enabled)
                current = prepare_configuration(db, previous, current)
            elif (public_key and public_key.filename) or key_password:
                raise ValueError("Upload the private key again to change its public key or password.")
            else:
                current["enabled"] = enabled
                if enabled:
                    signing.job_material({signing.SETTING: json.dumps(current)}, "push")
                current["updated_at"] = utcnow().isoformat()
        else:
            raise ValueError("Unknown signing configuration action.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    retain_public_key(db, current)
    _set_config_value(db, auth, signing.SETTING, json.dumps(current), None)
    record_audit(db, auth, "configuration.signing_updated", "portal", "global",
                 enabled=current.get("enabled", False), key_fingerprint=current.get("fingerprint"), removed=action == "remove")
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1#signing", status_code=303)


@app.post("/admin/signing-policy")
def save_signing_policy(
    approval_validity_days: str = Form(), group_id: str = Form(),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    if selected_group_id is None or db.get(Group, selected_group_id) is None:
        raise HTTPException(422, detail="Select an existing owning group for the signing validity policy")
    try:
        days = release_validity.validate_days(approval_validity_days)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    _set_config_value(db, auth, release_validity.PORTAL_SETTING, str(days), selected_group_id)
    record_audit(db, auth, "signing_policy.updated", "group", str(selected_group_id),
                 approval_validity_days=days)
    db.commit()
    return RedirectResponse(f"/admin/general-policy?saved=1&group_id={selected_group_id}", status_code=303)


@app.get("/admin/configuration/signing/public-key", response_class=PlainTextResponse)
def download_signing_public_key(db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope)):
    pem = signing.configuration(get_global_configuration(db)).get("public_key")
    if not pem:
        raise HTTPException(status_code=404, detail="No signing public key is configured")
    return PlainTextResponse(pem, headers={"Content-Disposition": 'attachment; filename="cosign.pub"'})


@app.post("/admin/configuration/trusted-certificates")
async def update_trusted_certificates(
    csrf_token: str = Form(), from_setup: bool = Form(False), certificate: UploadFile | None = File(default=None),
    remove_fingerprint: str = Form(default=""), db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    if from_setup:
        require_initial_setup(auth)
    configuration = get_global_configuration(db)
    certificates = parse_json(configuration.get("trusted_ca_certificates"), [])
    if certificate and certificate.filename:
        payload = await certificate.read()
        try:
            uploaded = certificate_bundle_metadata(payload)
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(422, detail=str(exc))
        merged = merge_certificate_metadata(certificates, uploaded)
        if len(merged) == len(certificates):
            raise HTTPException(409, detail="All certificates in that upload are already configured")
        certificates = merged
    if remove_fingerprint:
        certificates = [item for item in certificates if item.get("fingerprint") != remove_fingerprint]
    _set_config_value(db, auth, "trusted_ca_certificates", json.dumps(certificates), None)
    record_audit(db, auth, "configuration.trusted_ca_updated", "portal", "global", changed=["trusted_ca_certificates"])
    db.commit()
    if from_setup:
        return RedirectResponse("/admin/initial-setup?step=certificates", status_code=303)
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/repositories")
def update_repository_policies(
    csrf_token: str = Form(), policy_json: str = Form(default="{}"), definitions_json: str = Form(default="{}"),
    os_id: str = Form(default=""), edit_os_id: str = Form(default=""), action: str = Form(default="save"),
    mode: str = Form(default="default"), url: str = Form(default=""), display_name: str = Form(default=""),
    package_manager: str = Form(default=""), remove_os_id: str = Form(default=""),
    verify_tls: list[str] = Form(default=[]), verify_packages: list[str] = Form(default=[]),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    configuration = get_global_configuration(db)
    policies = parse_json(configuration.get("repository_policies"), {})
    definitions = parse_json(configuration.get("os_definitions"), {})
    if not isinstance(policies, dict): policies = {}
    if not isinstance(definitions, dict): definitions = {}
    key = (edit_os_id or os_id).strip().lower()
    if action == "delete" or remove_os_id:
        key = (remove_os_id or key).strip().lower()
        if key in OS_DEFINITIONS:
            raise HTTPException(422, detail="Built-in operating systems cannot be removed")
        definitions.pop(key, None); policies.pop(key, None)
    else:
        if not key: raise HTTPException(422, detail="Operating system is required")
        def posted_bool(values: list[str]) -> bool:
            if not values:
                return True
            decoded = [policy_bool(value, None) for value in values]
            if any(value is None for value in decoded):
                raise HTTPException(422, detail="Repository verification settings are invalid")
            return any(decoded)
        tls_verified = posted_bool(verify_tls)
        packages_verified = posted_bool(verify_packages)
        valid, message = validate_policy(key, mode, url, tls_verified, packages_verified)
        if not valid: raise HTTPException(422, detail=message)
        if key in OS_DEFINITIONS:
            # Built-in IDs and capabilities are immutable, but their mirror
            # policy can be changed independently.
            pass
        else:
            name = display_name.strip()[:120]
            manager = package_manager.strip().lower()
            valid, message = validate_os_definition(key, name, manager)
            if not valid: raise HTTPException(422, detail=message)
            definitions[key] = {"name": name, "package_manager": manager}
        policies[key] = {
            "mode": mode, "url": url.strip() if mode == "custom" else "",
            "verify_tls": tls_verified, "verify_packages": packages_verified,
        }
    _set_config_value(db, auth, "repository_policies", json.dumps(policies), None)
    _set_config_value(db, auth, "os_definitions", json.dumps(definitions), None)
    record_audit(
        db, auth, "configuration.repositories_updated", "portal", "global",
        changed=["repository_policies", "os_definitions"],
        os_id=key, verify_tls=policies.get(key, {}).get("verify_tls", True),
        verify_packages=policies.get(key, {}).get("verify_packages", True),
    )
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/os-definitions")
def update_os_definitions(
    csrf_token: str = Form(), group_id: str = Form(default=""), definitions_json: str = Form(default="{}"),
    os_id: str = Form(default=""), display_name: str = Form(default=""), package_manager: str = Form(default=""),
    remove_os_id: str = Form(default=""), db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = None
    definitions = parse_json(definitions_json, {})
    if not isinstance(definitions, dict):
        definitions = {}
    if remove_os_id:
        key = remove_os_id.strip().lower()
        if key in OS_DEFINITIONS:
            raise HTTPException(422, detail="Built-in operating systems cannot be removed")
        definitions.pop(key, None)
    else:
        key = os_id.strip().lower()
        if key in OS_DEFINITIONS:
            raise HTTPException(422, detail="Built-in operating systems cannot be replaced")
        name = display_name.strip()[:120]
        valid, message = validate_os_definition(key, name, package_manager)
        if not valid:
            raise HTTPException(422, detail=message)
        definitions[key] = {"name": name, "package_manager": package_manager}
    _set_config_value(db, auth, "os_definitions", json.dumps(definitions), selected_group_id)
    record_audit(db, auth, "configuration.os_definition_updated", "portal", "global", changed=["os_definitions"])
    db.commit()
    return RedirectResponse("/admin/configuration?saved=1", status_code=303)


@app.post("/admin/configuration/repository-test")
def repository_test(
    csrf_token: str = Form(), url: str = Form(default=""), os_id: str = Form(default=""),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    if not url.strip():
        ok, message = True, "Image-defined repositories are supplied by the scanned image"
    else:
        ok, message = test_repository(url.strip())
    result = ("ok:" if ok else "error:") + message
    return RedirectResponse(f"/admin/configuration?edit_os_id={urllib.parse.quote(os_id.strip().lower())}&repository_result={urllib.parse.quote(result)}", status_code=303)


@app.post("/admin/evidence-policy")
def save_evidence_policy(
    skipped_images_incomplete: str = Form(default="true"), incomplete_noncompliant: str = Form(default="true"),
    group_id: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    if skipped_images_incomplete not in {"true", "false"}:
        raise HTTPException(422, detail="Unsupported skipped-image policy")
    if incomplete_noncompliant not in {"true", "false"}:
        raise HTTPException(422, detail="Unsupported incomplete-evidence policy")
    values = {
        "skipped_images_incomplete": skipped_images_incomplete,
        "incomplete_noncompliant": incomplete_noncompliant,
    }
    for key, value in values.items():
        storage_key = scoped_setting_key(key, selected_group_id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=selected_group_id)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "evidence_policy.updated", "group" if selected_group_id else "portal", str(selected_group_id or "global"), changed=list(values))
    db.commit()
    return RedirectResponse("/admin/general-policy?saved=1" + (f"&group_id={selected_group_id}" if selected_group_id else ""), status_code=303)


@app.post("/admin/workflow-policy")
def save_workflow_policy(
    warning_days: str = Form(default="14"), exception_max_days: str = Form(default="365"),
    group_id: str = Form(default=""),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    try:
        warning_window = int(warning_days)
        maximum_exception = int(exception_max_days)
    except ValueError as exc:
        raise HTTPException(422, detail="Workflow policy values must be numbers") from exc
    if warning_window < 1 or warning_window > 3650:
        raise HTTPException(422, detail="Warning window must be between 1 and 3650 days")
    if maximum_exception < 0 or maximum_exception > 3650:
        raise HTTPException(422, detail="Maximum exception duration must be between 0 and 3650 days")
    values = {"warning_days": str(warning_window), "exception_max_days": str(maximum_exception)}
    for key, value in values.items():
        storage_key = scoped_setting_key(key, selected_group_id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=selected_group_id)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "workflow_policy.updated", "group" if selected_group_id else "portal", str(selected_group_id or "global"), changed=list(values))
    db.commit()
    return RedirectResponse("/admin/general-policy?saved=1" + (f"&group_id={selected_group_id}" if selected_group_id else ""), status_code=303)


@app.post("/admin/compliance")
def save_compliance(
    compliance_mode: str = Form(default="risk_based"), overdue_days: str = Form(),
    kev_enabled: str = Form(default="true"),
    kev_noncompliant: str = Form(default="true"), epss_enabled: str = Form(default="true"),
    epss_threshold: str = Form(default="0.90"), epss_severity: list[str] = Form(default=[]),
    epss_rule_threshold: list[str] = Form(default=[]), epss_rule_noncompliant: list[str] = Form(default=[]),
    minimum_severity: str = Form(default="None"),
    raw_due_severity: list[str] = Form(default=[]), raw_due_days: list[str] = Form(default=[]),
    group_id: str = Form(default=""), csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    try:
        overdue = int(overdue_days)
    except ValueError as exc:
        raise HTTPException(422, detail="Compliance thresholds must be numbers") from exc
    if overdue < 1 or overdue > 3650:
        raise HTTPException(422, detail="CVE aging threshold must be between 1 and 3650 days")
    if compliance_mode not in {"raw", "risk_based"}:
        raise HTTPException(422, detail="Unsupported compliance mode")
    if any(value not in {"true", "false"} for value in (kev_enabled, kev_noncompliant, epss_enabled)):
        raise HTTPException(422, detail="Risk policy switches must be true or false")
    if minimum_severity not in {"None", "Low", "Medium", "High", "Critical"}:
        raise HTTPException(422, detail="Unsupported minimum severity")
    try:
        epss_value = float(epss_threshold)
    except ValueError as exc:
        raise HTTPException(422, detail="EPSS threshold must be a number") from exc
    if epss_value < 0 or epss_value > 1:
        raise HTTPException(422, detail="EPSS threshold must be between 0 and 1")
    rules = []
    for index, severity in enumerate(epss_severity):
        severity = severity.strip()
        if not severity:
            continue
        threshold_text = epss_rule_threshold[index] if index < len(epss_rule_threshold) else ""
        try:
            threshold = float(threshold_text)
        except ValueError as exc:
            raise HTTPException(422, detail="Each EPSS rule threshold must be a number") from exc
        if threshold < 0 or threshold > 1:
            raise HTTPException(422, detail="Each EPSS rule threshold must be between 0 and 1")
        noncompliant = index < len(epss_rule_noncompliant) and epss_rule_noncompliant[index] == "true"
        rules.append({"severity": severity, "threshold": threshold, "noncompliant": noncompliant})
    if not rules:
        rules = [{"severity": "Any", "threshold": epss_value, "noncompliant": True}]
    raw_rules = []
    for index, severity in enumerate(raw_due_severity):
        severity = severity.strip()
        if not severity:
            continue
        days_text = raw_due_days[index] if index < len(raw_due_days) else ""
        try:
            days = int(days_text)
        except ValueError as exc:
            raise HTTPException(422, detail="Each raw due-date rule must be a whole number") from exc
        if days < 1 or days > 3650:
            raise HTTPException(422, detail="Raw due-date rules must be between 1 and 3650 days")
        raw_rules.append({"severity": severity, "days": days})
    if not raw_rules:
        raw_rules = [{"severity": "Critical", "days": 30}, {"severity": "High", "days": 60}, {"severity": "Medium", "days": 90}, {"severity": "Low", "days": 120}]
    values = {
        "compliance_mode": compliance_mode, "overdue_days": str(overdue),
        "kev_enabled": kev_enabled,
        "kev_noncompliant": kev_noncompliant, "epss_enabled": epss_enabled,
        "epss_threshold": str(epss_value), "epss_rules": json.dumps(rules, separators=(",", ":")),
        "minimum_severity": minimum_severity,
        "raw_due_rules": json.dumps(raw_rules, separators=(",", ":")),
    }
    for key, value in values.items():
        storage_key = scoped_setting_key(key, selected_group_id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=selected_group_id)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "vulnerability_policy.updated", "group" if selected_group_id else "portal", str(selected_group_id or "global"), changed=list(values))
    db.commit()
    return RedirectResponse("/admin/compliance?saved=1" + (f"&group_id={selected_group_id}" if selected_group_id else ""), status_code=303)


@app.post("/admin/compliance-frameworks")
def save_hardening_policy(
    hardening_overdue_days: str = Form(default="90"),
    hardening_noncompliant: str = Form(default="true"),
    group_id: str = Form(default=""), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_global_config_scope),
):
    check_csrf(auth, csrf_token)
    selected_group_id = requested_group_scope(group_id, db, auth)
    try:
        threshold = int(hardening_overdue_days)
    except ValueError as exc:
        raise HTTPException(422, detail="Hardening threshold must be a whole number") from exc
    if threshold < 1 or threshold > 3650:
        raise HTTPException(422, detail="Hardening threshold must be between 1 and 3650 days")
    if hardening_noncompliant not in {"true", "false"}:
        raise HTTPException(422, detail="Hardening treatment must be true or false")
    values = {"hardening_overdue_days": str(threshold), "hardening_noncompliant": hardening_noncompliant}
    for key, value in values.items():
        storage_key = scoped_setting_key(key, selected_group_id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == storage_key))
        if not setting:
            setting = PortalSetting(key=storage_key, group_id=selected_group_id)
            db.add(setting)
        setting.value = value
        setting.updated_by_id = auth.user.id
        setting.updated_at = utcnow()
    record_audit(db, auth, "hardening_policy.updated", "group" if selected_group_id else "portal", str(selected_group_id or "global"), changed=list(values))
    db.commit()
    return RedirectResponse("/admin/compliance-frameworks?saved=1" + (f"&group_id={selected_group_id}" if selected_group_id else ""), status_code=303)


@app.post("/admin/users")
def create_user(
    username: str = Form(), display_name: str = Form(), password: str = Form(),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("user.manage")),
):
    check_csrf(auth, csrf_token)
    username = username.strip().lower()
    if not username or db.scalar(select(User).where(User.username == username)):
        raise HTTPException(409, detail="Username is invalid or already exists")
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    user = User(username=username, display_name=display_name.strip() or username,
                password_hash=password_hash, must_change_password=True)
    db.add(user)
    db.flush()
    record_audit(db, auth, "user.created", "user", user.id, username=username)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/roles")
def create_role(
    name: str = Form(), description: str = Form(default=""), permissions: list[str] = Form(default=[]),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("role.manage")),
):
    check_csrf(auth, csrf_token)
    selected = sorted(set(permissions))
    if not name.strip() or db.scalar(select(Role).where(Role.name == name.strip())):
        raise HTTPException(409, detail="Role name is invalid or already exists")
    if any(item not in PERMISSIONS for item in selected):
        raise HTTPException(422, detail="Unknown permission")
    role = Role(name=name.strip(), description=description.strip(), permissions=selected, system=False)
    db.add(role)
    db.flush()
    record_audit(db, auth, "role.created", "role", role.id, name=role.name, permissions=selected)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/assignments")
def assign_role(
    user_id: int = Form(), role_id: int = Form(), service_ids: list[int] = Form(default=[]),
    service_id: str = Form(default=""), group_id: str = Form(default=""),
    assignment_mode: str = Form(default="local"), explicit_global: bool = Form(default=False),
    csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_account_operator),
):
    check_csrf(auth, csrf_token)
    scoped = not auth.has("role.manage")
    from .access_requests import is_cybersecurity
    if scoped and not is_cybersecurity(auth):
        raise HTTPException(403, detail="Role management access required")
    user, role = db.get(User, user_id), db.get(Role, role_id)
    if not user or not role:
        raise HTTPException(404)
    if assignment_mode not in {"local", "cats_scope"}:
        raise HTTPException(422, detail="Unknown assignment mode")
    if assignment_mode == "cats_scope" and not db.scalar(select(OidcClaimMapping.id).where(
            OidcClaimMapping.role_id == role_id, OidcClaimMapping.scope_mode == "cats_managed")):
        raise HTTPException(422, detail="Configure a CATS-managed scope mapping for this role first")
    selected_service_ids = list(dict.fromkeys(service_ids))
    try:
        if not selected_service_ids and service_id:
            selected_service_ids = [int(service_id)]
        group_scope = int(group_id) if group_id else None
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, detail="Select a valid scope") from exc
    if scoped:
        group_ids = {group.id for group in manageable_groups(db, auth)}
        if assignment_mode != "local" or explicit_global or group_scope not in group_ids:
            raise HTTPException(403, detail="Select an authorized group for a local grant")
        if not any(scoped_assignment_visible(a, group_ids) for a in AuthContext(user, auth.session).effective_assignments):
            raise HTTPException(403, detail="Account is outside your managed groups")
        if not scoped_role_allowed(auth, role, group_scope, to_self=user.id == auth.user.id):
            raise HTTPException(403, detail="Role exceeds your delegation authority")
        group = db.get(Group, group_scope)
        if any(sid not in {service.id for service in group.services} for sid in selected_service_ids):
            raise HTTPException(403, detail="Service is outside the selected group")
    if any(not db.get(Service, selected_id) for selected_id in selected_service_ids) or (group_scope is not None and not db.get(Group, group_scope)):
        raise HTTPException(422, detail="The selected scope does not exist")
    if assignment_mode == "cats_scope" and not selected_service_ids and group_scope is None and not explicit_global:
        raise HTTPException(422, detail="Select services or a group, or explicitly approve global access")
    if selected_service_ids and group_scope is not None:
        if role.name != "Service Manager":
            raise HTTPException(422, detail="Only Service Manager assignments may combine group and service scope")
        group = db.get(Group, group_scope)
        if not group or any(not db.get(Service, selected_id) or not any(item.id == selected_id for item in group.services) for selected_id in selected_service_ids):
            raise HTTPException(422, detail="Every selected service must belong to the selected group")
    if (selected_service_ids or group_scope is not None) and any(p in role.permissions for p in {"user.manage", "role.manage", "service.delete"}):
        raise HTTPException(422, detail="Administrative permissions must be assigned globally")
    scopes = selected_service_ids or [None]
    try:
        for scope in scopes:
            exists = db.scalar(select(UserRoleAssignment).where(
                UserRoleAssignment.user_id == user_id, UserRoleAssignment.role_id == role_id,
                UserRoleAssignment.service_id == scope,
                UserRoleAssignment.group_id == group_scope,
            ))
            if exists and exists.source != assignment_mode:
                raise HTTPException(409, detail="This role and scope already have another grant source; remove it explicitly before changing its source")
            if not exists:
                assignment = UserRoleAssignment(user_id=user_id, role_id=role_id, service_id=scope, group_id=group_scope, source=assignment_mode)
                db.add(assignment)
                db.flush()
                record_audit(db, auth, "role.assigned", "user_role_assignment", assignment.id,
                             user_id=user_id, role_id=role_id, service_id=scope, group_id=group_scope, source=assignment_mode)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, detail="One or more selected assignments already exist or conflict with an existing assignment") from exc
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/assignments/{assignment_id}/delete")
def remove_assignment(
    assignment_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_account_operator),
):
    check_csrf(auth, csrf_token)
    assignment = db.get(UserRoleAssignment, assignment_id)
    if not assignment:
        raise HTTPException(404)
    if assignment.source == "oidc" or assignment.oidc_mapping_id:
        raise HTTPException(409, detail="OIDC-managed grants must be changed through their mapping")
    if not auth.has("role.manage"):
        from .access_requests import is_cybersecurity
        group_ids = {group.id for group in manageable_groups(db, auth)}
        if not is_cybersecurity(auth) or not may_remove_scoped_assignment(auth, assignment, group_ids):
            raise HTTPException(403, detail="Assignment is outside your delegation authority")
    if assignment.user_id == auth.user.id and assignment.role.name == "Administrator":
        raise HTTPException(409, detail="You cannot remove your own Administrator role")
    record_audit(db, auth, "role.unassigned", "user_role_assignment", assignment.id,
                 user_id=assignment.user_id, role_id=assignment.role_id, service_id=assignment.service_id)
    db.delete(assignment)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{user_id}/toggle")
def toggle_user(
    user_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("user.manage")),
):
    check_csrf(auth, csrf_token)
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404)
    from .account_models import AccountRetirement
    if db.get(AccountRetirement, user.id):
        raise HTTPException(409, detail="Retired accounts cannot be reactivated")
    if user.id == auth.user.id:
        raise HTTPException(409, detail="You cannot disable your own account")
    user.enabled = not user.enabled
    if not user.enabled:
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    record_audit(db, auth, "user.enabled" if user.enabled else "user.disabled", "user", user.id)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{user_id}/reset-password")
def reset_user_password(
    user_id: int, temporary_password: str = Form(), csrf_token: str = Form(),
    db: Session = Depends(get_db), auth: AuthContext = Depends(require_permission("user.manage")),
):
    check_csrf(auth, csrf_token)
    user = db.get(User, user_id)
    if not user or not user.password_hash:
        raise HTTPException(404)
    from .account_models import AccountRetirement
    if db.get(AccountRetirement, user.id):
        raise HTTPException(409, detail="Retired accounts cannot authenticate")
    try:
        user.password_hash = hash_password(temporary_password)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    user.must_change_password = True
    user.failed_login_count = 0
    user.locked_until = None
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    record_audit(db, auth, "user.password_reset", "user", user.id)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{user_id}/delete")
def delete_user_account(
    user_id: int, csrf_token: str = Form(), db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission("user.manage")),
):
    check_csrf(auth, csrf_token)
    if user_id == auth.user.id:
        raise HTTPException(409, detail="You cannot delete your own account")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, detail="User account not found")
    from .account_models import AccountRetirement, OidcAccountIdentity
    if db.scalar(select(AccountRetirement).where(or_(AccountRetirement.user_id == user.id,
            AccountRetirement.survivor_id == user.id, AccountRetirement.administrator_id == user.id))):
        raise HTTPException(409, detail="Accounts referenced by a merge must be retained for historical attribution")
    if db.scalar(select(OidcAccountIdentity).where(OidcAccountIdentity.user_id == user.id)):
        raise HTTPException(409, detail="Linked accounts must be disabled rather than deleted to preserve identity ownership")
    # Never remove the last global Administrator/break-glass account.
    administrator = db.scalar(select(Role).where(Role.name == "Administrator"))
    if administrator:
        remaining = db.scalar(select(func.count(UserRoleAssignment.id)).where(
            UserRoleAssignment.user_id == user.id,
            UserRoleAssignment.role_id == administrator.id,
            UserRoleAssignment.service_id.is_(None), UserRoleAssignment.group_id.is_(None),
        )) or 0
        if remaining and (db.scalar(select(func.count(UserRoleAssignment.id)).where(
            UserRoleAssignment.role_id == administrator.id,
            UserRoleAssignment.service_id.is_(None), UserRoleAssignment.group_id.is_(None),
            UserRoleAssignment.user_id != user.id,
        )) or 0) == 0:
            raise HTTPException(409, detail="The last global Administrator account cannot be deleted")
    if db.scalar(select(cyber_approvals.CyberApproval.id).where(or_(
        cyber_approvals.CyberApproval.requested_by_id == user.id,
        cyber_approvals.CyberApproval.decided_by_id == user.id)).limit(1)):
        raise HTTPException(409, detail="This account has retained Cyber approval records. Disable it to preserve approval history.")
    username, display_name = user.username, user.display_name
    db.execute(delete(access_requests.ServiceAccessRequest).where(access_requests.ServiceAccessRequest.user_id == user.id))
    # Keep credential attribution for retained jobs. A deleted issuer cannot be reused.
    db.execute(update(project_credentials.ProjectCredential).where(
        project_credentials.ProjectCredential.created_by_id == user.id).values(
            created_by_id=None, revoked_at=func.coalesce(project_credentials.ProjectCredential.revoked_at, utcnow())))
    db.execute(delete(announcements.AnnouncementRead).where(announcements.AnnouncementRead.user_id == user.id))
    for background_job in db.scalars(select(DurableJob).where(DurableJob.requested_by_id == user.id)):
        background_job.requested_by_id = None
        if background_job.status in {"queued", "running"}:
            background_job.status, background_job.stage = "cancelled", "Requesting account deleted"
            background_job.cancel_requested, background_job.completed_at = True, utcnow()
            background_job.lease_token = background_job.lease_until = None
    for event in db.scalars(select(AuditEvent).where(AuditEvent.actor_user_id == user.id)):
        detail = dict(event.detail or {})
        detail.setdefault("actor_username", username)
        detail.setdefault("actor_display_name", display_name)
        event.detail = detail
        event.actor_user_id = None
    for history in db.scalars(select(PoamHistory).where(PoamHistory.actor_user_id == user.id)):
        history.actor_user_id = None
    # Re-point non-null historical foreign keys to the administrator performing
    # the deletion; audit snapshots above preserve the original actor.
    from .models import WorkflowImportBatch
    for batch in db.scalars(select(WorkflowImportBatch).where(WorkflowImportBatch.requested_by_id == user.id)):
        batch.requested_by_id = auth.user.id
    for workflow in db.scalars(select(WorkflowRequest).where(WorkflowRequest.requested_by_id == user.id)):
        workflow.requested_by_id = auth.user.id
    for workflow in db.scalars(select(WorkflowRequest).where(WorkflowRequest.reviewed_by_id == user.id)):
        workflow.reviewed_by_id = auth.user.id
    for entry in db.scalars(select(PoamEntry).where(PoamEntry.created_by_id == user.id)):
        entry.created_by_id = auth.user.id
    for entry in db.scalars(select(PoamEntry).where(PoamEntry.approved_by_id == user.id)):
        entry.approved_by_id = auth.user.id
    for patch_job in db.scalars(select(PatchExecution).where(PatchExecution.requested_by_id == user.id)):
        patch_job.requested_by_id = auth.user.id
    for validation_run in db.scalars(select(DeploymentValidationRun).where(DeploymentValidationRun.requested_by_id == user.id)):
        validation_run.requested_by_id = None
    for setting in db.scalars(select(PortalSetting).where(PortalSetting.updated_by_id == user.id)):
        setting.updated_by_id = auth.user.id
    for image in db.scalars(select(ServiceImage).where(or_(ServiceImage.requested_by_id == user.id, ServiceImage.approved_by_id == user.id))):
        if image.requested_by_id == user.id:
            image.requested_by_id = None
        if image.approved_by_id == user.id:
            image.approved_by_id = None
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    db.execute(delete(UserRoleAssignment).where(UserRoleAssignment.user_id == user.id))
    record_audit(db, auth, "user.deleted", "user", user.id, username=username, display_name=display_name)
    db.delete(user)
    db.commit()
    return RedirectResponse("/admin", status_code=303)


@app.get("/cyber-approvals")
def cyber_approvals_page(request: Request, auth: AuthContext = Depends(require_user)):
    return templates.TemplateResponse(request, "cyber_approvals.html", page_context(auth))


@app.get("/approved-releases")
def approved_releases_page(request: Request, auth: AuthContext = Depends(require_user)):
    return templates.TemplateResponse(request, "approved_releases.html", page_context(auth))


@app.get("/admin/approved-release-destinations")
def approved_release_destinations_page(request: Request, auth: AuthContext = Depends(require_user)):
    if is_replica() or not auth.can_manage_group(None):
        cyber_approvals._permission(auth, "release.destination.manage")
    return templates.TemplateResponse(request, "approved_release_destinations.html", page_context(auth))


@app.get("/admin/risk-policy")
def risk_policy_page(request: Request, group_id: int | None = None, auth: AuthContext = Depends(require_user), db: Session = Depends(get_db)):
    if not any(a.service_id is None and "config.manage" in (a.role.permissions or []) for a in auth.effective_assignments):
        raise HTTPException(403, "Group configuration permission required")
    if group_id is not None:
        if not auth.can_manage_group(group_id):
            raise HTTPException(403, "Group configuration permission required")
        if db.get(Group, group_id) is None:
            raise HTTPException(404, "Group not found")
    return templates.TemplateResponse(request, "risk_intelligence.html", page_context(auth, selected_group_id=group_id))


@app.get("/risk-intelligence")
def risk_intelligence_page(request: Request, auth: AuthContext = Depends(require_user)):
    return RedirectResponse("/admin/risk-policy", status_code=307)

@app.get('/discovery', response_class=HTMLResponse)
def discovery_page(request: Request, auth: AuthContext = Depends(require_user)):
    return templates.TemplateResponse(request, 'discovery.html', page_context(auth))

# Outermost application middleware: correlation also covers early policy/upload failures.
app.add_middleware(DiagnosticMiddleware, error_handler=unexpected_error)
