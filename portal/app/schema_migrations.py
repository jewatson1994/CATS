"""Helpers for startup DDL that avoids locking already-current tables."""
from sqlalchemy import inspect, text


def upgrade_topic_scopes(connection):
    """Extend existing group sources and bindings without rewriting scan history."""
    additions = {
        "gitlab_topic_sources": {
            "latest_preview_job_id": "VARCHAR(32) REFERENCES durable_jobs(id)",
            "deleted_at": "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME",
        },
        "topic_projects": {"claim_group_id": "INTEGER REFERENCES groups(id)", "observed_topics": "JSON"},
    }
    for table, columns in additions.items():
        existing = {column["name"] for column in inspect(connection).get_columns(table)}
        for name, sql_type in columns.items():
            if name not in existing:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}"))


def create_index_if_missing(connection, table, name, statement):
    # PostgreSQL takes a table lock even for CREATE INDEX IF NOT EXISTS when
    # the index already exists. Inspect its catalog before issuing that DDL.
    # Resolve the target table through the same search_path as the DDL; it can
    # live in a later schema than current_schema().
    # Startup callers hold the shared migration advisory lock around this check.
    if connection.dialect.name == "postgresql":
        exists = connection.execute(text(
            "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE i.indrelid = to_regclass(:table) AND c.relname = :name"
        ), {"table": table, "name": name}).first()
        if exists:
            return
    connection.execute(text(statement))


# Composite indexes match the summary dashboard's bulk filters and latest-
# execution lookup. They are idempotent and safe for existing deployments.
STARTUP_INDEXES = (
    ("findings", "ix_findings_service_active", "CREATE INDEX IF NOT EXISTS ix_findings_service_active ON findings (service_id, active)"),
    ("policy_findings", "ix_policy_findings_service_active", "CREATE INDEX IF NOT EXISTS ix_policy_findings_service_active ON policy_findings (service_id, active)"),
    ("executions", "ix_executions_service_scanned", "CREATE INDEX IF NOT EXISTS ix_executions_service_scanned ON executions (service_id, scanned_at)"),
    ("oci_reassessment_events", "ix_oci_reassessment_events_scan_id", "CREATE INDEX IF NOT EXISTS ix_oci_reassessment_events_scan_id ON oci_reassessment_events (scan_id)"),
    ("poam_entries", "ix_poam_service_status_due", "CREATE INDEX IF NOT EXISTS ix_poam_service_status_due ON poam_entries (service_id, status, due_date)"),
    ("finding_observations", "ix_finding_observations_finding_id_id", "CREATE INDEX IF NOT EXISTS ix_finding_observations_finding_id_id ON finding_observations (finding_id, id)"),
    # One (finding_id, execution_id, id) index is sufficient: keep the model's
    # ix_obs_finding_execution_id and drop the identical legacy duplicate,
    # which only doubled observation write and storage cost.
    ("finding_observations", "ix_obs_finding_execution_id", "CREATE INDEX IF NOT EXISTS ix_obs_finding_execution_id ON finding_observations (finding_id, execution_id, id)"),
    ("findings", "ix_findings_service_active_order", "CREATE INDEX IF NOT EXISTS ix_findings_service_active_order ON findings (service_id, active, episode_started, cve, id)"),
    ("policy_findings", "ix_policy_findings_service_active_order", "CREATE INDEX IF NOT EXISTS ix_policy_findings_service_active_order ON policy_findings (service_id, active, episode_started, finding, id)"),
    ("deployment_validation_runs", "ix_deployment_validation_artifact_revision", "CREATE INDEX IF NOT EXISTS ix_deployment_validation_artifact_revision ON deployment_validation_runs (artifact_revision_id)"),
    ("exceptions", "ix_exceptions_finding_active", "CREATE INDEX IF NOT EXISTS ix_exceptions_finding_active ON exceptions (finding_id, revoked_at, starts_at, expires_at)"),
    ("policy_exceptions", "ix_policy_exceptions_finding_active", "CREATE INDEX IF NOT EXISTS ix_policy_exceptions_finding_active ON policy_exceptions (policy_finding_id, revoked_at, starts_at, expires_at)"),
)


def install_startup_indexes(connection):
    for table, name, statement in STARTUP_INDEXES:
        create_index_if_missing(connection, table, name, statement)
    connection.execute(text("DROP INDEX IF EXISTS ix_finding_observations_finding_execution_id"))
