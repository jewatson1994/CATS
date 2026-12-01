from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, Float, JSON, String, Text, UniqueConstraint, Index, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base
from .recursive_json import JSONDict


def utcnow():
    return datetime.now(timezone.utc)


class Service(Base):
    __tablename__ = "services"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_key: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(240))
    description: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(240))
    poc: Mapped[str | None] = mapped_column(String(240))
    manual_version: Mapped[str | None] = mapped_column(String(120))
    current_version_id: Mapped[int | None] = mapped_column(ForeignKey("service_versions.id", use_alter=True), index=True)
    assessment_status: Mapped[str] = mapped_column(String(32), default="assessment_pending")
    lifecycle_status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    staging_original_name: Mapped[str | None] = mapped_column(String(240))
    staging_name_generated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    executions: Mapped[list["Execution"]] = relationship(back_populates="service")
    findings: Mapped[list["Finding"]] = relationship(back_populates="service")
    archive_events: Mapped[list["ServiceArchiveEvent"]] = relationship(back_populates="service")
    groups: Mapped[list["Group"]] = relationship(secondary="service_groups", back_populates="services")
    poam_entries: Mapped[list["PoamEntry"]] = relationship(back_populates="service")
    policy_findings: Mapped[list["PolicyFinding"]] = relationship(back_populates="service")
    patch_executions: Mapped[list["PatchExecution"]] = relationship(back_populates="service")
    remediation_executions: Mapped[list["RemediationExecution"]] = relationship(back_populates="service")
    deployment_validation_runs: Mapped[list["DeploymentValidationRun"]] = relationship(back_populates="service")
    images: Mapped[list["ServiceImage"]] = relationship(back_populates="service")
    artifacts: Mapped[list["ServiceArtifact"]] = relationship(back_populates="service")
    watchlist_matches: Mapped[list["DependencyWatchlistMatch"]] = relationship(back_populates="service")
    versions: Mapped[list["ServiceVersion"]] = relationship(back_populates="service", foreign_keys="ServiceVersion.service_id", passive_deletes=True)
    current_version: Mapped["ServiceVersion | None"] = relationship(foreign_keys=[current_version_id], post_update=True)


class ServiceVersion(Base):
    """Durable release identity shared by manual and pipeline scans."""

    __tablename__ = "service_versions"
    __table_args__ = (UniqueConstraint("service_id", "version", name="uq_service_version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    version: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    service: Mapped[Service] = relationship(back_populates="versions", foreign_keys=[service_id])
    executions: Mapped[list["Execution"]] = relationship(back_populates="service_version")


class DependencyWatchlistEntry(Base):
    __tablename__ = "dependency_watchlist_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    purl: Mapped[str] = mapped_column(String(700), default="")
    ecosystem: Mapped[str] = mapped_column(String(80), default="")
    name: Mapped[str] = mapped_column(String(300), default="")
    version_constraint: Mapped[str] = mapped_column(String(120), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WatchlistRefreshState(Base):
    """The latest committed settings job owns publication of historical matches."""
    __tablename__ = "watchlist_refresh_state"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[str] = mapped_column(String(32))


class PendingWatchlistDeletion(Base):
    __tablename__ = "pending_watchlist_deletions"
    entry_id: Mapped[int] = mapped_column(ForeignKey("dependency_watchlist_entries.id"), primary_key=True)


class DependencyWatchlistMatch(Base):
    __tablename__ = "dependency_watchlist_matches"
    __table_args__ = (UniqueConstraint("entry_id", "execution_id", "component_purl", "component_name", "component_version", "image", name="uq_watchlist_match_evidence"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    entry_id: Mapped[int] = mapped_column(ForeignKey("dependency_watchlist_entries.id"), index=True)
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id"), index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    component_name: Mapped[str] = mapped_column(String(300))
    component_version: Mapped[str] = mapped_column(String(200), default="")
    component_purl: Mapped[str] = mapped_column(String(700), default="")
    ecosystem: Mapped[str] = mapped_column(String(80), default="")
    image: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    entry: Mapped["DependencyWatchlistEntry"] = relationship()
    execution: Mapped["Execution"] = relationship()
    service: Mapped["Service"] = relationship(back_populates="watchlist_matches")


class SecurityDataSource(Base):
    __tablename__ = "security_data_sources"
    key: Mapped[str] = mapped_column(String(30), primary_key=True)
    source: Mapped[str] = mapped_column(Text, default="")
    installed_version: Mapped[str | None] = mapped_column(String(240))
    installed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(30), default="NEVER_UPDATED")
    failure_reason: Mapped[str | None] = mapped_column(Text)


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    services: Mapped[list[Service]] = relationship(secondary="service_groups", back_populates="groups")


class TopicIntakeGroup(Base):
    """The internally created group that owns unclaimed Discovery services."""
    __tablename__ = "topic_intake_group"
    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id"), unique=True)


class ServiceGroup(Base):
    __tablename__ = "service_groups"
    __table_args__ = (UniqueConstraint("service_id", name="uq_service_owning_group"),)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id"), primary_key=True)


class Execution(Base):
    __tablename__ = "executions"
    id: Mapped[int] = mapped_column(primary_key=True)
    execution_key: Mapped[str] = mapped_column(String(240), unique=True, index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    service_version_id: Mapped[int | None] = mapped_column(ForeignKey("service_versions.id"), index=True)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    complete: Mapped[bool] = mapped_column(Boolean)
    scan_scope: Mapped[str] = mapped_column(String(20), default="service", index=True)
    scope_image: Mapped[str | None] = mapped_column(Text)
    pipeline_url: Mapped[str | None] = mapped_column(Text)
    commit_sha: Mapped[str | None] = mapped_column(String(80))
    scanner_db_built_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    raw_payload: Mapped[dict] = mapped_column(JSONDict.as_mutable(JSON))
    payload_digest: Mapped[str | None] = mapped_column(String(64))
    service: Mapped["Service"] = relationship(back_populates="executions")
    service_version: Mapped["ServiceVersion | None"] = relationship(back_populates="executions")
    deployment_validation_runs: Mapped[list["DeploymentValidationRun"]] = relationship(back_populates="execution")


class DependencyProjection(Base):
    """Disposable derived evidence, keyed by every input to dependency_rows."""
    __tablename__ = "dependency_projections"
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id", ondelete="CASCADE"), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="ready", server_default="ready")
    build_token: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DependencyProjectionRow(Base):
    __tablename__ = "dependency_projection_rows"
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id", ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    search_text: Mapped[str] = mapped_column(Text)
    license_text: Mapped[str] = mapped_column(Text)
    component_type: Mapped[str] = mapped_column(Text)
    image: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    epss: Mapped[float | None] = mapped_column(Float)
    vulnerable: Mapped[bool] = mapped_column(Boolean)
    kev: Mapped[bool] = mapped_column(Boolean)
    fixed: Mapped[bool] = mapped_column(Boolean)
    watchlisted: Mapped[bool] = mapped_column(Boolean)
    license_unknown: Mapped[bool] = mapped_column(Boolean)


class DeploymentValidationRun(Base):
    """Durable, nonsensitive evidence from one ephemeral Kubernetes attempt.

    Runs are independent from static scan executions so a failed or unavailable
    validation environment cannot change whether the authoritative scan
    completed. ``artifact_type`` and ``artifact_reference`` intentionally keep
    the validator reusable for original and future remediated artifacts.
    """

    __tablename__ = "deployment_validation_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    execution_id: Mapped[int | None] = mapped_column(ForeignKey("executions.id"), index=True)
    artifact_revision_id: Mapped[int | None] = mapped_column(ForeignKey("service_artifact_revisions.id"), index=True)
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    artifact_type: Mapped[str] = mapped_column(String(24), default="ORIGINAL", index=True)
    artifact_reference: Mapped[str | None] = mapped_column(String(240), index=True)
    engine: Mapped[str] = mapped_column(String(30), default="kind")
    status: Mapped[str] = mapped_column(String(40), default="NOT_ATTEMPTED", index=True)
    phase: Mapped[str] = mapped_column(String(40), default="QUEUED")
    reason_category: Mapped[str | None] = mapped_column(String(80), index=True)
    reason: Mapped[str | None] = mapped_column(Text)
    classification_reasons: Mapped[list] = mapped_column(JSON, default=list)
    helm_result: Mapped[dict] = mapped_column(JSON, default=dict)
    resource_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    conditions: Mapped[dict] = mapped_column(JSON, default=dict)
    dependencies: Mapped[dict] = mapped_column(JSON, default=dict)
    capability_preflight: Mapped[list] = mapped_column(JSON, default=list)
    capability_bootstrap: Mapped[dict] = mapped_column(JSON, default=dict)
    observed_topology: Mapped[dict] = mapped_column(JSON, default=dict)
    comparison: Mapped[dict] = mapped_column(JSON, default=dict)
    events: Mapped[list] = mapped_column(JSON, default=list)
    unhealthy_resources: Mapped[list] = mapped_column(JSON, default=list)
    security_policy_violations: Mapped[list] = mapped_column(JSON, default=list)
    resource_isolation: Mapped[dict] = mapped_column(JSON, default=dict)
    warnings: Mapped[list] = mapped_column(JSON, default=list)
    diagnostics: Mapped[dict] = mapped_column(JSON, default=dict)
    cluster_name: Mapped[str | None] = mapped_column(String(120), index=True)
    namespace: Mapped[str | None] = mapped_column(String(120))
    cleanup_status: Mapped[str] = mapped_column(String(40), default="NOT_STARTED")
    duration_seconds: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    service: Mapped["Service"] = relationship(back_populates="deployment_validation_runs")
    execution: Mapped["Execution | None"] = relationship(back_populates="deployment_validation_runs")
    artifact_revision: Mapped["ServiceArtifactRevision | None"] = relationship(foreign_keys=[artifact_revision_id])
    requested_by: Mapped["User | None"] = relationship()


class ServiceImage(Base):
    """Historical container evidence and its explicit lifecycle state."""

    __tablename__ = "service_images"
    __table_args__ = (UniqueConstraint("service_id", "image_reference", "image_digest", name="uq_service_image_identity"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    image_reference: Mapped[str] = mapped_column(Text)
    image_digest: Mapped[str | None] = mapped_column(String(180))
    lifecycle_status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    replacement_of_id: Mapped[int | None] = mapped_column(ForeignKey("service_images.id"), index=True)
    lifecycle_reason: Mapped[str | None] = mapped_column(Text)
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    approved_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    scan_status: Mapped[str] = mapped_column(String(20), default="never_scanned", index=True)
    scan_job_id: Mapped[str | None] = mapped_column(String(64), index=True)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    scan_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    service: Mapped["Service"] = relationship(back_populates="images")
    replacement_of: Mapped["ServiceImage | None"] = relationship(remote_side=[id], foreign_keys=[replacement_of_id])


class ServiceArtifact(Base):
    """A service artifact workspace that preserves immutable scan evidence.

    Original Helm/Kubernetes evidence remains in ``Execution.raw_payload``.  This
    record is only the editable workspace handle; every edit is a new immutable
    revision below, so validation can be pointed at a specific revision later.
    """

    __tablename__ = "service_artifacts"
    __table_args__ = (UniqueConstraint("service_id", "artifact_type", "artifact_name", name="uq_service_artifact_name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    artifact_type: Mapped[str] = mapped_column(String(24), index=True)
    artifact_name: Mapped[str] = mapped_column(String(240))
    source_execution_id: Mapped[int | None] = mapped_column(ForeignKey("executions.id"), index=True)
    source_reference: Mapped[str | None] = mapped_column(String(240))
    parent_repository_id: Mapped[int | None] = mapped_column(ForeignKey("service_artifacts.id"), index=True)
    source_type: Mapped[str | None] = mapped_column(String(30), index=True)
    chart_name: Mapped[str | None] = mapped_column(String(240), index=True)
    chart_version: Mapped[str | None] = mapped_column(String(120))
    source_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    last_refreshed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lifecycle_status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    service: Mapped["Service"] = relationship(back_populates="artifacts")
    revisions: Mapped[list["ServiceArtifactRevision"]] = relationship(back_populates="artifact", order_by="ServiceArtifactRevision.revision_number")


class ServiceChartAssessmentValues(Base):
    """Local assessment inputs are deliberately separate from transferable artifact revisions."""

    __tablename__ = "service_chart_assessment_values"
    artifact_id: Mapped[int] = mapped_column(ForeignKey("service_artifacts.id", ondelete="CASCADE"), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(Text)
    required_archive_digest: Mapped[str | None] = mapped_column(String(64))


class ServiceArtifactRevision(Base):
    """Immutable bounded file snapshot for an artifact workspace revision."""

    __tablename__ = "service_artifact_revisions"
    __table_args__ = (UniqueConstraint("artifact_id", "revision_number", name="uq_service_artifact_revision"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    artifact_id: Mapped[int] = mapped_column(ForeignKey("service_artifacts.id"), index=True)
    revision_number: Mapped[int] = mapped_column(Integer)
    revision_label: Mapped[str] = mapped_column(String(30), default="WORKING")
    files: Mapped[dict] = mapped_column(JSON, default=dict)
    checksum: Mapped[str] = mapped_column(String(64))
    immutable: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    artifact: Mapped["ServiceArtifact"] = relationship(back_populates="revisions")


class PatchExecution(Base):
    """Nonsensitive governance record for an authenticated patch job.

    Registry credentials and temporary authentication state intentionally have
    no columns here.  They remain ephemeral worker inputs only.
    """

    __tablename__ = "patch_executions"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    source_mode: Mapped[str] = mapped_column(String(20))
    source_image: Mapped[str | None] = mapped_column(Text)
    output_mode: Mapped[str] = mapped_column(String(20))
    destination_image: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    phase: Mapped[str] = mapped_column(String(40), default="queued")
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    service: Mapped["Service"] = relationship(back_populates="patch_executions")


class RemediationExecution(Base):
    """Durable, nonsensitive record for a transactional remediation candidate."""

    __tablename__ = "remediation_executions"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    finding_type: Mapped[str | None] = mapped_column(String(30))
    finding_id: Mapped[int | None] = mapped_column(Integer, index=True)
    output_mode: Mapped[str] = mapped_column(String(20), default="publish")
    stages: Mapped[dict] = mapped_column(JSON, default=dict)
    retry_of_id: Mapped[int | None] = mapped_column(ForeignKey("remediation_executions.id"), index=True)
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    phase: Mapped[str] = mapped_column(String(50), default="queued")
    original_revision: Mapped[str | None] = mapped_column(String(240))
    resulting_revision: Mapped[str | None] = mapped_column(String(240))
    source_execution_id: Mapped[int | None] = mapped_column(ForeignKey("executions.id"))
    source_version_id: Mapped[int | None] = mapped_column(ForeignKey("service_versions.id"))
    revision_number: Mapped[int | None] = mapped_column(Integer)
    remediation_status: Mapped[str] = mapped_column(String(30), default="pending")
    delivery_status: Mapped[str] = mapped_column(String(30), default="not_delivered")
    verification_status: Mapped[str] = mapped_column(String(30), default="not_verified")
    signing_status: Mapped[str] = mapped_column(String(30), default="not_requested")
    artifact_digest: Mapped[str | None] = mapped_column(String(80))
    workflow_inputs: Mapped[dict] = mapped_column(JSON, default=dict)
    before_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    after_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    changed_artifacts: Mapped[list] = mapped_column(JSON, default=list)
    patched_images: Mapped[list] = mapped_column(JSON, default=list)
    configuration_changes: Mapped[list] = mapped_column(JSON, default=list)
    validation_results: Mapped[dict] = mapped_column(JSON, default=dict)
    scan_results: Mapped[dict] = mapped_column(JSON, default=dict)
    logs: Mapped[list] = mapped_column(JSON, default=list)
    failure_reason: Mapped[str | None] = mapped_column(Text)
    rollback_reference: Mapped[str | None] = mapped_column(Text)
    artifact_path: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    service: Mapped["Service"] = relationship(back_populates="remediation_executions")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("service_id", "cve", name="uq_service_cve"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    cve: Mapped[str] = mapped_column(String(80), index=True)
    severity: Mapped[str] = mapped_column(String(30))
    severity_folded: Mapped[str | None] = mapped_column(String(80))
    cve_normalized: Mapped[str | None] = mapped_column(String(160))
    search_folded: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    episode_started: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recurrence_count: Mapped[int] = mapped_column(Integer, default=0)
    service: Mapped["Service"] = relationship(back_populates="findings")
    observations: Mapped[list["FindingObservation"]] = relationship(back_populates="finding")
    exceptions: Mapped[list["ExceptionRecord"]] = relationship(back_populates="finding")


class SbomComponent(Base):
    """Execution-owned lookup projection; raw scanner evidence remains immutable."""
    __tablename__ = "sbom_components"
    __table_args__ = (
        Index("ix_sbom_component_reference", "execution_id", "image_key", "reference_key"),
        Index("ix_sbom_component_purl", "execution_id", "image_key", "purl_key"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id", ondelete="CASCADE"), index=True)
    image_key: Mapped[str] = mapped_column(String(64))
    reference_key: Mapped[str | None] = mapped_column(String(64))
    purl_key: Mapped[str | None] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)


class FindingObservation(Base):
    __tablename__ = "finding_observations"
    __table_args__ = (Index('ix_obs_finding_execution_id', 'finding_id', 'execution_id', 'id'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id"), index=True)
    image: Mapped[str] = mapped_column(Text)
    image_digest: Mapped[str | None] = mapped_column(String(180))
    package: Mapped[str | None] = mapped_column(String(300))
    installed_version: Mapped[str | None] = mapped_column(String(200))
    fixed_version: Mapped[str | None] = mapped_column(String(200))
    evidence: Mapped[dict] = mapped_column(JSONDict.as_mutable(JSON))
    simplified_key: Mapped[str | None] = mapped_column(String(64), index=True)
    simplified_package: Mapped[str | None] = mapped_column(Text)
    simplified_remediation: Mapped[str | None] = mapped_column(Text)
    simplified_fixed: Mapped[str | None] = mapped_column(Text)
    simplified_package_sort: Mapped[str | None] = mapped_column(Text)
    simplified_fixed_sort: Mapped[str | None] = mapped_column(Text)
    search_folded: Mapped[str | None] = mapped_column(Text)
    finding: Mapped["Finding"] = relationship(back_populates="observations")


class ExceptionRecord(Base):
    __tablename__ = "exceptions"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    justification: Mapped[str] = mapped_column(Text)
    approved_by: Mapped[str] = mapped_column(String(240))
    ticket: Mapped[str | None] = mapped_column(String(240))
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finding: Mapped["Finding"] = relationship(back_populates="exceptions")


class PolicyFinding(Base):
    __tablename__ = "policy_findings"
    __table_args__ = (UniqueConstraint("service_id", "identity_key", name="uq_service_policy_finding"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    identity_key: Mapped[str] = mapped_column(String(64), index=True)
    finding: Mapped[str] = mapped_column(String(120), index=True)
    severity: Mapped[str] = mapped_column(String(30), default="Unknown")
    severity_folded: Mapped[str | None] = mapped_column(String(80))
    search_folded: Mapped[str | None] = mapped_column(Text)
    scanner: Mapped[str | None] = mapped_column(String(120))
    framework: Mapped[str | None] = mapped_column(String(240))
    target: Mapped[str | None] = mapped_column(Text)
    namespace: Mapped[str | None] = mapped_column(String(240))
    title: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    fingerprint: Mapped[str | None] = mapped_column(String(240))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    episode_started: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recurrence_count: Mapped[int] = mapped_column(Integer, default=0)
    service: Mapped[Service] = relationship(back_populates="policy_findings")
    exceptions: Mapped[list["PolicyExceptionRecord"]] = relationship(back_populates="policy_finding")

    @property
    def type(self) -> str:
        return "Configuration"


class PolicyExceptionRecord(Base):
    __tablename__ = "policy_exceptions"
    id: Mapped[int] = mapped_column(primary_key=True)
    policy_finding_id: Mapped[int] = mapped_column(ForeignKey("policy_findings.id"), index=True)
    justification: Mapped[str] = mapped_column(Text)
    approved_by: Mapped[str] = mapped_column(String(240))
    ticket: Mapped[str | None] = mapped_column(String(240))
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    policy_finding: Mapped[PolicyFinding] = relationship(back_populates="exceptions")


class ServiceArchiveEvent(Base):
    __tablename__ = "service_archive_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    action: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    performed_by: Mapped[str] = mapped_column(String(240))
    ticket: Mapped[str | None] = mapped_column(String(240))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    service: Mapped["Service"] = relationship(back_populates="archive_events")


class ServiceDeletionAudit(Base):
    __tablename__ = "service_deletion_audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_key: Mapped[str] = mapped_column(String(120), index=True)
    service_name: Mapped[str] = mapped_column(String(240))
    reason: Mapped[str] = mapped_column(Text)
    deleted_by: Mapped[str] = mapped_column(String(240))
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(240))
    theme: Mapped[str] = mapped_column(String(30), default="cats")
    password_hash: Mapped[str | None] = mapped_column(Text)
    auth_source: Mapped[str] = mapped_column(String(30), default="local", index=True)
    external_subject: Mapped[str | None] = mapped_column(String(240), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    role_assignments: Mapped[list["UserRoleAssignment"]] = relationship(back_populates="user")
    oidc_eligibilities: Mapped[list["OidcRoleEligibility"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    sessions: Mapped[list["UserSession"]] = relationship(back_populates="user")


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    permissions: Mapped[list] = mapped_column(JSON, default=list)
    system: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    assignments: Mapped[list["UserRoleAssignment"]] = relationship(back_populates="role")


class UserRoleAssignment(Base):
    __tablename__ = "user_role_assignments"
    __table_args__ = (UniqueConstraint("user_id", "role_id", "service_id", name="uq_user_role_scope"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), index=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"), index=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), index=True)
    source: Mapped[str] = mapped_column(String(20), default="local")
    oidc_mapping_id: Mapped[int | None] = mapped_column(ForeignKey("oidc_claim_mappings.id"), index=True)
    oidc_mapping: Mapped["OidcClaimMapping | None"] = relationship()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    user: Mapped["User"] = relationship(back_populates="role_assignments")
    role: Mapped["Role"] = relationship(back_populates="assignments")
    service: Mapped[Service | None] = relationship()
    group: Mapped[Group | None] = relationship()


class OidcClaimMapping(Base):
    __tablename__ = "oidc_claim_mappings"
    id: Mapped[int] = mapped_column(primary_key=True)
    claim_path: Mapped[str] = mapped_column(String(240))
    expected_value: Mapped[str] = mapped_column(String(300))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"))
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"))
    global_scope: Mapped[bool] = mapped_column(Boolean, default=False)
    scope_mode: Mapped[str] = mapped_column(String(30), default="fixed")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    role: Mapped[Role] = relationship()
    service: Mapped[Service | None] = relationship()
    group: Mapped[Group | None] = relationship()


class OidcRoleEligibility(Base):
    """A last-validated claim match, never an access grant by itself."""
    __tablename__ = "oidc_role_eligibilities"
    __table_args__ = (UniqueConstraint("user_id", "mapping_id", name="uq_oidc_eligibility"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    mapping_id: Mapped[int] = mapped_column(ForeignKey("oidc_claim_mappings.id"), index=True)
    user: Mapped["User"] = relationship(back_populates="oidc_eligibilities")
    mapping: Mapped[OidcClaimMapping] = relationship()


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_token: Mapped[str] = mapped_column(String(120))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    user_agent: Mapped[str | None] = mapped_column(Text)
    source_ip: Mapped[str | None] = mapped_column(String(80))
    user: Mapped["User"] = relationship(back_populates="sessions")


class WorkflowImportBatch(Base):
    __tablename__ = "workflow_import_batches"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    kind: Mapped[str] = mapped_column(String(30))
    filename: Mapped[str] = mapped_column(String(240))
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WorkflowRequest(Base):
    __tablename__ = "workflow_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_type: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(30), default="pending", index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), index=True)
    policy_finding_id: Mapped[int | None] = mapped_column(ForeignKey("policy_findings.id"), index=True)
    bulk_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), index=True)
    import_batch_id: Mapped[int | None] = mapped_column(ForeignKey("workflow_import_batches.id"), index=True)
    import_row_number: Mapped[int | None] = mapped_column(Integer)
    poam_id: Mapped[int | None] = mapped_column(ForeignKey("poam_entries.id"), index=True)
    service_image_id: Mapped[int | None] = mapped_column(ForeignKey("service_images.id"), index=True)
    replacement_reference: Mapped[str | None] = mapped_column(Text)
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    justification: Mapped[str] = mapped_column(Text)
    requested_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ticket: Mapped[str | None] = mapped_column(String(240))
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    review_reason: Mapped[str | None] = mapped_column(Text)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    service: Mapped["Service"] = relationship()
    finding: Mapped[Finding | None] = relationship()
    policy_finding: Mapped[PolicyFinding | None] = relationship()
    requested_by: Mapped["User"] = relationship(foreign_keys=[requested_by_id])
    reviewed_by: Mapped[User | None] = relationship(foreign_keys=[reviewed_by_id])
    poam: Mapped["PoamEntry | None"] = relationship(back_populates="workflows")
    bulk_group: Mapped["Group | None"] = relationship(foreign_keys=[bulk_group_id])
    service_image: Mapped["ServiceImage | None"] = relationship()
    import_batch: Mapped["WorkflowImportBatch | None"] = relationship()


class PoamEntry(Base):
    __tablename__ = "poam_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    service_version: Mapped[str | None] = mapped_column(String(120))
    exchange_key: Mapped[str | None] = mapped_column(String(64))
    supplemental_fields: Mapped[dict | None] = mapped_column(JSON)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"), index=True)
    policy_finding_id: Mapped[int | None] = mapped_column(ForeignKey("policy_findings.id"), index=True)
    item_type: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(240))
    description: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    ticket: Mapped[str | None] = mapped_column(String(240))
    status: Mapped[str] = mapped_column(String(30), default="pending_approval", index=True)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    approved_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    service: Mapped[Service] = relationship(back_populates="poam_entries")
    finding: Mapped[Finding | None] = relationship()
    policy_finding: Mapped[PolicyFinding | None] = relationship()
    created_by: Mapped[User] = relationship(foreign_keys=[created_by_id])
    approved_by: Mapped[User | None] = relationship(foreign_keys=[approved_by_id])
    workflows: Mapped[list[WorkflowRequest]] = relationship(back_populates="poam")


class PoamHistory(Base):
    __tablename__ = "poam_history"
    id: Mapped[int] = mapped_column(primary_key=True)
    poam_id: Mapped[int] = mapped_column(ForeignKey("poam_entries.id"), index=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(60), index=True)
    note: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    poam: Mapped[PoamEntry] = relationship()
    actor: Mapped[User | None] = relationship()


class PoamChangeRequest(Base):
    __tablename__ = "poam_change_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    workflow_id: Mapped[int] = mapped_column(ForeignKey("workflow_requests.id"), unique=True, index=True)
    poam_id: Mapped[int] = mapped_column(ForeignKey("poam_entries.id"), index=True)
    change_type: Mapped[str] = mapped_column(String(30), index=True)
    proposed: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    workflow: Mapped[WorkflowRequest] = relationship()
    poam: Mapped[PoamEntry] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    action: Mapped[str] = mapped_column(String(120), index=True)
    target_type: Mapped[str] = mapped_column(String(80), index=True)
    target_id: Mapped[str | None] = mapped_column(String(240))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[User | None] = relationship()


class PortalSetting(Base):
    __tablename__ = "portal_settings"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), index=True)
    value: Mapped[str] = mapped_column(Text)
    updated_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[User | None] = relationship()


class ManagedValidator(Base):
    """Managed identities extend the existing mTLS configuration contract."""
    __tablename__ = "managed_validators"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    host: Mapped[str] = mapped_column(String(253))
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(64), default="ubuntu")
    api_port: Mapped[int] = mapped_column(Integer, default=8443)
    labels: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(40), default="DRAFT", index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    ssh_fingerprint: Mapped[str | None] = mapped_column(String(100))
    discovered_fingerprint: Mapped[str | None] = mapped_column(String(100))
    preflight: Mapped[dict] = mapped_column(JSON, default=dict)
    health: Mapped[dict] = mapped_column(JSON, default=dict)
    configuration: Mapped[dict] = mapped_column(JSON, default=dict)
    certificate: Mapped[dict] = mapped_column(JSON, default=dict)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_self_test: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    ssh_username: Mapped[str] = mapped_column(String(64), default="ubuntu")
    fingerprint: Mapped[str | None] = mapped_column(String(120))
    fingerprint_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    identity: Mapped[dict] = mapped_column(JSON, default=dict)
    last_health: Mapped[dict] = mapped_column(JSON, default=dict)
    image: Mapped[dict] = mapped_column(JSON, default=dict)
    active_operation_id: Mapped[str | None] = mapped_column(String(64))
    active_validation_id: Mapped[str | None] = mapped_column(String(64))
    last_contact_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ManagedValidatorOperation(Base):
    __tablename__ = "managed_validator_operations"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    validator_id: Mapped[str] = mapped_column(ForeignKey("managed_validators.id"), index=True)
    action: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), default="RUNNING")
    phase: Mapped[str] = mapped_column(String(64), default="QUEUED")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ValidatorProvisioningAttempt(Base):
    __tablename__ = "validator_provisioning_attempts"
    __table_args__ = (Index('uq_validator_active_attempt', 'validator_id', unique=True,
        sqlite_where=text("status IN ('QUEUED', 'RUNNING')"),
        postgresql_where=text("status IN ('QUEUED', 'RUNNING')")),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    validator_id: Mapped[str] = mapped_column(ForeignKey("managed_validators.id"), index=True)
    operator_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", index=True)
    stage: Mapped[str] = mapped_column(String(80), default="QUEUED")
    stages: Mapped[list] = mapped_column(JSON, default=list)
    failure: Mapped[str | None] = mapped_column(Text)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    payload_digest: Mapped[str | None] = mapped_column(String(80))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_owner: Mapped[str | None] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    request: Mapped[dict] = mapped_column(JSON, default=dict)
    host_fingerprint: Mapped[str | None] = mapped_column(String(100))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ValidatorPayloadBuild(Base):
    __tablename__ = "validator_payload_builds"
    __table_args__ = (
        Index('uq_payload_build_running', 'build_slot', unique=True,
              sqlite_where=text("status IN ('QUEUED', 'RUNNING')"),
              postgresql_where=text("status IN ('QUEUED', 'RUNNING')")),
        Index('uq_payload_platform_active', 'platform', unique=True,
              sqlite_where=text("active = 1"), postgresql_where=text("active = true")),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    build_slot: Mapped[str] = mapped_column(String(32), default='managed')
    platform: Mapped[str] = mapped_column(String(80), index=True)
    operator_id: Mapped[int | None] = mapped_column(ForeignKey('users.id'))
    status: Mapped[str] = mapped_column(String(32), default='QUEUED', index=True)
    stage: Mapped[str] = mapped_column(String(80), default='Preparing payload')
    stages: Mapped[list] = mapped_column(JSON, default=list)
    failure: Mapped[str | None] = mapped_column(Text)
    manifest_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    artifact: Mapped[dict] = mapped_column(JSON, default=dict)
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ValidatorTrustDomain(Base):
    __tablename__ = "validator_trust_domains"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    certificate: Mapped[str] = mapped_column(Text)
    encrypted_key: Mapped[str] = mapped_column(Text)
    client_certificate: Mapped[str] = mapped_column(Text)
    encrypted_client_key: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExportTemplate(Base):
    __tablename__ = "export_templates"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    definition: Mapped[dict] = mapped_column(JSON)


class ServiceMetadata(Base):
    __tablename__ = "service_metadata"
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), primary_key=True)
    values: Mapped[dict] = mapped_column(JSON, default=dict)


class InventoryRecord(Base):
    """Version-specific, manually maintained network/asset inventory.

    Discovered inventory stays in immutable Execution evidence. This table only
    owns imported/manual information, with explicit identity and provenance.
    """
    __tablename__ = "inventory_records"
    __table_args__ = (UniqueConstraint("service_id", "version", "dataset", "record_key", name="uq_inventory_record"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    version: Mapped[str] = mapped_column(String(120))
    dataset: Mapped[str] = mapped_column(String(20))
    record_key: Mapped[str] = mapped_column(String(64))
    values: Mapped[dict] = mapped_column(JSON)
    updated_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExchangePreview(Base):
    __tablename__ = "exchange_previews"
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    version: Mapped[str] = mapped_column(String(120))
    dataset: Mapped[str] = mapped_column(String(20))
    payload: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)


class BundlePreview(Base):
    __tablename__ = "bundle_previews"
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    target_key: Mapped[str] = mapped_column(String(120))
    payload: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)


class ServiceTransferProvenance(Base):
    __tablename__ = "service_transfer_provenance"
    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    detail: Mapped[dict] = mapped_column(JSON)


class ExecutionSummary(Base):
    """Derived scan counts; immutable evidence remains authoritative."""
    __tablename__ = "execution_summaries"
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id", ondelete="CASCADE"), primary_key=True)
    payload_digest: Mapped[str] = mapped_column(String(64))
    summary_version: Mapped[int] = mapped_column(Integer)
    source_complete: Mapped[bool] = mapped_column(Boolean)
    data: Mapped[dict] = mapped_column(JSON)


class ExecutionOverview(Base):
    """Normalized Service Overview of one scan (derived, rebuildable).

    A pure function of the retained evidence: valid only while
    ``payload_digest`` and ``complete`` equal the execution's and
    ``algorithm`` equals the code's version; otherwise readers recompute from
    the evidence. Written by background work after ingest, never by a GET.
    """
    __tablename__ = "execution_overviews"
    execution_id: Mapped[int] = mapped_column(ForeignKey("executions.id", ondelete="CASCADE"), primary_key=True)
    payload_digest: Mapped[str] = mapped_column(String(64))
    complete: Mapped[bool] = mapped_column(Boolean)
    algorithm: Mapped[int] = mapped_column(Integer)
    data: Mapped[dict] = mapped_column(JSON)


class ServicePosture(Base):
    """Rebuildable per-service posture read model (never authoritative).

    Holds the outputs of the Services and Cybersecurity posture computations
    for one service, each with the provenance needed to know whether it is
    still current: the generation of the service's data it was built from
    (``data_generation`` is bumped in the same transaction as any
    posture-relevant write), the intelligence catalog token, the resolved
    configuration digest, the posture epoch and the next time boundary
    (``*_valid_until``) at which a count changes by time alone. Each page's
    row is built independently, only when that page needs it.
    No foreign key: a deleted service must never be blocked by its cache row.
    """
    __tablename__ = "service_posture"
    service_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    data_generation: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    services_built_generation: Mapped[int] = mapped_column(Integer, default=-1, nullable=False)
    services_algorithm: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    services_epoch: Mapped[str | None] = mapped_column(String(40))
    services_token: Mapped[str | None] = mapped_column(String(80))
    services_config_digest: Mapped[str | None] = mapped_column(String(64))
    services_row: Mapped[dict | None] = mapped_column(JSON)
    services_valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    services_calculated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cyber_built_generation: Mapped[int] = mapped_column(Integer, default=-1, nullable=False)
    cyber_algorithm: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cyber_epoch: Mapped[str | None] = mapped_column(String(40))
    cyber_token: Mapped[str | None] = mapped_column(String(80))
    cyber_config_digest: Mapped[str | None] = mapped_column(String(64))
    cyber_row: Mapped[dict | None] = mapped_column(JSON)
    cyber_valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cyber_calculated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FindingClassification(Base):
    """Rebuildable current classification of one finding (never authoritative).

    Holds the time-independent outputs of the canonical classification SQL for
    a finding: risk eligibility, whether it is non-compliant once overdue, its
    exception state for the state's validity window, its current observation,
    Simplified group, KEV/EPSS evidence and search surface. Overdue status is
    still evaluated at read time from ``episode_started`` with the canonical
    overdue expression. A service's rows are used only while its
    ``FindingClassificationState`` is current. No foreign keys: a deleted
    finding or service must never be blocked by its cache row.
    """
    __tablename__ = "finding_classifications"
    __table_args__ = (Index("ix_finding_class_service_state", "service_id", "active", "eligible", "excepted"),)
    finding_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    service_id: Mapped[int] = mapped_column(Integer, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False)
    cve: Mapped[str | None] = mapped_column(String(80))
    cve_normalized: Mapped[str | None] = mapped_column(String(160))
    severity: Mapped[str | None] = mapped_column(String(30))
    severity_folded: Mapped[str | None] = mapped_column(String(80))
    severity_rank: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    episode_started: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Nullable: the canonical expressions' own three-valued results.
    eligible: Mapped[bool | None] = mapped_column(Boolean)
    noncompliant_rule: Mapped[bool | None] = mapped_column(Boolean)
    excepted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    kev_evidence: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    epss_evidence: Mapped[float | None] = mapped_column(Float)
    fixable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    current_observation_id: Mapped[int | None] = mapped_column(Integer)
    latest_observation_id: Mapped[int | None] = mapped_column(Integer)
    current_execution_id: Mapped[int | None] = mapped_column(Integer)
    in_latest_execution: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    group_id: Mapped[str] = mapped_column(String(64), nullable=False)
    package: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    fixed: Mapped[str] = mapped_column(Text, nullable=False)
    package_sort: Mapped[str] = mapped_column(Text, nullable=False)
    fixed_sort: Mapped[str] = mapped_column(Text, nullable=False)
    search_text: Mapped[str | None] = mapped_column(Text)


class FindingClassificationState(Base):
    """Provenance of one service's classification rows.

    Current only if: no change-log row is pending for the service, the
    algorithm version, posture epoch and classification-relevant configuration
    digest (which includes the KEV/EPSS catalog token when the configuration
    uses them) are unchanged, the service's latest execution is the one it was
    built against, and ``valid_from <= now < valid_until`` (the exception
    start/expiry instants around the build time).
    """
    __tablename__ = "finding_classification_state"
    service_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    algorithm: Mapped[int] = mapped_column(Integer, nullable=False)
    epoch: Mapped[str | None] = mapped_column(String(40))
    config_digest: Mapped[str | None] = mapped_column(String(64))
    latest_execution_id: Mapped[int | None] = mapped_column(Integer)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    built_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    build_ms: Mapped[float | None] = mapped_column(Float)
    # Distinct severities of every finding, and of the Raw-visible ones
    # (inactive, not excepted, or eligible): the pages' filter choices.
    severities: Mapped[list | None] = mapped_column(JSON)
    raw_severities: Mapped[list | None] = mapped_column(JSON)


class FindingClassificationChange(Base):
    """Change log written in the writer's transaction (``finding_id`` NULL: whole service)."""
    __tablename__ = "finding_classification_changes"
    __table_args__ = (Index("ix_finding_class_changes_service", "service_id", "id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_id: Mapped[int | None] = mapped_column(Integer)


# Read-model invalidation listeners must be active for every session that can
# write these tables, whichever module happens to be imported first.
from . import authorization_revision as _authorization_revision  # noqa: E402,F401
from . import service_posture as _service_posture  # noqa: E402,F401
from . import finding_classification as _finding_classification  # noqa: E402,F401

from . import native_vex_models as _native_vex_models  # noqa: E402,F401
