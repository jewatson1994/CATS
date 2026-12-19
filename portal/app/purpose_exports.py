"""Server-controlled, configurable operational exports; independent of exchange imports."""
from datetime import datetime
import json

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from sqlalchemy import select, func, case

from .models import (Finding, FindingObservation, Group, InventoryRecord, PoamEntry,
                     PortalSetting, ServiceArtifact, ServiceImage)
from .overview import normalize_overview


CATALOG = {
    "poam": [
        ("service", "Service"), ("service_id", "Service ID"), ("finding_id", "Finding / CVE ID"),
        ("finding_type", "Finding Type"), ("finding_title", "Finding Title"),
        ("description", "Description"), ("severity", "Severity"), ("finding_status", "Finding Status"),
        ("first_seen", "First Seen"), ("last_seen", "Last Seen"), ("package", "Package"),
        ("installed_version", "Installed Version"), ("fixed_version", "Fixed Version"),
        ("image_artifact", "Image / Artifact"), ("item_type", "POA&M Item Type"),
        ("poam_title", "POA&M Title"), ("poam_status", "POA&M Status"),
        ("created_at", "POA&M Created"), ("due_date", "POA&M Due Date"),
        ("mitigation", "Mitigation"), ("exception_status", "Exception Status"),
        ("scanner", "Scanner / Source"), ("assessment_status", "Assessment Status"),
        ("effective_disposition", "Effective Disposition"), ("vex_review", "VEX Review"),
    ],
    "ppsm": [
        ("service", "Service"), ("service_id", "Service ID"), ("port", "Port"),
        ("protocol", "Protocol"), ("application", "Application / Service"),
        ("declared_by", "Declared By"), ("source_file", "Source File"),
        ("provenance", "Provenance"), ("boundary", "Boundary"), ("fqdn", "FQDN"),
        ("purpose", "Purpose"), ("service_version", "Service Version"),
    ],
    "asset_list": [
        ("service", "Service"), ("service_id", "Service ID"), ("asset_type", "Asset Type"),
        ("asset_name", "Asset Name"), ("image", "Image"), ("registry", "Registry"),
        ("repository", "Repository"), ("tag", "Tag"), ("digest", "Digest"),
        ("chart", "Chart"), ("chart_version", "Chart Version"),
        ("lifecycle_status", "Lifecycle Status"),
        ("assessment_status", "Assessment Status"), ("service_version", "Service Version"),
        ("actionable_observations", "Observations Retained by VEX Policy"),
        ("vex_excluded_observations", "VEX Excluded Observations"),
    ],
}
NAMES = {"poam": "POA&M", "ppsm": "PPSM", "asset_list": "Asset List"}
DEFAULT_ENABLED = {
    "poam": {"service", "service_id", "finding_id", "finding_type", "finding_title", "severity",
             "poam_title", "poam_status", "due_date", "mitigation", "exception_status", "effective_disposition", "vex_review"},
    "ppsm": {"service", "service_id", "port", "protocol", "application", "declared_by", "source_file", "provenance", "boundary", "fqdn"},
    "asset_list": {"service", "service_id", "asset_type", "asset_name", "image", "digest",
                   "chart", "chart_version", "lifecycle_status", "assessment_status", "actionable_observations", "vex_excluded_observations"},
}


def default_template(kind):
    if kind not in CATALOG:
        raise ValueError("Unknown export template")
    return [{"field": field, "heading": label, "enabled": field in DEFAULT_ENABLED[kind]}
            for field, label in CATALOG[kind]]


def validate_template(kind, columns):
    allowed = {field for field, _ in CATALOG.get(kind, [])}
    if not isinstance(columns, list) or len(columns) != len(allowed):
        raise ValueError("Template must include each available field exactly once")
    seen = set()
    headings = set()
    enabled = 0
    for column in columns:
        if not isinstance(column, dict) or column.get("field") not in allowed or column["field"] in seen:
            raise ValueError("Unknown or duplicate export field")
        seen.add(column["field"])
        heading = column.get("heading")
        if (not isinstance(heading, str) or not heading.strip() or len(heading) > 120
                or any(ord(c) < 32 for c in heading) or heading.lstrip().startswith(("=", "+", "-", "@"))):
            raise ValueError("Headings must be 1–120 printable characters")
        if not isinstance(column.get("enabled"), bool):
            raise ValueError("Enabled state must be a boolean")
        if column["enabled"]:
            enabled += 1
            if heading.strip().casefold() in headings:
                raise ValueError("Enabled headings must be unique")
            headings.add(heading.strip().casefold())
    if seen != allowed or not enabled:
        raise ValueError("Select at least one export field")
    return [{"field": c["field"], "heading": c["heading"].strip(), "enabled": c["enabled"]}
            for c in columns]


def _saved_template(kind, columns):
    """Extend older saved layouts without changing their selected export columns.

    Only persisted layouts get compatibility handling. New submissions must still
    contain every catalog field, and malformed saved columns remain invalid.
    """
    defaults = default_template(kind)
    if not isinstance(columns, list) or not columns:
        return validate_template(kind, columns)
    present = {c.get("field") for c in columns
               if isinstance(c, dict) and isinstance(c.get("field"), str)}
    additions = [dict(c, enabled=False) for c in defaults if c["field"] not in present]
    return validate_template(kind, columns + additions)


def setting_key(kind):
    if kind not in CATALOG:
        raise ValueError("Unknown export template")
    return f"purpose_export_template:{kind}"


def template_for(db, kind):
    setting = db.scalar(select(PortalSetting).where(PortalSetting.key == setting_key(kind)))
    if setting is None:
        return default_template(kind), False
    return _saved_template(kind, json.loads(setting.value)), True


def policy_key(kind, group_id):
    return f"group:{group_id}:{setting_key(kind)}"


def template_policy(db, kind, group_id=None):
    """Resolve a group override, its ancestors, then the retained global template.

    A global customized template remains the CATS default for existing installs.
    A child can explicitly stop inheritance without deleting an ancestor override.
    """
    if group_id is None:
        columns, legacy = template_for(db, kind)
        return columns, ("CATS Default (existing template)" if legacy else "CATS Default"), "default"
    current = db.get(Group, group_id)
    visited = set()
    while current is not None:
        if current.id in visited:
            raise ValueError("Group policy inheritance cycle")
        visited.add(current.id)
        setting = db.scalar(select(PortalSetting).where(PortalSetting.key == policy_key(kind, current.id)))
        if setting is not None:
            payload = json.loads(setting.value)
            if payload.get("mode") == "default":
                return default_template(kind), "CATS Default", ("default" if current.id == group_id else "inherit")
            if payload.get("mode") == "custom":
                columns = _saved_template(kind, payload.get("columns"))
                return columns, (f"Custom for {current.name}" if current.id == group_id else f"Inherited from {current.name}"), ("custom" if current.id == group_id else "inherit")
        current = db.get(Group, current.parent_id) if current.parent_id is not None else None
    columns, legacy = template_for(db, kind)
    return columns, ("CATS Default (existing template)" if legacy else "CATS Default"), "inherit"


def template_for_service(db, kind, service):
    """Use the owning group; unresolved legacy ownership uses the global template."""
    return template_policy(db, kind, service.groups[0].id if len(service.groups) == 1 else None)


IMPORT_CROSSWALK = {
    "ppsm": {"port": "network.port", "protocol": "network.protocol",
             "application": "network.data_service", "boundary": "network.boundary",
             "fqdn": "network.fqdn", "purpose": "network.purpose"},
    "poam": {"finding_id": "finding.identifier", "description": "finding.description",
             "severity": "finding.severity", "mitigation": "finding.mitigation",
             "poam_status": "finding.status", "due_date": "finding.due_date"},
    "asset_list": {"asset_name": "asset.name", "asset_type": "asset.type", "fqdn": "asset.fqdn"},
}


def import_heading_aliases(db, dataset, service):
    """Only canonical, explicitly crosswalked fields may influence imports."""
    kind = "asset_list" if dataset == "assets" else dataset
    if kind not in IMPORT_CROSSWALK:
        return {}
    columns, _, _ = template_for_service(db, kind, service)
    aliases = {}
    for column in columns:
        field = IMPORT_CROSSWALK[kind].get(column["field"])
        if field and column["enabled"]:
            aliases.setdefault(field, []).append(column["heading"])
    return aliases


def _latest_execution(db, service):
    from .service_evidence import current_execution
    return current_execution(db, service)


def _version(service, execution):
    payload = execution.raw_payload if execution and isinstance(execution.raw_payload, dict) else {}
    return str((payload.get("service") or {}).get("version") or service.manual_version or "Unknown")


def _poam_rows(db, service):
    from .main import configuration_for_service
    from . import poam_compliance
    from .native_vex import excluded_finding_ids
    from .risk_profiles import utcnow
    from .poam_query import poam_export_entries
    now = utcnow()
    excluded = excluded_finding_ids(db, service.id, now)
    approved, approved_policy = poam_compliance.for_service(db, service.id, configuration_for_service(db, service), now)
    rows = []
    entries = poam_export_entries(db, [service.id], now=now)
    finding_ids = {entry.finding_id for entry in entries if entry.finding_id}
    latest_ids = select(func.max(FindingObservation.id)).where(
        FindingObservation.finding_id.in_(finding_ids)).group_by(FindingObservation.finding_id)
    observations = {item.finding_id: item for item in db.scalars(
        select(FindingObservation).where(FindingObservation.id.in_(latest_ids))).all()} if finding_ids else {}
    exceptions = {}
    for entry in entries:
        if entry.source_type in {'exception', 'policy_exception'}:
            key = (entry.finding_id, entry.policy_finding_id)
            previous = exceptions.get(key)
            if previous is None or entry.source_id > previous.source_id:
                exceptions[key] = entry
    for entry in entries:
        finding, policy = entry.finding, entry.policy_finding
        relief = approved.get(entry.finding_id) or approved_policy.get(entry.policy_finding_id)
        observation = observations.get(finding.id) if finding else None
        exception = entry if entry.source_type != 'poam' else exceptions.get((entry.finding_id, entry.policy_finding_id))
        rows.append({
            "service": service.name, "service_id": service.service_key,
            "effective_disposition": "Resolved" if finding and not finding.active else "VEX Excluded" if finding and finding.id in excluded else
                                     "Cyber-approved POA&M" if entry.source_type == "poam" and relief and relief.id == entry.id else "Existing Policy",
            "vex_review": "Review existing POA&M; current evidence is VEX excluded" if finding and finding.id in excluded else "",
            "finding_id": finding.cve if finding else policy.finding if policy else "",
            "finding_type": "Vulnerability" if finding else "Configuration" if policy else entry.item_type,
            "finding_title": policy.title if policy else entry.title,
            "description": entry.description if entry.item_type == "exception" else policy.description if policy else entry.description,
            "severity": finding.severity if finding else policy.severity if policy else "",
            "finding_status": ("Active" if finding.active else "Resolved") if finding else
                              ("Active" if policy.active else "Resolved") if policy else "",
            "first_seen": finding.first_seen if finding else policy.first_seen if policy else None,
            "last_seen": finding.last_seen if finding else policy.last_seen if policy else None,
            "package": observation.package if observation else "",
            "installed_version": observation.installed_version if observation else "",
            "fixed_version": observation.fixed_version if observation else "",
            "image_artifact": observation.image if observation else policy.target if policy else "",
            "item_type": entry.item_type, "poam_title": entry.title, "poam_status": entry.status,
            "created_at": entry.created_at, "due_date": entry.due_date,
            "mitigation": entry.remediation,
            "exception_status": exception.exception_status if exception else "None",
            "scanner": policy.scanner if policy else (observation.evidence or {}).get("data_source", "") if observation else "",
            "assessment_status": service.assessment_status,
        })
    return rows


def _ppsm_rows(db, service, execution):
    payload = execution.raw_payload if execution and isinstance(execution.raw_payload, dict) else {}
    overview = normalize_overview(payload.get("service_overview"))
    version = _version(service, execution)
    rows = [{"service": service.name, "service_id": service.service_key, "port": item.get("port"),
             "protocol": item.get("protocol"), "application": item.get("service"),
             "declared_by": item.get("declared_by"), "source_file": item.get("source_file"),
             "boundary": item.get("boundary"), "fqdn": item.get("fqdn"), "purpose": item.get("purpose"),
             "provenance": item.get("provenance"), "service_version": version}
            for item in overview["ports"]]
    for record in db.scalars(select(InventoryRecord).where(InventoryRecord.service_id == service.id,
                              InventoryRecord.version == version, InventoryRecord.dataset == "ppsm")):
        values = record.values or {}
        rows.append({"service": service.name, "service_id": service.service_key,
                     "port": values.get("network.port"), "protocol": values.get("network.protocol"),
                     "application": values.get("network.data_service"), "boundary": values.get("network.boundary"),
                     "fqdn": values.get("network.fqdn"), "purpose": values.get("network.purpose"),
                     "provenance": "Imported inventory", "service_version": version})
    return rows


def _image_parts(reference):
    value = str(reference or "")
    path, tag = (value.rsplit(":", 1) if ":" in value.rsplit("/", 1)[-1] else (value, ""))
    registry, _, repository = path.partition("/")
    return registry if "." in registry or ":" in registry else "", repository if repository else path, tag


def _asset_rows(db, service, execution):
    version = _version(service, execution)
    rows = []
    known_images = set()
    known_charts = set()
    for image in db.scalars(select(ServiceImage).where(ServiceImage.service_id == service.id).order_by(ServiceImage.id)):
        registry, repository, tag = _image_parts(image.image_reference)
        known_images.add((image.image_reference, image.image_digest or ""))
        rows.append({"service": service.name, "service_id": service.service_key, "asset_type": "Container image",
                     "asset_name": image.image_reference, "image": image.image_reference, "registry": registry,
                     "repository": repository, "tag": tag, "digest": image.image_digest,
                     "lifecycle_status": image.lifecycle_status, "assessment_status": image.scan_status,
                     "service_version": version})
    for chart in db.scalars(select(ServiceArtifact).where(ServiceArtifact.service_id == service.id,
                            ServiceArtifact.artifact_type == "helm_chart").order_by(ServiceArtifact.id)):
        known_charts.add((chart.chart_name or chart.artifact_name, chart.chart_version or ""))
        rows.append({"service": service.name, "service_id": service.service_key, "asset_type": "Helm chart",
                     "asset_name": chart.chart_name or chart.artifact_name, "chart": chart.chart_name,
                     "chart_version": chart.chart_version,
                     "lifecycle_status": chart.lifecycle_status, "assessment_status": service.assessment_status,
                     "service_version": version})
    payload = execution.raw_payload if execution and isinstance(execution.raw_payload, dict) else {}
    for artifact in normalize_overview(payload.get("service_overview"))["artifacts"]:
        kind = artifact.get("type")
        name = artifact.get("artifact") or ""
        artifact_version = artifact.get("version") or ""
        if kind == "Image":
            registry = artifact.get("registry") or ""
            repository = "/".join(part for part in (artifact.get("repository"), name) if part and part != "—")
            reference = f"{registry}/{repository}:{artifact_version}" if registry and artifact_version != "—" else repository
            digest = artifact.get("digest") if artifact.get("digest") != "—" else ""
            if (reference, digest) in known_images:
                continue
            rows.append({"service": service.name, "service_id": service.service_key,
                         "asset_type": "Container image", "asset_name": reference, "image": reference,
                         "registry": registry, "repository": repository, "tag": artifact_version,
                         "digest": digest, "assessment_status": service.assessment_status,
                         "service_version": version})
        elif kind == "Chart" and (name, artifact_version) not in known_charts:
            rows.append({"service": service.name, "service_id": service.service_key,
                         "asset_type": "Helm chart", "asset_name": name, "chart": name,
                         "chart_version": artifact_version, "assessment_status": service.assessment_status,
                         "service_version": version})
    for record in db.scalars(select(InventoryRecord).where(InventoryRecord.service_id == service.id,
                              InventoryRecord.version == version, InventoryRecord.dataset == "assets")):
        values = record.values or {}
        rows.append({"service": service.name, "service_id": service.service_key, "asset_type": values.get("asset.type"),
                     "asset_name": values.get("asset.name"), "service_version": version})
    from .native_vex import observation_excluded
    from .risk_profiles import utcnow
    excluded = observation_excluded(FindingObservation.id, utcnow())
    counts = {row.image: (row.retained, row.excluded) for row in db.execute(
        select(FindingObservation.image, func.sum(case((excluded, 0), else_=1)).label('retained'),
               func.sum(case((excluded, 1), else_=0)).label('excluded'))
        .join(Finding, Finding.id == FindingObservation.finding_id)
        .where(Finding.service_id == service.id, Finding.active.is_(True),
               FindingObservation.execution_id == (execution.id if execution else None))
        .group_by(FindingObservation.image))}
    for row in rows:
        if row.get('image'):
            retained, excluded_count = counts.get(row['image'], (0, 0))
            row.update(actionable_observations=int(retained), vex_excluded_observations=int(excluded_count))
    return rows


def rows_for(db, service, kind):
    execution = _latest_execution(db, service)
    return (_poam_rows(db, service) if kind == "poam" else
            _ppsm_rows(db, service, execution) if kind == "ppsm" else
            _asset_rows(db, service, execution))


def workbook_for(db, service, kind, columns, *, rows=None):
    """Render configured columns, optionally from a retained execution snapshot."""
    columns = [c for c in validate_template(kind, columns) if c["enabled"]]
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = NAMES[kind]
    sheet.append([column["heading"] for column in columns])
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="17312B")
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    for row in rows_for(db, service, kind) if rows is None else rows:
        values = []
        for column in columns:
            value = row.get(column["field"])
            if isinstance(value, datetime):
                value = value.replace(tzinfo=None)
            elif isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                value = "'" + value
            values.append(value)
        sheet.append(values)
        for cell in sheet[sheet.max_row]:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            if isinstance(cell.value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    sheet.row_dimensions[1].height = 30
    for index, column in enumerate(columns, 1):
        letter = get_column_letter(index)
        sheet.column_dimensions[letter].width = min(55, max(16, len(column["heading"]) + 5))
    return workbook
