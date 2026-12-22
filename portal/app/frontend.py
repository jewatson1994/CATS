"""Explicit page DTOs at the boundary between legacy routes and React."""
from pathlib import Path
from collections.abc import Mapping
from functools import partial
import json
from datetime import date, datetime

from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from .performance import performance_scope
from starlette.templating import Jinja2Templates
from .frontend_portfolio import cybersecurity_data
from .frontend_compose import compose_data
from .frontend_results import public_results_data, patch_results_data
from .frontend_governance import project_governance
from .frontend_service_secondary import project_secondary
from .frontend_service_operations import project_service_operations
from .frontend_exchange import service_definitions_data, exchange_data, purpose_export_template_data
from .frontend_remediations import project_remediations
from .frontend_service_architecture import project_service_architecture
from .frontend_admin import project_admin
from .frontend_policies import policies_data

PAGE_MEDIA_TYPE = "application/vnd.cats.page+json"
MIGRATED_PAGES = frozenset({"artifact_catalog.html", "artifact_recommendations.html", "patch_campaigns.html", "discovery.html", "risk_intelligence.html", "cyber_approvals.html", "approved_releases.html", "approved_release_destinations.html", "jobs.html", "home.html", "login.html", "dashboard.html", "password.html",
                            "appearance.html", "request_error.html", "boozled.html", "self_service.html", "patch.html", "cybersecurity.html", "service.html", "service_simplified.html", "public_results.html", "patch_results.html", "finding.html", "watchlist_match.html", "poam.html", "poam_service.html", "poam_entry.html",
                            "service_overview.html", "service_activity.html", "service_history.html",
                            "service_dependencies.html", "service_artifacts.html", "service_validation.html",
                            "service_definitions.html", "exchange.html", "purpose_export_template.html",
                            "remediations.html", "service_remediations.html", "remediation_report.html", "requests.html", "service_architecture.html",
                            "admin.html", "staging.html", "initial_setup.html", "configuration.html", "validators.html", "audit.html", "general_policy.html", "evidence_policy.html", "workflow_policy.html", "compliance.html", "compliance_frameworks.html", "dependency_watchlist.html"})


MIGRATED_PAGES |= {"replica.html", "cyber_overrides.html", "runtime.html", "imported_releases.html"}
MIGRATED_PAGES |= {"diagnostics.html", "storage.html", "topic_polling.html", "unclaimed_services.html"}


def _field(value, name, default=None):
    return value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)


def _scalar(value):
    # Never traverse ORM objects, collections, or authentication contexts.
    return value if value is None or isinstance(value, (str, int, float, bool)) else None


def _fields(value, names):
    return {name: _scalar(_field(value, name)) for name in names}


def _formatted(value, formatter=None):
    if value is None:
        return None
    # Portable history snapshots already contain serialized timestamps.
    # Date formatters accept datetime objects, not imported ISO strings.
    if isinstance(value, str):
        return value
    if callable(formatter):
        return str(formatter(value))
    return value.isoformat() if isinstance(value, (date, datetime)) else _scalar(value)


def _response_date_formatters(formatters):
    """Bind date formatting to one configuration read per response.

    Without a route-supplied configuration each formatted timestamp used to open
    a session and re-read settings; the first formatted value now loads it once
    for the remainder of this response (settings changes apply to the next one).
    """
    loaded = {}

    def response_configuration():
        if "value" not in loaded:
            try:
                from . import main
                with main.SessionLocal() as db:
                    loaded["value"] = main.get_configuration(db)
            except Exception:
                loaded["value"] = None
        return loaded["value"]

    bound = dict(formatters)
    for key in ("cats_date", "cats_datetime"):
        base = formatters.get(key)
        if callable(base):
            def formatter(value, configuration=None, _base=base):
                if configuration is None and value:
                    configuration = response_configuration()
                return _base(value, configuration=configuration)
            bound[key] = formatter
    return bound


def _service_data(data, context, can, formatters):
    view = context.get("view", {})
    service = _field(view, "service")
    service_data = _fields(service, ("id", "service_key", "name", "owner", "poc", "description", "manual_version", "assessment_status", "lifecycle_status"))
    service_data["groups"] = [_fields(group, ("id", "name")) for group in _field(service, "groups", [])]
    service_id = _field(service, "id")
    for permission in ("service.edit", "service.delete", "archive.request", "exception.request",
                       "exception.revoke", "poam.request", "remediation.execute", "scan.ingest", "service.export", "bundle.export", "approval.request", "approval.decide"):
        data["can"][permission] = {str(service_id): bool(can(permission, service_id)) if callable(can) else False}
    data["view"] = _fields(view, ("version", "compliant"))
    # The view holds the latest archive event. Expose its presence, never the event itself.
    data["view"]["archive"] = bool(_field(view, "archive"))
    data["view"]["service"] = service_data
    data["view"]["last_execution"] = _formatted(_field(view, "last_execution"), formatters.get("cats_datetime"))
    for key in ("skipped_images", "skipped_charts"):
        data["view"][key] = [_scalar(item) for item in _field(view, key, [])]
    data.update(_fields(context, ("archive_pending", "saved", "overdue_days", "remediation_enabled",
        "finding_state", "finding_type", "query", "resource", "page", "page_size", "total_pages", "total_items",
        "pagination_base", "clear_filters_url", "selected_findings_view")))
    for key in ("history_versions", "severity", "severity_options"):
        data[key] = [_scalar(item) for item in context.get(key, [])]
    data["groups"] = [_fields(group, ("id", "name")) for group in context.get("groups", [])]
    now = context.get("now")
    active_exception = context.get("active_exception")
    for key, fields, due_key in (
        ("findings", ("id", "cve", "severity", "active", "effective_disposition", "vex_excluded_observations"), "due_dates"),
        ("policy_findings", ("id", "finding", "title", "severity", "active", "framework", "target", "description", "remediation"), "policy_due_dates")):
        data[key] = []
        for finding in context.get(key, []):
            row = _fields(finding, fields)
            finding_id = _field(finding, "id")
            started = _field(finding, "episode_started")
            row["episode_days"] = ((now - started.replace(tzinfo=now.tzinfo)).days
                                   if isinstance(now, datetime) and isinstance(started, datetime) and row.get("active") else None)
            row["due"] = _formatted(_field(view, due_key, {}).get(finding_id), formatters.get("cats_date"))
            row["last_seen"] = _formatted(_field(finding, "last_seen"), formatters.get("cats_date"))
            poam = _field(view, "approved_poams" if key == "findings" else "approved_policy_poams", {}).get(finding_id)
            if poam:
                row["approved_poam"] = {"id": poam.id, "expires_at": _formatted(poam.due_date, formatters.get("cats_datetime"))}
            exception = active_exception(finding, now) if callable(active_exception) else None
            row["exception"] = ({"id": _scalar(_field(exception, "id")),
                                 "expires_at": _formatted(_field(exception, "expires_at"), formatters.get("cats_date"))}
                                if exception is not None else None)
            if key == "findings":
                risk = _field(view, "risk_metadata", {}).get(finding_id, {})
                row.update(_fields(risk, ("kev", "epss")))
                row["images"] = [_scalar(image) for image in context.get("affected_images", {}).get(finding_id, [])]
            else:
                remediation = context.get("remediation_classes", {}).get(finding_id, {})
                row["remediation_classification"] = _scalar(_field(remediation, "classification", "NOT REMEDIABLE"))
                row["remediation_reason"] = _scalar(_field(remediation, "reason", ""))
            data[key].append(row)
    for key in ("noncompliance_items", "warning_items"):
        data[key] = []
        for item in context.get(key, []):
            row = _fields(item, ("type", "item", "reason", "source_file", "finding_id", "policy_finding_id", "href",
                                 "package", "fixed_version", "severity", "remediation"))
            row["due"] = _formatted(_field(item, "due"), formatters.get("cats_date"))
            for list_key in ("images", "cves", "finding_ids"):
                row[list_key] = [_scalar(value) for value in _field(item, list_key, [])]
            data[key].append(row)

    data["simplified_findings"] = []
    for item in context.get("simplified_findings", []):
        row = _fields(item, ("group_id", "member_count", "representative_cve", "representative_finding_id",
                             "image_count", "package", "fixed_version", "severity", "remediation"))
        row["due"] = _formatted(_field(item, "due"), formatters.get("cats_date"))
        data["simplified_findings"].append(row)


# Dashboard pages load their data from these JSON endpoints. Forms on those
# pages must return the browser to the page, never to the raw JSON.
_DATA_ENDPOINT_PAGES = {"/api/dashboard/services": "/", "/api/dashboard/cybersecurity": "/cybersecurity"}


def page_data(request, name, context, deployed_version=None, formatters=None):
    from .operating_mode import mode
    user = context.get("current_user")
    can = context.get("can")
    path = request.url.path
    data = {
        "cats_mode": mode(),
        "imported_service": bool(context.get("imported_service")),
        "read_only": bool(context.get("read_only")),
        "may_claim_accounts": bool(context.get("may_claim_accounts")),
        "may_manage_accounts": bool(context.get("may_manage_accounts")),
        "may_manage_storage": bool(context.get("may_manage_storage")),
        "may_view_diagnostics": bool(context.get("may_view_diagnostics")),
        "may_manage_topic_sources": bool(context.get("may_manage_topic_sources")),
        "may_view_unclaimed": bool(context.get("may_view_unclaimed")),
        "current_user": _fields(user, ("display_name", "theme")) if user is not None else None,
        "csrf_token": _scalar(context.get("csrf_token")),
        "themes": {str(key): _scalar(value) for key, value in context.get("themes", {}).items()},
        "permissions": {permission: bool(can(permission)) if callable(can) else False
                        for permission in ("runtime.view", "runtime.manage", "user.manage", "config.manage", "audit.view", "approval.request", "approval.decide", "release.destination.manage", "replica.admin", "replica.sync")},
        "pending_request_count": _scalar(context.get("pending_request_count", 0)),
        "announcement": _fields(context["announcement"], ("id", "title", "message", "expires_at", "unread"))
                        if user is not None and context.get("announcement") else None,
        "pending_poam_count": _scalar(context.get("pending_poam_count", 0)),
        "actionable_notifications": [_fields(item, ("label", "service", "href"))
                                     for item in context.get("actionable_notifications", [])],
        "cats_deployed_version": _scalar(deployed_version),
        "request_path": path,
        "next_path": _DATA_ENDPOINT_PAGES.get(path, path) + ("?" + request.url.query if request.url.query else ""),
    }
    data["can"] = {permission: {"*": allowed} for permission, allowed in data["permissions"].items()}
    if name in {"audit.html", "general_policy.html"}:
        data["may_manage_log_forwarding"] = bool(context.get("may_manage_log_forwarding"))
        data["may_view_log_relay"] = bool(context.get("may_view_log_relay"))
    if name == "cyber_overrides.html":
        service = context.get("service")
        data["service"] = _fields(service, ("id", "service_key", "name"))
        for permission in ("local_override.create", "local_override.revoke", "local_override.view_audit"):
            data["can"][permission] = {str(service.id): bool(can(permission, service.id))}
    if name == "artifact_recommendations.html":
        data["service"] = _fields(context.get("service", {}), ("service_key", "name"))
    elif name == "patch_campaigns.html":
        data["services"] = [_fields(service, ("service_key", "name")) for service in context.get("services", [])]
        data["configured_registries"] = [_fields(registry, ("id", "display_name", "endpoint", "namespace")) for registry in context.get("configured_registries", [])]
    elif name == "validators.html":
        from .frontend_validators import validators_data
        data.update(validators_data(context))
        data["can"].update(data["validator_permissions"])
    elif name in {"admin.html", "staging.html", "initial_setup.html", "configuration.html", "audit.html"}:
        project_admin(data, name, context, can, formatters)
    elif name in {"general_policy.html", "evidence_policy.html", "workflow_policy.html", "compliance.html", "compliance_frameworks.html", "dependency_watchlist.html"}:
        data.update(policies_data(context, formatters.get("cats_datetime")))
    elif name in {"remediations.html", "service_remediations.html", "remediation_report.html", "requests.html"}:
        if name == "service_remediations.html":
            _service_data(data, context, can, formatters or {})
        project_remediations(data, name, context, can, formatters or {})
    elif name == "service_architecture.html":
        _service_data(data, context, can, formatters)
        data.update(project_service_architecture(context))
    elif name in {"service_dependencies.html", "service_artifacts.html", "service_validation.html"}:
        _service_data(data, context, can, formatters or {})
        data.update(project_service_operations(name, context))
    elif name == "service_definitions.html":
        data.update(service_definitions_data(context))
    elif name == "exchange.html":
        data.update(exchange_data(context))
    elif name == "purpose_export_template.html":
        data.update(purpose_export_template_data(context))
    elif name in {"service_overview.html", "service_activity.html", "service_history.html"}:
        if name != "service_history.html":
            _service_data(data, context, can, formatters or {})
        project_secondary(data, name, context, can, formatters or {})
        if name == "service_overview.html" and context.get("service_pull_access") is not None:
            data["service_pull_access"] = _fields(context["service_pull_access"], ("service_id", "public"))
    elif name in {"finding.html", "watchlist_match.html", "poam.html", "poam_service.html", "poam_entry.html"}:
        project_governance(data, name, context, can, formatters or {})
    elif name == "public_results.html":
        data.update(public_results_data(context))
    elif name == "patch_results.html":
        data.update(patch_results_data(context))
    elif name == "cybersecurity.html":
        if isinstance(context.get("cyber_portfolio"), dict):
            data.update(context["cyber_portfolio"])
        else:
            data.update(cybersecurity_data(context, format_date=(formatters or {}).get("cats_date")))
            data["dashboard_url"] = context.get("dashboard_url")
    elif name in {"service.html", "service_simplified.html"}:
        _service_data(data, context, can, formatters or {})
    elif name in {"home.html", "login.html"}:
        data.update(_fields(context, ("error", "next", "oidc_available", "local_available", "oidc_provider_name")))
    elif name == "appearance.html":
        data["saved"] = bool(context.get("saved"))
    elif name == "password.html":
        data["error"] = _scalar(context.get("error"))
    elif name in {"request_error.html", "boozled.html"}:
        data["title"] = _scalar(context.get("title"))
        data["detail"] = _scalar(context.get("detail"))
        data["home_url"] = str(context.get("home_url") or "/")
    elif name == "patch.html":
        data.update(_fields(context, ("error", "job_id", "selected_service_id")))
        data["signing"] = _fields(context.get("signing", {}), ("enabled",))
        data["configured_registries"] = [_fields(registry, ("id", "display_name", "endpoint", "namespace"))
                                          for registry in context.get("configured_registries", [])]
        data["authenticated_services"] = [_fields(service, ("service_key", "name"))
                                           for service in context.get("authenticated_services", [])]
        data["patch_phases"] = [_scalar(phase) for phase in context.get("patch_phases", [])]
        data["job"] = _fields(context.get("job", {}), ("status", "phase", "message", "progress",
            "error", "started_at", "finished_at", "created_at"))
    elif name == "self_service.html":
        data.update(_fields(context, ("mode", "description", "image_list", "chart_url",
            "authenticated_ingest", "ingest_service_id", "ingest_service_version", "ingest_scope", "cyclonedx_spec_version",
            "job_id", "status_message")))
        data["authenticated_services"] = [_fields(service, ("service_key", "name"))
                                           for service in context.get("authenticated_services", [])]
        for key in ("archive_names", "selected_sbom_formats", "cyclonedx_spec_versions", "progress_order"):
            data[key] = [_scalar(item) for item in context.get(key, [])]
        data["progress_phases"] = [[_scalar(part) for part in pair] for pair in context.get("progress_phases", [])]
        data["sbom_output_formats"] = {str(key): _scalar(value) for key, value in context.get("sbom_output_formats", {}).items()}
        data["service_version_options"] = {str(key): [_scalar(item) for item in values]
                                           for key, values in context.get("service_version_options", {}).items()}
        data["job"] = _fields(context.get("job", {}), ("status", "phase", "message", "progress",
            "error", "started_at", "finished_at", "created_at"))
        job = context.get("job", {})
        data["job"]["compose_preview"] = bool(_field(job, "compose_preview", False))
        data["job"]["skipped_charts"] = [_scalar(item) for item in _field(job, "skipped_charts", [])]
        summary = _field(job, "summary", {})
        data["job"]["summary"] = _fields(summary, ("skipped_images", "skipped_charts", "reports", "results", "configuration_findings"))
        data["job"]["summary"]["formats"] = [_scalar(item) for item in _field(summary, "formats", [])]
        data["job"]["summary"]["compose"] = compose_data(_field(summary, "compose"))
    elif name == "dashboard.html":
        data["setup_pending"] = bool(context.get("setup_pending"))
        if context.get("dashboard_url"):
            data["dashboard_url"] = context.get("dashboard_url")
        data.update(_fields(context, (
            "now_display", "compliant_count", "noncompliant_count", "showing_archived", "lifecycle",
            "query", "sort", "page", "page_size", "total_count", "total_pages", "pagination_base",
            "overdue_days", "poam_active_count", "poam_pending_count", "poam_overdue_count", "posture_refreshing", "posture_preparing", "posture_assessed")))
        data.update(_fields(context, ("q", "status", "attention", "severity", "component", "cve", "since")))
        data["rows"] = context.get("rows", [])
        data["lifecycle_counts"] = _fields(context.get("lifecycle_counts", {}), ("active", "staged", "archived"))
        data["stage_groups"] = [_fields(group, ("id", "name")) for group in context.get("stage_groups", [])]
        data["views"] = []
        for view in context.get("views", []):
            row = _fields(view, ("version", "compliant", "evidence_state", "oldest_age"))
            row["service"] = _fields(_field(view, "service"), ("id", "service_key", "name", "owner", "poc"))
            for target, first, second in (("active_count", "active", "policy_findings"),
                                           ("noncompliant_count", "noncompliant", "policy_noncompliant"),
                                           ("excepted_count", "excepted", "policy_excepted")):
                row[target] = len(_field(view, first, []) or []) + len(_field(view, second, []) or [])
            data["views"].append(row)
    if name in {"request_error.html", "boozled.html"} and context.get("diagnostic"):
        from .diagnostics import public_diagnostic
        data["diagnostic"] = public_diagnostic(context["diagnostic"])
    if name.startswith("service") and request.query_params.get("saved") == "1":
        data["saved"] = True
    # Client page-cache partition: session + user + authorization revision.
    # Pages without an authenticated context are never cached by the client.
    return {"schemaVersion": 1, "page": name.removesuffix(".html"), "data": data,
            "cacheScope": str(context.get("cache_scope") or ""),
            "sessionIdentity": str(context.get("session_identity") or "")}


def _wants_page_json(accept):
    for entry in accept.split(","):
        media, *parameters = entry.strip().split(";")
        if media.lower() != PAGE_MEDIA_TYPE:
            continue
        quality = 1.0
        for parameter in parameters:
            key, _, value = parameter.strip().partition("=")
            if key.lower() == "q":
                try:
                    quality = float(value)
                except ValueError:
                    quality = 0
        if quality > 0:
            return True
    return False


class ReactTemplates(Jinja2Templates):
    """Serve native React pages using both Starlette response call conventions."""

    def __init__(self, *args, frontend_index=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.frontend_index = Path(frontend_index) if frontend_index else Path(__file__).parent / "static" / "frontend" / "index.html"

    def TemplateResponse(self, *args, **kwargs):
        if args and isinstance(args[0], str):
            name = args[0]
            context = args[1] if len(args) > 1 else kwargs.get("context", {})
            request = context.get("request")
            remaining = args[2:]
        else:
            request = args[0] if args else kwargs.get("request")
            name = args[1] if len(args) > 1 else kwargs.get("name")
            context = args[2] if len(args) > 2 else kwargs.get("context", {})
            remaining = args[3:]
        if name not in MIGRATED_PAGES or request is None:
            return super().TemplateResponse(*args, **kwargs)
        wants_json = _wants_page_json(request.headers.get("accept", ""))
        options = dict(zip(("status_code", "headers", "media_type", "background"), remaining))
        options.update({key: kwargs[key] for key in ("status_code", "headers", "background") if key in kwargs})
        options.pop("media_type", None)
        if not wants_json and not self.frontend_index.is_file():
            # A missing UI must not turn an existing HTTP error into a retryable 503.
            if name == "request_error.html" and options.get("status_code", 200) >= 400:
                detail = (context or {}).get("detail")
                response = PlainTextResponse(detail if isinstance(detail, str) else "The request failed.", **options)
            else:
                response = HTMLResponse("CATS frontend assets are missing. Build portal/frontend before starting the portal.", status_code=503)
        else:
            merged = {"request": request, **(context or {})}
            for processor in self.context_processors:
                merged.update(processor(request))
            formatters = self.env.globals
            if "_date_configuration" in merged:
                # Request-local binding: never change shared Jinja globals or
                # re-read settings for each row's due/last-seen timestamps.
                formatters = dict(formatters)
                for key in ("cats_date", "cats_datetime"):
                    if callable(formatters.get(key)):
                        formatters[key] = partial(formatters[key], configuration=merged["_date_configuration"])
            else:
                formatters = _response_date_formatters(formatters)
            with performance_scope("transformation"):
                envelope = page_data(request, name, merged, self.env.globals.get("cats_deployed_version"), formatters)
            if wants_json:
                with performance_scope("serialization"):
                    response = JSONResponse(envelope,
                                            media_type=PAGE_MEDIA_TYPE, **options)
            else:
                with performance_scope("serialization"):
                    serialized = json.dumps(envelope, ensure_ascii=False)
                for char, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                                      ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
                    serialized = serialized.replace(char, escaped)
                bootstrap = '<script type="application/json" id="cats-bootstrap">' + serialized + '</script>'
                shell = self.frontend_index.read_text(encoding="utf-8")
                shell = shell.replace("</head>", bootstrap + "</head>") if "</head>" in shell else bootstrap + shell
                response = HTMLResponse(shell, **options)
        response.headers["Cache-Control"] = "private, no-store"
        vary = [part.strip() for part in response.headers.get("Vary", "").split(",") if part.strip()]
        if not any(part.lower() == "accept" for part in vary):
            vary.append("Accept")
        response.headers["Vary"] = ", ".join(vary)
        return response


# Descriptive public name used by the application; keep the original name for callers.
FrontendTemplates = ReactTemplates
