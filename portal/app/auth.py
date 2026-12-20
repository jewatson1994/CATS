import hashlib
import hmac
import os
import secrets
import json
import base64
import urllib.parse
import urllib.request
import urllib.error
import ssl
import logging
import math
import re
try:
    import jwt
except ImportError:  # Optional until OIDC mode is enabled.
    jwt = None
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Form, HTTPException, Request, Response
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, joinedload, selectinload, object_session

from .database import SessionLocal, get_db
from .oidc_diagnostics import correlation_id
from .account_models import OidcAccountIdentity, AccountRetirement
from .operating_mode import is_replica
from .models import AuditEvent, Group, OidcClaimMapping, OidcRoleEligibility, PortalSetting, Role, Service, User, UserRoleAssignment, UserSession

logger = logging.getLogger(__name__)


def oidc_clock_skew_seconds() -> int:
    value = os.getenv("OIDC_CLOCK_SKEW_SECONDS", "60")
    if not re.fullmatch(r"[0-9]{1,3}", value) or int(value) > 300:
        raise ValueError("OIDC_CLOCK_SKEW_SECONDS must be an integer from 0 to 300")
    return int(value)


def _numeric_timestamp(value) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _log_timestamp_failure(category: str, claim: str, value, leeway: int):
    now = datetime.now(timezone.utc)
    # Only signed, identity-validated numeric timestamps reach diagnostics.
    # Malformed values may contain secrets and are never rendered.
    safe = _numeric_timestamp(value) and abs(value) < 10**12
    logger.warning(
        "OIDC timestamp validation failed category=%s claim=%s server_utc=%s "
        "token_timestamp=%s skew_seconds=%s delta_seconds=%s correlation_id=%s",
        category, claim, now.isoformat(), value if safe else "unavailable",
        leeway, value - now.timestamp() if safe else "unavailable", correlation_id.get(),
    )


def oidc_enabled(mode: str | None = None) -> bool:
    return (mode or os.getenv("CATS_IDENTITY_MODE", "local")).lower() in {"oidc", "both"}


def oidc_configuration(configuration: dict | None = None) -> dict[str, str]:
    configured = configuration or {}
    return {
        "issuer": str(configured.get("issuer") or os.getenv("CATS_OIDC_ISSUER_URL", "")).rstrip("/"),
        # The portal may reach the provider through a private/internal
        # network address while the user's browser needs a public URL.
        # Keep those authorities separate so server-side exchange stays safe.
        "browser_issuer": str(configured.get("browser_issuer") or os.getenv("CATS_OIDC_BROWSER_ISSUER_URL", "")).rstrip("/"),
        "client_id": str(configured.get("client_id") or os.getenv("CATS_OIDC_CLIENT_ID", "")),
        "client_secret": str(configured.get("client_secret") or os.getenv("CATS_OIDC_CLIENT_SECRET", "")),
        "redirect_uri": str(configured.get("redirect_uri") or os.getenv("CATS_OIDC_REDIRECT_URI", "")),
        "post_logout_redirect_uri": str(configured.get("post_logout_redirect_uri") or os.getenv("CATS_OIDC_POST_LOGOUT_REDIRECT_URI", "")),
        "scopes": str(configured.get("scopes") or os.getenv("CATS_OIDC_SCOPES", "openid profile email")),
        "groups_claim": str(configured.get("groups_claim") or os.getenv("CATS_OIDC_GROUPS_CLAIM", "")),
        "roles_claim": str(configured.get("roles_claim") or os.getenv("CATS_OIDC_ROLES_CLAIM", "")),
        "username_claim": str(configured.get("username_claim") or "preferred_username"),
        "email_claim": str(configured.get("email_claim") or "email"),
    }


def oidc_discovery(configuration: dict | None = None, ca_bundle: str | None = None) -> dict:
    config = oidc_configuration(configuration)
    if not config["issuer"]:
        raise RuntimeError("CATS_OIDC_ISSUER_URL is not configured")
    parsed = urllib.parse.urlparse(config["issuer"])
    if parsed.scheme == "http":
        opener = urllib.request.build_opener()
    else:
        context = ssl.create_default_context()
        if ca_bundle:
            if "BEGIN CERTIFICATE" in ca_bundle:
                context.load_verify_locations(cadata=ca_bundle)
            else:
                context.load_verify_locations(cafile=ca_bundle)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    with opener.open(f"{config['issuer']}/.well-known/openid-configuration", timeout=10) as response:
        return json.load(response)


def oidc_authorization_url(state: str, nonce: str, configuration: dict | None = None, ca_bundle: str | None = None) -> str:
    config = oidc_configuration(configuration)
    discovery = oidc_discovery(configuration, ca_bundle)
    query = urllib.parse.urlencode({
        "client_id": config["client_id"], "response_type": "code", "scope": config["scopes"],
        "redirect_uri": config["redirect_uri"], "state": state, "nonce": nonce,
    })
    endpoint = discovery["authorization_endpoint"]
    browser_issuer = config.get("browser_issuer")
    if browser_issuer:
        internal_issuer = config["issuer"]
        parsed_endpoint = urllib.parse.urlparse(endpoint)
        parsed_internal = urllib.parse.urlparse(internal_issuer)
        parsed_browser = urllib.parse.urlparse(browser_issuer)
        # Rewrite only the provider authority/base path.  Preserve the
        # discovered protocol path and reject unrelated endpoint shapes.
        if parsed_endpoint.scheme and parsed_endpoint.netloc and parsed_internal.path and parsed_endpoint.path.startswith(parsed_internal.path):
            suffix = parsed_endpoint.path[len(parsed_internal.path):]
            # The browser must never receive the Docker-only provider name.
            # Keep the discovered endpoint path, but use the browser-reachable
            # authority/base path and discard any provider-specific query.
            endpoint = urllib.parse.urlunparse(parsed_browser._replace(path=parsed_browser.path.rstrip("/") + suffix, query="", fragment=""))
    return f"{endpoint}?{query}"


def oidc_exchange_code(code: str, configuration: dict | None = None, ca_bundle: str | None = None) -> tuple[dict, dict]:
    config = oidc_configuration(configuration)
    discovery = oidc_discovery(configuration, ca_bundle)
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": config["redirect_uri"], "client_id": config["client_id"],
    }).encode()
    credentials = base64.b64encode(f"{config['client_id']}:{config['client_secret']}".encode()).decode()
    request = urllib.request.Request(discovery["token_endpoint"], data=body, headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": f"Basic {credentials}",
    })
    context = ssl.create_default_context()
    if ca_bundle:
        if "BEGIN CERTIFICATE" in ca_bundle:
            context.load_verify_locations(cadata=ca_bundle)
        else:
            context.load_verify_locations(cafile=ca_bundle)
    try:
        with urllib.request.urlopen(request, timeout=15, context=context) as response:
            tokens = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise ValueError("OIDC token endpoint rejected the client credentials") from exc
        raise ValueError(f"OIDC token endpoint returned HTTP {exc.code}") from exc
    return tokens, discovery


def verify_oidc_id_token(tokens: dict, discovery: dict, expected_nonce: str | None, configuration: dict | None = None, ca_bundle: str | None = None) -> dict:
    if jwt is None:
        raise ValueError("OIDC support requires PyJWT; install the portal requirements")
    token = tokens.get("id_token")
    if not token:
        raise ValueError("OIDC token response did not include an ID token")
    leeway = oidc_clock_skew_seconds()
    context = ssl.create_default_context()
    if ca_bundle:
        if "BEGIN CERTIFICATE" in ca_bundle:
            context.load_verify_locations(cadata=ca_bundle)
        else:
            context.load_verify_locations(cafile=ca_bundle)
    jwks_client = jwt.PyJWKClient(discovery["jwks_uri"], ssl_context=context) if ca_bundle else jwt.PyJWKClient(discovery["jwks_uri"])
    signing_key = jwks_client.get_signing_key_from_jwt(token)
    config = oidc_configuration(configuration)
    # Some providers publish a browser-facing authority while server-side
    # discovery uses a private address. Both values are administrator-
    # configured and validated.
    expected_issuer = config.get("browser_issuer") or config["issuer"]
    validation = dict(algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
                      audience=config["client_id"], issuer=expected_issuer, leeway=leeway)
    required = ["iss", "sub", "aud", "iat", "exp"]
    try:
        claims = jwt.decode(token, signing_key.key, options={"require": required}, **validation)
    except (jwt.InvalidIssuedAtError, jwt.ImmatureSignatureError, jwt.ExpiredSignatureError,
            jwt.DecodeError, TypeError, OverflowError) as exc:
        # Re-verify signature and identity before inspecting failed timestamps.
        # This result is diagnostics only and can never authenticate a user.
        try:
            diagnostic = jwt.decode(token, signing_key.key, options={
                "require": required, "verify_iat": False, "verify_nbf": False, "verify_exp": False,
            }, **validation)
        except Exception:
            diagnostic = {}
        for claim in ("iat", "nbf", "exp"):
            if claim not in diagnostic:
                continue
            value = diagnostic[claim]
            if not _numeric_timestamp(value):
                _log_timestamp_failure("malformed_timestamp", claim, None, leeway)
                break
            now = datetime.now(timezone.utc).timestamp()
            if (claim in ("iat", "nbf") and int(value) > now + leeway) or (claim == "exp" and int(value) <= now - leeway):
                _log_timestamp_failure(type(exc).__name__, claim, value, leeway)
                break
        raise
    # PyJWT accepts numeric strings and booleans through int(); NumericDate
    # claims must actually be finite JSON numbers. Keep native time boundaries.
    for claim in ("iat", "nbf", "exp"):
        if claim in claims and not _numeric_timestamp(claims[claim]):
            _log_timestamp_failure("malformed_timestamp", claim, None, leeway)
            raise ValueError("OIDC timestamp claim must be a finite number")
    if expected_nonce and claims.get("nonce") != expected_nonce:
        raise ValueError("OIDC nonce validation failed")
    return claims


def nested_claim(claims: dict, path: str, default=None):
    value = claims
    for part in path.split("."):
        if not isinstance(value, dict):
            return default
        value = value.get(part)
    return default if value is None else value


def oidc_claim_values(claims: dict, path: str) -> list[str]:
    value = nested_claim(claims, path, [])
    if isinstance(value, str):
        return [value]
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def matching_claim_mappings(claims: dict, mappings: list[OidcClaimMapping]) -> list[OidcClaimMapping]:
    return [mapping for mapping in mappings if mapping.enabled and mapping.expected_value in oidc_claim_values(claims, mapping.claim_path)
            and bool(getattr(mapping, "scope_mode", "fixed") == "cats_managed" or mapping.global_scope or mapping.service_id or mapping.group_id)]


def oidc_role_names(claims: dict, configuration: dict | None = None) -> list[str]:
    config = oidc_configuration(configuration)
    return sorted(set(oidc_claim_values(claims, config["roles_claim"]))) if config["roles_claim"] else []


def oidc_groups(claims: dict, configuration: dict | None = None) -> list[str]:
    claim = oidc_configuration(configuration)["groups_claim"]
    values = oidc_claim_values(claims, claim) if claim else []
    return sorted(set(item.strip("/") for item in values if item.strip("/")))


def oidc_identity_key(issuer: str, subject: str) -> str:
    """Fit the full issuer/subject identity in the existing unique identity column."""
    identity = json.dumps([issuer, subject], separators=(",", ":"), ensure_ascii=False)
    return "oidc:v1:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()


def provision_oidc_user(db: Session, claims: dict, configuration: dict | None = None) -> User:
    config = oidc_configuration(configuration)
    subject = str(claims.get("sub") or "").strip()
    expected_issuer = config["browser_issuer"] or config["issuer"]
    issuer = str(claims.get("iss") or expected_issuer).rstrip("/")
    if expected_issuer and issuer != expected_issuer:
        raise ValueError("OIDC issuer does not match the configured provider")
    username = str(claims.get(config["username_claim"]) or claims.get(config["email_claim"]) or subject).strip().lower()
    if not subject or not username:
        raise ValueError("OIDC token did not contain a subject or username")
    identity = oidc_identity_key(issuer, subject)
    # Only administrator-owned configuration may associate a provider identity
    # with an existing local account. Mutable username/email claims are not
    # evidence that the caller owns a CATS account.
    links = (configuration or {}).get("account_links")
    if links is None:
        links = json.loads(os.getenv("CATS_OIDC_ACCOUNT_LINKS", "{}"))
    if not isinstance(links, dict):
        raise ValueError("OIDC account links must be an object")
    linked_username = links.get(identity)
    provider_links = links.get(issuer, {})
    if not isinstance(provider_links, dict):
        raise ValueError("OIDC provider account links must be an object")
    linked_username = linked_username or provider_links.get(subject)
    if linked_username is not None and not isinstance(linked_username, str):
        raise ValueError("OIDC account link must reference a CATS username")
    stored_identity = db.get(OidcAccountIdentity, identity)
    user = (db.get(User, stored_identity.user_id) if stored_identity else
            db.scalar(select(User).where(User.external_subject == identity).with_for_update()))
    if user and linked_username and user.username != str(linked_username).lower():
        raise ValueError("OIDC identity conflicts with administrator account link")
    legacy = db.scalar(select(User).where(User.external_subject == subject).with_for_update())
    if not user and legacy:
        # Legacy identities lacked an issuer. Require an explicit administrator
        # binding before upgrading them, rather than guessing their provider.
        if not linked_username or legacy.username != str(linked_username).lower():
            raise ValueError("Legacy OIDC identity requires an explicit account link")
        user = legacy
    if not user and linked_username:
        user = db.scalar(select(User).where(User.username == str(linked_username).lower()).with_for_update())
        if not user:
            raise ValueError("OIDC account link references an unknown CATS account")
        if user.external_subject and user.external_subject != identity:
            raise ValueError("CATS account is already linked to another OIDC identity")
    collision = db.scalar(select(User).where(User.username == username[:120]))
    if not user and collision:
        raise ValueError("Existing CATS account requires an explicit OIDC account link")
    if not user:
        if os.getenv("CATS_OIDC_AUTO_PROVISION", "true").lower() != "true":
            raise ValueError("OIDC user is not provisioned in CATS")
        user = User(username=username[:120], display_name=str(claims.get("name") or username)[:240], auth_source="oidc", must_change_password=False)
        db.add(user); db.flush()
    if db.get(AccountRetirement, user.id):
        raise ValueError("Retired CATS account cannot authenticate")
    if not stored_identity:
        db.add(OidcAccountIdentity(identity_key=identity, issuer=issuer, subject=subject, user_id=user.id))
    if not user.external_subject or user.external_subject == subject:
        user.external_subject = identity
    if not user.enabled:
        # Keep the link and all authorization/history intact. The callback must
        # deny a session independently of successful provider authentication.
        db.flush()
        return user
    user.display_name = str(claims.get("name") or claims.get("email") or user.display_name)[:240]
    configured_mappings = db.scalars(select(OidcClaimMapping).order_by(OidcClaimMapping.id)).all()
    previous_eligibility = {entry.mapping_id for entry in user.oidc_eligibilities}
    for eligibility in list(user.oidc_eligibilities):
        db.delete(eligibility)
    db.flush()
    db.expire(user, ["oidc_eligibilities"])
    # OIDC grants are a synchronized projection of the current token, not
    # durable entitlements.  Remove the previous projection on every login,
    # including deployments still using the environment-based compatibility
    # mappings.  Locally managed assignments are intentionally preserved.
    existing_oidc = db.scalars(select(UserRoleAssignment).where(
        UserRoleAssignment.user_id == user.id, UserRoleAssignment.source == "oidc")).all()
    for assignment in existing_oidc:
        db.delete(assignment)
    db.flush()
    db.expire(user, ["role_assignments"])
    if configured_mappings:
        desired = matching_claim_mappings(claims, configured_mappings)
        current_eligibility = {entry.id for entry in desired}
        if previous_eligibility != current_eligibility:
            db.add(AuditEvent(actor_user_id=user.id, action="oidc.eligibility_synchronized", target_type="user",
                             target_id=str(user.id), detail={"source": "oidc", "user_id": user.id,
                             "previous_mapping_ids": sorted(previous_eligibility), "mapping_ids": sorted(current_eligibility)}))
        assigned = set()
        for mapping in desired:
            if db.get(Role, mapping.role_id) is None:
                continue
            db.add(OidcRoleEligibility(user_id=user.id, mapping_id=mapping.id))
            if mapping.scope_mode == "cats_managed":
                continue
            identity = (mapping.role_id, mapping.service_id, mapping.group_id, mapping.global_scope)
            if identity in assigned:
                continue
            assigned.add(identity)
            if any(a.role_id == mapping.role_id and a.service_id == mapping.service_id
                   and a.group_id == mapping.group_id for a in user.role_assignments):
                continue
            db.add(UserRoleAssignment(user_id=user.id, role_id=mapping.role_id,
                service_id=mapping.service_id, group_id=mapping.group_id, source="oidc", oidc_mapping_id=mapping.id))
        db.flush()
        db.expire(user, ["role_assignments", "oidc_eligibilities"])
        return user
    role_by_name = {role.name.lower(): role for role in db.scalars(select(Role))}
    mapping = json.loads(os.getenv("CATS_OIDC_ROLE_MAP", "{}"))
    requested = [mapping.get(role, role) for role in oidc_role_names(claims, configuration)]
    default_role = os.getenv("CATS_OIDC_DEFAULT_ROLE", "").strip()
    if default_role:
        requested.append(default_role)
    global_roles = [role_by_name[name.lower()] for name in requested if name.lower() in role_by_name]
    groups_by_name = {group.name.lower(): group for group in db.scalars(select(Group))}
    from .models import TopicIntakeGroup
    reserved = db.scalar(select(TopicIntakeGroup.group_id).limit(1))
    group_role_map = json.loads(os.getenv("CATS_OIDC_GROUP_ROLE_MAP", "{}"))
    assigned = False
    for group_name in oidc_groups(claims, configuration):
        group = groups_by_name.get(group_name.lower())
        if group is not None and group.id == reserved:
            continue
        if not group:
            if os.getenv("CATS_OIDC_AUTO_PROVISION_GROUPS", "false").lower() != "true":
                continue
            group = Group(name=group_name, description="Provisioned from OIDC")
            db.add(group); db.flush()
        role_name = group_role_map.get(group_name) or group_role_map.get(group.name) or os.getenv("CATS_OIDC_GROUP_DEFAULT_ROLE", "Service Manager")
        role = role_by_name.get(str(role_name).lower())
        if role:
            if not any(a.role_id == role.id and a.group_id == group.id for a in user.role_assignments):
                db.add(UserRoleAssignment(user=user, role=role, group=group, source="oidc"))
            assigned = True
    existing_global = [a for a in user.role_assignments if a.group_id is None and a.service_id is None]
    for role in set(global_roles):
        if not any(a.role_id == role.id and a.group_id is None and a.service_id is None for a in existing_global):
            db.add(UserRoleAssignment(user=user, role=role, source="oidc"))
        assigned = True
    db.flush()
    db.expire(user, ["role_assignments", "oidc_eligibilities"])
    return user


PERMISSIONS = {
    "runtime.view": "View runtime environments and observed container compliance",
    "runtime.manage": "Manage runtime environments and link or revoke agents",
    "runtime.prepare_release": "Assign runtime applications and submit prepared service releases",
    "runtime.review_release": "Review and activate signed runtime releases for a service",
    "runtime.map_import": "Associate local production observations with a publisher-managed service",
    "replica.admin": "Administer local replica sources and trust",
    "replica.sync": "Synchronize approved releases from local registries",
    "evidence.view": "View imported authoritative release evidence",
    "local_override.create": "Accept mission risk and create local Cyber overrides",
    "local_override.revoke": "Revoke local Cyber enforcement overrides",
    "local_override.view_audit": "View local Cyber enforcement override usage",
    "risk.recommend": "Record informational ISSM risk recommendations",
    "risk.decide": "Record informational delegated risk decisions",
    "risk.authorize": "Record informational AO risk decisions",
    "approval.request": "Request Cyber approval of a complete service snapshot",
    "approval.decide": "Approve, deny and revoke Cyber release requests",
    "release.destination.manage": "Configure approved-release OCI destinations",
    "validator.view": "View managed validators",
    "validator.create": "Create managed validators",
    "validator.provision": "Bootstrap and enroll managed validators",
    "validator.test": "Test managed validator connectivity",
    "validator.self_test": "Run managed validator self-tests",
    "validator.rotate_certificate": "Rotate managed validator certificates",
    "validator.upgrade": "Upgrade managed validator software",
    "validator.remove": "Remove and revoke managed validators",
    "artifact.publish": "Publish retained remediation artifacts to OCI destinations",
    "artifact.sign": "Sign portal-patched images with the configured signing key",
    "service.view": "View services, findings, evidence, and history",
    "service.export": "Export service and finding evidence",
    "service.edit": "Edit service metadata",
    "exception.request": "Request a finding exception",
    "exception.review": "Approve or reject exception requests",
    "exception.revoke": "Revoke active exceptions",
    "poam.request": "Add vulnerability and compliance items to a POA&M",
    "poam.review": "Approve or reject POA&M entries",
    "archive.request": "Request service archival",
    "archive.review": "Approve or reject archival requests",
    "service.restore": "Restore archived services",
    "audit.view": "View CATS audit history",
    "user.manage": "Create, disable, and reset user accounts",
    "role.manage": "Create roles and manage role assignments",
    "service.delete": "Permanently delete services and all related data",
    "config.manage": "Manage CATS operational configuration",
    "scan.ingest": "Ingest completed scans into scoped services",
    "evidence.remove": "Remove current missing-evidence observations",
    "remediation.execute": "Create and validate remediation candidates",
    "template.view": "View export templates",
    "template.manage": "Configure export templates globally",
    "metadata.view": "View reusable service metadata",
    "metadata.edit": "Edit reusable service metadata",
    "ppsm.import": "Import service network inventory",
    "ppsm.export": "Export service network inventory",
    "poam.import": "Import service POA&M entries",
    "poam.export": "Export service POA&M entries",
    "assets.import": "Import service asset inventory",
    "assets.export": "Export service asset inventory",
    "bundle.import": "Import a service bundle",
    "bundle.export": "Export a service bundle",
}

SYSTEM_ROLES = {
    "Administrator": [permission for permission in PERMISSIONS if permission not in {
        "scan.ingest", "runtime.prepare_release", "runtime.review_release", "runtime.map_import"} and not permission.startswith("local_override.")],
    "Local Cyber": ["service.view", "service.export", "evidence.view", "audit.view", "local_override.create", "local_override.revoke", "local_override.view_audit"],
    "Assessor": ["service.view", "service.export", "evidence.view", "audit.view"],
    "Service Manager": ["runtime.prepare_release", "runtime.map_import", "approval.request", "service.view", "service.export", "evidence.view", "service.edit", "exception.request", "poam.request", "archive.request", "scan.ingest", "remediation.execute"],
    "Cybersecurity": [
        "runtime.review_release",
        "evidence.view", "local_override.create", "local_override.revoke", "local_override.view_audit",
        "approval.request", "approval.decide", "risk.recommend",
        "validator.view", "validator.create", "validator.provision", "validator.test",
        "validator.self_test", "validator.rotate_certificate", "validator.upgrade", "validator.remove",
        "artifact.sign", "artifact.publish",
        "service.view", "service.export", "service.edit", "exception.request",
        "exception.review", "exception.revoke", "archive.request", "archive.review",
        "poam.request", "poam.review",
        "evidence.remove",
        "service.restore", "audit.view", "config.manage", "scan.ingest", "remediation.execute",
    ],
}

# These operate on shared application state, never one service. config.manage
# has a separate can_manage_group boundary for explicitly group-owned settings.
APPLICATION_PERMISSIONS = {"runtime.view", "runtime.manage", "replica.admin", "replica.sync", "release.destination.manage", "user.manage", "role.manage", "audit.view", "template.manage", "service.delete"} | {
    permission for permission in PERMISSIONS if permission.startswith("validator.")}

# Imported signed evidence belongs to its publisher even in a full deployment.
# Reading/exporting and separately audited local Cyber exceptions remain allowed.
SERVICE_EVIDENCE_WRITES = frozenset({
    "runtime.prepare_release", "runtime.review_release",
    "approval.request", "approval.decide", "risk.recommend", "risk.decide", "risk.authorize",
    "artifact.publish", "artifact.sign", "service.edit", "service.delete", "service.restore",
    "exception.request", "exception.review", "exception.revoke", "poam.request", "poam.review",
    "archive.request", "archive.review", "scan.ingest", "evidence.remove", "remediation.execute",
    "metadata.edit", "ppsm.import", "poam.import", "assets.import", "bundle.import",
})

PBKDF2_ITERATIONS = 600_000
SESSION_COOKIE = "cats_session"


def utcnow():
    return datetime.now(timezone.utc)


def aware(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def hash_password(password: str) -> str:
    if len(password) < 14:
        raise ValueError("Password must be at least 14 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str | None) -> bool:
    if not encoded:
        return False
    try:
        algorithm, iterations, salt_hex, expected_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


INITIAL_SETUP_STEPS = ("certificates", "registries", "intelligence", "groups", "review")


def seed_auth():
    with SessionLocal() as db:
        # Schema DDL is serialized separately; seed rows also need a shared
        # database lock when several portal workers start together.
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": 485018035650})
        elif dialect == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))
        for name, permissions in SYSTEM_ROLES.items():
            role = db.scalar(select(Role).where(Role.name == name))
            if not role:
                db.add(Role(name=name, description=f"Built-in {name} role", permissions=permissions, system=True))
            else:
                role.permissions = permissions
                role.system = True
        db.flush()
        if not db.scalar(select(func.count(User.id))):
            username = os.getenv("CATS_BOOTSTRAP_USERNAME", "admin")
            password = os.getenv("CATS_BOOTSTRAP_PASSWORD", "change-this-password")
            user = User(
                username=username.lower(), display_name="CATS Administrator",
                password_hash=hash_password(password), must_change_password=True,
            )
            db.add(user)
            db.flush()
            admin = db.scalar(select(Role).where(Role.name == "Administrator"))
            db.add(UserRoleAssignment(user=user, role=admin, service_id=None))
            # Only the transaction creating the bootstrap account starts setup.
            # An existing installation without this setting is already in use.
            if not is_replica() and not db.scalar(select(PortalSetting.id).where(PortalSetting.key == "initial_setup")):
                db.add(PortalSetting(key="initial_setup", value=INITIAL_SETUP_STEPS[0]))
        db.commit()


@dataclass
class AuthContext:
    user: User
    session: UserSession
    _service_origins: dict[int, bool] = field(default_factory=dict, init=False, repr=False)
    _origin_transaction: object = field(default=None, init=False, repr=False)

    @property
    def csrf_token(self):
        return self.session.csrf_token

    @property
    def effective_assignments(self):
        assignments = self.user.role_assignments
        # Eligibility mappings govern only CATS-managed OIDC assignments.
        eligibilities = (getattr(self.user, "oidc_eligibilities", [])
                         if any(getattr(a, "source", "local") == "cats_scope" for a in assignments) else [])
        eligible_roles = {entry.mapping.role_id for entry in eligibilities
                          if entry.mapping and entry.mapping.enabled and entry.mapping.scope_mode == "cats_managed"}
        fixed_scopes = {(entry.mapping.role_id, entry.mapping.service_id, entry.mapping.group_id)
                        for entry in eligibilities if entry.mapping and entry.mapping.enabled and entry.mapping.scope_mode != "cats_managed"
                        and (entry.mapping.global_scope or entry.mapping.service_id is not None or entry.mapping.group_id is not None)}
        effective = []
        for assignment in assignments:
            if (getattr(assignment, "source", "local") == "cats_scope" and assignment.role_id not in eligible_roles
                    and (assignment.role_id, assignment.service_id, assignment.group_id) not in fixed_scopes):
                continue
            mapping = getattr(assignment, "oidc_mapping", None)
            if getattr(assignment, "oidc_mapping_id", None) and (not mapping or not mapping.enabled
                    or mapping.scope_mode == "cats_managed" or mapping.role_id != assignment.role_id
                    or mapping.service_id != assignment.service_id or mapping.group_id != assignment.group_id):
                continue
            effective.append(assignment)
        return effective

    def has(self, permission: str, service_id: int | None = None) -> bool:
        from .operating_mode import permission_available
        if not permission_available(permission):
            return False
        if service_id is not None:
            db = object_session(self.user) if hasattr(self.user, "_sa_instance_state") else None
            if db is not None and db.info.get("topic_intake_filtered"):
                # Scope direct evidence lookups that select a finding or job without a Service join.
                from .topic_intake_claims import held_for_user_request
                if held_for_user_request(db, service_id):
                    return False
        if service_id is not None and permission in SERVICE_EVIDENCE_WRITES:
            from .imported_services import is_imported_service
            db = object_session(self.user) if hasattr(self.user, "_sa_instance_state") else None
            if db is not None:
                # A page checks many permissions for one service. Reuse its
                # origin within this request transaction; worker admission and
                # execution still query current provenance independently.
                if self._origin_transaction is not db.get_transaction():
                    self._service_origins.clear()
                if service_id not in self._service_origins:
                    self._service_origins[service_id] = is_imported_service(db, service_id)
                self._origin_transaction = db.get_transaction()
                if self._service_origins[service_id]:
                    return False
        for assignment in self.effective_assignments:
            if permission == "scan.ingest" and assignment.role.name == "Administrator":
                continue
            if permission not in (assignment.role.permissions or []):
                continue
            if assignment.service_id is None and assignment.group_id is None:
                return True
            if permission in APPLICATION_PERMISSIONS:
                continue
            if assignment.service_id is not None and assignment.service_id == service_id:
                return True
            if assignment.service_id is None and assignment.group_id is not None and service_id is not None and assignment.group:
                if any(service.id == service_id for service in assignment.group.services):
                    return True
        return False

    def accessible_service_ids(self, permission: str) -> set[int] | None:
        from .operating_mode import permission_available
        if not permission_available(permission):
            return set()
        matching = [a for a in self.effective_assignments if not (permission == "scan.ingest" and a.role.name == "Administrator") and permission in (a.role.permissions or [])]
        if any(a.service_id is None and a.group_id is None for a in matching):
            # None also grants creation of future local services. Keep that
            # global capability; every existing target is checked by has().
            return None
        if permission in APPLICATION_PERMISSIONS:
            return set()
        service_ids = {a.service_id for a in matching if a.service_id is not None}
        for assignment in matching:
            if assignment.group and assignment.service_id is None:
                service_ids.update(service.id for service in assignment.group.services)
        if permission in SERVICE_EVIDENCE_WRITES:
            db = object_session(self.user) if hasattr(self.user, "_sa_instance_state") else None
            if db is not None:
                from .imported_services import imported_service_ids
                service_ids -= imported_service_ids(db, service_ids)
        return service_ids

    def can_manage_group(self, group_id: int | None) -> bool:
        """Check configuration authority for a global or group scope."""
        for assignment in self.effective_assignments:
            if "config.manage" not in (assignment.role.permissions or []):
                continue
            if assignment.service_id is None and assignment.group_id is None:
                return True
            if group_id is not None and assignment.service_id is None and assignment.group_id == group_id:
                return True
        return False


def optional_user(request: Request, db: Session = Depends(get_db)) -> AuthContext | None:
    """Return the current session when present, without redirecting guests."""
    supplied = request.cookies.get(SESSION_COOKIE, "")
    if not supplied:
        return None
    from .topic_intake_claims import scope_user_session
    scope_user_session(db)
    session = db.execute(
        select(UserSession)
        .where(UserSession.token_hash == token_hash(supplied),
               ~select(AccountRetirement.user_id).where(AccountRetirement.user_id == UserSession.user_id).exists())
        .options(
            joinedload(UserSession.user)
            .joinedload(User.role_assignments)
            .joinedload(UserRoleAssignment.role),
            joinedload(UserSession.user)
            .joinedload(User.role_assignments)
            .selectinload(UserRoleAssignment.group)
            .selectinload(Group.services)
            .selectinload(Service.groups),
        )
    ).unique().scalar_one_or_none()
    if not session or aware(session.expires_at) <= utcnow() or not session.user.enabled:
        return None
    session.last_seen_at = utcnow()
    return AuthContext(session.user, session)


def require_user(request: Request, response: Response, db: Session = Depends(get_db)) -> AuthContext:
    from .topic_intake_claims import scope_user_session
    scope_user_session(db)
    supplied = request.cookies.get(SESSION_COOKIE, "")
    session = db.scalar(
        select(UserSession)
        .where(UserSession.token_hash == token_hash(supplied))
        .options(
            selectinload(UserSession.user)
            .selectinload(User.role_assignments)
            .selectinload(UserRoleAssignment.role),
            selectinload(UserSession.user)
            .selectinload(User.role_assignments)
            .selectinload(UserRoleAssignment.group)
            .selectinload(Group.services)
            .selectinload(Service.groups)
        )
    ) if supplied else None
    if not session or aware(session.expires_at) <= utcnow() or not session.user.enabled or db.get(AccountRetirement, session.user_id):
        # Development-only convenience for local UI testing.  The host check
        # prevents this from working when the app is reached by a VM/IP URL.
        dev_bypass = (
            os.getenv("CATS_ENV", "production").lower() == "development"
            and os.getenv("CATS_DEV_AUTH_BYPASS", "false").lower() == "true"
            and request.url.hostname in {"localhost", "127.0.0.1", "::1"}
        )
        if dev_bypass:
            username = (os.getenv("CATS_DEV_USER") or os.getenv("CATS_BOOTSTRAP_USERNAME", "admin")).lower()
            user = db.scalar(
                select(User).where(User.username == username)
                .options(
                    selectinload(User.role_assignments).selectinload(UserRoleAssignment.role),
                    selectinload(User.role_assignments).selectinload(UserRoleAssignment.group)
                    .selectinload(Group.services).selectinload(Service.groups),
                )
            )
            if user and user.enabled and not db.get(AccountRetirement, user.id):
                # The dependency response is not always the same response object
                # ultimately returned by a route (notably TemplateResponse). If
                # the browser therefore does not persist the Set-Cookie header,
                # creating a fresh bypass session on every request makes the CSRF
                # token rendered by GET differ from the token checked by POST.
                # Reuse one short-lived development session so local forms remain
                # usable while keeping this convenience strictly development-only.
                dev_session = db.scalar(
                    select(UserSession)
                    .where(
                        UserSession.user_id == user.id,
                        UserSession.user_agent == "CATS development auth bypass",
                        UserSession.expires_at > utcnow(),
                    )
                    .order_by(UserSession.id.desc())
                )
                if not dev_session:
                    raw_token = secrets.token_urlsafe(48)
                    dev_session = UserSession(
                        token_hash=token_hash(raw_token), csrf_token=secrets.token_urlsafe(32),
                        user_id=user.id, expires_at=utcnow() + timedelta(hours=12),
                        user_agent="CATS development auth bypass", source_ip=request.client.host if request.client else None,
                    )
                    db.add(dev_session)
                    db.commit()
                else:
                    raw_token = supplied if supplied else None
                    if not raw_token:
                        # The cookie is only a convenience; the stable DB session
                        # above is what keeps the rendered CSRF token consistent.
                        raw_token = secrets.token_urlsafe(48)
                response.set_cookie(SESSION_COOKIE, raw_token, httponly=True, samesite="strict", max_age=12 * 60 * 60)
                return AuthContext(user, dev_session)
        raise HTTPException(status_code=303, headers={"Location": f"/login?next={request.url.path}"})
    session.last_seen_at = utcnow()
    return AuthContext(session.user, session)


def require_permission(permission: str, scoped: bool = False):
    def dependency(request: Request, auth: AuthContext = Depends(require_user), db: Session = Depends(get_db)):
        service_id = None
        if scoped:
            from .models import Finding, Service
            service_key = request.path_params.get("service_key")
            finding_id = request.path_params.get("finding_id")
            exception_id = request.path_params.get("exception_id")
            workflow_id = request.path_params.get("workflow_id")
            if service_key:
                service_id = db.scalar(select(Service.id).where(Service.service_key == service_key))
            elif finding_id:
                service_id = db.scalar(select(Finding.service_id).where(Finding.id == int(finding_id)))
            elif exception_id:
                from .models import ExceptionRecord
                service_id = db.scalar(select(Finding.service_id).join(ExceptionRecord).where(ExceptionRecord.id == int(exception_id)))
            elif workflow_id:
                from .models import WorkflowRequest
                service_id = db.scalar(select(WorkflowRequest.service_id).where(WorkflowRequest.id == int(workflow_id)))
        if not auth.has(permission, service_id):
            raise HTTPException(403, detail="Permission denied")
        return auth
    return dependency


def require_csrf(
    csrf_token: str = Form(),
    auth: AuthContext = Depends(require_user),
) -> AuthContext:
    if not hmac.compare_digest(csrf_token, auth.csrf_token):
        raise HTTPException(403, detail="Invalid CSRF token")
    return auth


def record_audit(db: Session, auth: AuthContext | None, action: str, target_type: str, target_id=None, **detail):
    if auth:
        detail.setdefault("actor_username", auth.user.username)
        detail.setdefault("actor_display_name", auth.user.display_name)
    db.add(AuditEvent(
        actor_user_id=auth.user.id if auth else None,
        action=action, target_type=target_type,
        target_id=str(target_id) if target_id is not None else None, detail=detail,
    ))
