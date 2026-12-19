"""CATS read-only distribution endpoint. Every object requires live authorization."""
import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from sqlalchemy import or_, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import object_session
from starlette.background import BackgroundTask

from . import main as _portal  # Existing additive schema/bootstrap and policy engine.
from .auth import record_audit
from .database import SessionLocal
from .models import Service
from .oci_models import (OCIManifest, OCIObjectLink, OCIPrincipal, OCIProjectObjectLink,
                         OCIRepository, OCIUpstream, parse_service_repository, project_repository, service_repository)
from .oci_authorization import authorize, project_tag_allowed
from .oci_transport import ContentCache, DIGEST, RegistryClient, RegistryError
from .release_validity import utc
from .release_revisions import (resolve_distribution_tag as _full_distribution_tag,
                                resolve_distribution_location as _full_distribution_location)
from .secrets import decrypt_secret
from .trusted_ca import configured_certificates
from .oci_signatures import legacy_subject, discover_legacy_signature, verify_legacy_signature
from .oci_signatures import verify_legacy_attestation
from .oci_attestations import ATTESTATION_TYPE, legacy_attestation_subject
from . import oci_attestation_inventory
from .diagnostics import build_diagnostic, enqueue_diagnostic, request_correlation, correlation, sanitize

app = FastAPI(title='CATS OCI distribution', docs_url=None, redoc_url=None, openapi_url=None)
from .oci_evidence import router as evidence_router
app.include_router(evidence_router)
V2 = {'Docker-Distribution-Api-Version': 'registry/2.0', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store'}
MANIFEST_TYPES = {'application/vnd.oci.image.manifest.v1+json', 'application/vnd.oci.image.index.v1+json',
                  'application/vnd.docker.distribution.manifest.v2+json', 'application/vnd.docker.distribution.manifest.list.v2+json'}


class Denied(Exception):
    def __init__(self, reason, status=403, code='DENIED', decision=None, context=None):
        super().__init__(reason)
        self.reason, self.status, self.code = reason, status, code
        self.decision = asdict(decision) if is_dataclass(decision) else None
        self.context = context or {}


def pull_context(mapping, digest=None):
    return {'matched_repository_id': mapping.id, 'matched_service_id': mapping.service_id,
            'matched_repository': mapping.public_repository, 'resolved_digest': digest,
            'upstream_repository': mapping.upstream_repository}


def pull_diagnostic(request, exc, status, code):
    repository = request.path_params.get('repository')
    reference = request.path_params.get('reference') or request.path_params.get('digest')
    try:
        service_id, _ = parse_service_repository(repository)
    except (ValueError, TypeError, AttributeError):
        service_id = None
    decision = getattr(exc, 'decision', None)
    context = {**getattr(request.state, 'pull_context', {}), **getattr(exc, 'context', {}),
               'requested_repository': repository, 'parsed_service_id': service_id,
               'requested_reference': reference,
               'requested_tag': reference if reference and not DIGEST.fullmatch(reference) else None,
               'requested_digest': reference if reference and DIGEST.fullmatch(reference) else None,
               'authentication': getattr(request.state, 'authentication', 'anonymous'),
               'principal_id': getattr(request.state, 'principal_id', None),
               'decision': decision, 'distribution_error_code': code}
    if decision:
        policy = decision.get('effective_policy') or {}
        context['enforcement_mode'] = ((policy.get('group_pull_policy') or {}).get('mode')
                                       or policy.get('mode') or context.get('enforcement_mode'))
        context['specific_reason'] = decision.get('reason')
    requested_image = (repository + ('@' if DIGEST.fullmatch(reference) else ':') + reference
                       if repository and reference else repository)
    context['requested_image'] = requested_image
    event = build_diagnostic(exc, component='oci_proxy', operation='pull', status=status,
        correlation_id=request_correlation(request),
        resource={'repository': repository, 'reference': reference, 'service_id': service_id},
        context=context)
    if decision and status == 403:
        reason = str(decision.get('reason') or exc)
        event.update(code='CAT-OCI-POLICY-001', category='policy',
                     summary='The requested image failed the effective OCI pull policy.',
                     cause=sanitize(reason), retryable=False)
        if 'signature' in reason or 'verified_release' in reason:
            resolution = 'Verify publisher trust, artifact signatures and complete release replication for this digest, then retry.'
        elif any(term in reason for term in ('approval', 'approved', 'active_revision', 'distribution_location')):
            resolution = 'Verify the active approved release and its signed repository/tag/digest binding; publish or synchronize the correct release, then retry.'
        elif any(term in reason for term in ('scan', 'evidence', 'evaluation')):
            resolution = 'Inspect the retained assessment for this exact digest; complete or refresh the required scan and evidence, then retry.'
        elif any(term in reason for term in ('compliance', 'compliant', 'severity', 'finding')):
            resolution = 'Inspect the reported assessment and owning group pull policy; resolve blocking findings or obtain an authorized policy decision, then retry.'
        elif 'policy' in reason:
            resolution = 'Have the owning group administrator repair the invalid repository or group pull policy, then retry.'
        else:
            resolution = 'Inspect the recorded service, mapping and authorization decision; restore the required active service and repository access, then retry.'
        event['resolution'] = [resolution]
    enqueue_diagnostic(event)
    return event


def diagnostic_response(request, exc, status, code, message, headers=None):
    event = pull_diagnostic(request, exc, status, code)
    # Registry credentials grant pulls, never access to policy or assessment data.
    detail = {'error_id': event['error_id'], 'correlation_id': event['correlation_id'],
              'resolution': ['Ask a CATS administrator to inspect this error reference in Diagnostics.']}
    return JSONResponse({'errors': [{'code': code, 'message': message, 'detail': detail}]},
        status_code=status, headers={**V2, **(headers or {}),
        'X-Correlation-ID': event['correlation_id'], 'X-Error-ID': event['error_id']})


@app.middleware('http')
async def correlate_pull(request, call_next):
    correlation_id = request_correlation(request)
    token = correlation.set(correlation_id)
    try:
        try:
            response = await call_next(request)
        except Exception as exc:
            response = diagnostic_response(request, exc, 500, 'UNKNOWN', 'Registry request failed')
    finally:
        correlation.reset(token)
    response.headers['X-Correlation-ID'] = correlation_id
    return response


@app.exception_handler(Denied)
def denied(request, exc):
    repository = request.path_params.get('repository')
    try:
        service_id, _ = parse_service_repository(repository)
    except ValueError:
        service_id = None
    try:
        with SessionLocal() as db:
            # The failed transfer rolled back its session, including any manual hold.
            # Re-evaluate under the control lock in this independent audit transaction.
            decision = exc.decision or {}
            if decision.get('reason') == 'continuous_approval_blocked' and decision.get('approval_id'):
                from .continuous_approvals import permitted
                from .cyber_approvals import CyberApproval
                row = db.get(CyberApproval, decision['approval_id'])
                if row:
                    permitted(db, row)
            record_audit(db, None, 'oci.denied', 'oci_repository', getattr(request.state, 'repository_id', None),
                         principal_id=getattr(request.state, 'principal_id', None), reason=exc.reason,
                         authentication=getattr(request.state, 'authentication', 'machine' if 'authorization' in request.headers else 'anonymous'),
                         client_address=request.client.host if request.client else None,
                         request_repository=repository[:255] if repository else None, service_id=service_id,
                         decision=exc.decision)
            db.commit()
    except SQLAlchemyError as audit_error:
        # Unavailable audit storage never converts a denial to permission.
        enqueue_diagnostic(build_diagnostic(audit_error, component='oci_proxy', operation='audit_denial',
            status=503, correlation_id=request_correlation(request), resource={'repository': repository}))
    headers = dict(V2)
    if exc.status == 401:
        headers['WWW-Authenticate'] = 'Basic realm="CATS OCI"'
    message = 'Machine authentication required' if exc.status == 401 else 'Registry request denied'
    return diagnostic_response(request, exc, exc.status, exc.code, message, headers)


@app.exception_handler(RegistryError)
async def upstream_error(request, exc):
    status = exc.status if exc.status in (400, 404, 413, 429) else 502
    return diagnostic_response(request, exc, status,
        'MANIFEST_UNKNOWN' if status == 404 else 'UNKNOWN', 'Upstream registry request failed')


@app.exception_handler(SQLAlchemyError)
async def unavailable(request, exc):
    return diagnostic_response(request, exc, 503, 'UNAVAILABLE', 'Authorization storage unavailable')


def principal(db, request, repository_id=None, *, allow_anonymous=False, service_id=None):
    """Authenticate a machine, or an explicitly public registry read.

    Non-registry consumers such as offline evidence downloads retain mandatory
    machine authentication. A supplied credential is always validated, even for
    a public service, so disabled credentials never silently become anonymous.
    """
    request.state.repository_id = repository_id
    db.info['oci_pull_request'] = request
    if repository_id is not None:
        mapping = db.get(OCIRepository, repository_id)
        if mapping is not None:
            request.state.pull_context = pull_context(mapping)
            request.state.pull_context['matched_service_id'] = service_id
    request.state.authentication = 'machine' if 'authorization' in request.headers else 'anonymous'
    if (allow_anonymous and request.method in {'GET', 'HEAD'}
            and 'authorization' not in request.headers):
        public = False
        if repository_id is None:
            # Docker's version probe cannot identify a repository. It may
            # proceed when a public service has an enabled exact or project
            # mapping. Each later object request still checks its own service.
            from .oci_models import OCIServicePullAccess
            public = db.scalar(select(OCIRepository.id)
                .join(OCIServicePullAccess, or_(OCIRepository.service_id == OCIServicePullAccess.service_id,
                                               OCIRepository.service_id.is_(None)))
                .join(OCIUpstream, OCIUpstream.id == OCIRepository.upstream_id)
                .where(OCIServicePullAccess.public.is_(True), OCIRepository.enabled.is_(True),
                       OCIRepository.suspended.is_(False), OCIUpstream.enabled.is_(True)).limit(1)) is not None
        else:
            mapping = db.get(OCIRepository, repository_id, populate_existing=True)
            if mapping is not None:
                db.refresh(mapping.upstream)
                from .oci_service_access import service_pull_is_public
                public = (type(service_id) is int and mapping.service_id in (None, service_id)
                          and mapping.enabled is True and mapping.suspended is False
                          and mapping.upstream.enabled is True and service_pull_is_public(db, service_id))
        if public:
            request.state.principal_id = None
            return None
    try:
        scheme, value = request.headers.get('authorization', '').split(' ', 1)
        if scheme.lower() != 'basic' or len(value) > 2048:
            raise ValueError()
        username, secret = base64.b64decode(value, validate=True).decode().split(':', 1)
    except (ValueError, UnicodeError):
        raise Denied('Machine authentication required', 401, 'UNAUTHORIZED') from None
    row = db.scalar(select(OCIPrincipal).where(OCIPrincipal.name == username).execution_options(populate_existing=True))
    expected = row.secret_hash if row else '0' * 64
    valid = hmac.compare_digest(expected, hashlib.sha256(secret.encode()).hexdigest())
    if not valid or not row or not row.enabled or utc(row.expires_at) <= datetime.now(timezone.utc):
        raise Denied('Machine authentication required', 401, 'UNAUTHORIZED')
    if repository_id is not None and repository_id not in row.repository_ids:
        raise Denied('Repository access denied')
    request.state.principal_id, request.state.repository_id = row.id, repository_id
    return row


def mapping_for(db, repository):
    try:
        service_id, logical_repository = parse_service_repository(repository)
    except ValueError as exc:
        raise Denied(str(exc), 400, 'NAME_INVALID') from None
    service = db.get(Service, service_id, populate_existing=True)
    if service is None:
        raise Denied('Unknown service', 404, 'NAME_UNKNOWN')
    db.expire(service, ['archive_events'])
    if _portal.service_lifecycle(service) != 'active':
        raise Denied('Service is not active')
    project = repository.partition('/')[0] + '/*'
    names = [repository, logical_repository, project]
    name = OCIRepository.public_repository
    mapping = db.scalar(select(OCIRepository).where(name.in_(names))
                        .order_by((name == repository).desc(), (name == logical_repository).desc())
                        .limit(1).execution_options(populate_existing=True))
    if mapping is None:
        raise Denied('Unknown repository', 404, 'NAME_UNKNOWN')
    db.refresh(mapping.upstream)
    if mapping.public_repository != project:
        if mapping.service_id != service_id:
            raise Denied('Repository belongs to a different service')
        try:
            if service_repository(mapping.public_repository, service_id) != repository:
                raise ValueError('Repository does not match the requested service route')
        except ValueError as exc:
            raise Denied(str(exc)) from None
        return mapping
    if mapping.service_id is not None or not mapping.enabled or mapping.suspended or not mapping.upstream.enabled:
        raise Denied('Project mapping unavailable')
    try:
        upstream_repository = project_repository(mapping.upstream_repository, mapping.public_repository, logical_repository)
    except ValueError as exc:
        raise Denied(str(exc)) from None
    return ProjectMapping(mapping, logical_repository, upstream_repository, service_id, repository)


class ProjectMapping:
    def __init__(self, project, public_repository, upstream_repository, service_id=None, request_repository=None):
        self.project = project
        self.public_repository = public_repository
        self.upstream_repository = upstream_repository
        self.service_id = service_id
        self.request_repository = request_repository

    def __getattr__(self, name):
        return getattr(self.project, name)


def service_mapping(db, mapping, digest):
    """The request's service identity is authoritative; image reuse cannot select it."""
    if mapping.service_id is None:
        raise Denied('Service ID is required for distribution')
    return mapping


class EffectiveMapping:
    """Request-local view; never mutate the configured or signed mapping."""
    def __init__(self, mapping, repository):
        self._mapping = mapping
        self.upstream_repository = repository
    def __getattr__(self, name):
        return getattr(self._mapping, name)


def pull_policy(db, mapping):
    from .oci_group_policy import policy_for_service
    policy = policy_for_service(db, mapping.service_id)
    request = db.info.get('oci_pull_request')
    if request is not None:
        request.state.pull_context.update(enforcement_mode=policy['mode'], effective_policy=policy)
    return policy


def resolve_distribution_tag(db, mapping, tag):
    if pull_policy(db, mapping)['mode'] == 'compliance':
        return None
    from .imported_services import uses_imported_evidence
    return None if uses_imported_evidence(db, mapping.service_id) else _full_distribution_tag(db, mapping, tag)


def resolve_distribution_location(db, mapping, digest):
    if pull_policy(db, mapping)['mode'] == 'compliance':
        return mapping.upstream_repository
    from .imported_services import uses_imported_evidence
    if uses_imported_evidence(db, mapping.service_id):
        from .replica_authorization import distribution_location
        return distribution_location(db, mapping, digest)
    return _full_distribution_location(db, mapping, digest)


def effective_mapping(db, mapping, digest, binding=None):
    if isinstance(mapping, ProjectMapping):
        return mapping
    try:
        repository = binding['upstream_repository'] if binding else resolve_distribution_location(db, mapping, digest)
    except ValueError as exc:
        raise Denied(str(exc)) from None
    return EffectiveMapping(mapping, repository)


def client(mapping):
    upstream = mapping.upstream
    return RegistryClient(dict(endpoint=upstream.endpoint, username=decrypt_secret(upstream.username),
        password=decrypt_secret(upstream.password), ca_pem=upstream.ca_pem,
        trusted_ca_certificates=configured_certificates(object_session(upstream)),
        token_realms=upstream.token_realms, redirect_origins=upstream.redirect_origins))


def content_cache():
    return ContentCache(os.getenv('CATS_OCI_CACHE_DIR', '/var/cache/cats-oci'),
        int(os.getenv('CATS_OCI_CACHE_MAX_BYTES', str(10 * 1024**3))),
        int(os.getenv('CATS_OCI_MAX_BLOB_BYTES', str(4 * 1024**3))))


def save_signature(db, mapping, subject, signature):
    save_unique(db, OCIManifest, dict(repository_id=mapping.id, digest=signature.digest),
                media_type=signature.media_type, content=signature.raw.decode('utf-8'))
    link_object(db, mapping, subject, signature.digest, 'signature')
    for blob in signature.blob_digests:
        link_object(db, mapping, subject, blob, 'blob')


def attestation_inventory(db, mapping, subject):
    owner = service_mapping(db, getattr(mapping, '_mapping', mapping), subject)
    decision = authorize(db, owner, subject)
    if not decision.allowed:
        raise Denied(decision.reason, decision=decision, context=pull_context(owner, subject))
    return oci_attestation_inventory.inventory(db, mapping, subject, decision)


def save_attestation(db, mapping, subject, attestation):
    save_unique(db, OCIManifest, dict(repository_id=mapping.id, digest=attestation.digest),
                media_type=attestation.media_type, content=attestation.raw.decode('utf-8'))
    link_object(db, mapping, subject, attestation.digest, 'attestation')
    for blob in attestation.blob_digests:
        link_object(db, mapping, subject, blob, 'attestation_blob')


def retained_attestation(db, mapping, transport, subject, inventory):
    if inventory is None:
        raise Denied('No attestation belongs to the currently authorized release')
    raw, media, digest, _ = manifest(db, mapping, transport, inventory['digest'])
    if (digest != inventory['digest'] or len(raw) != inventory.get('size')
            or media != inventory.get('mediaType')):
        raise RegistryError('Attestation descriptor differs from signed inventory')
    verified = verify_legacy_attestation(raw, media, digest, transport,
        mapping.upstream_repository, subject, content_cache(), inventory.get('receipts'))
    if sorted(set(verified.blob_digests)) != inventory.get('blobs'):
        raise RegistryError('Attestation blobs differ from signed inventory')
    save_attestation(db, mapping, subject, verified)
    return verified


def require(db, mapping, digest):
    owner = service_mapping(db, getattr(mapping, '_mapping', mapping), digest)
    decision = authorize(db, owner, digest)
    if not decision.allowed:
        raise Denied(decision.reason, decision=decision, context=pull_context(owner, digest))
    remember_decision(db, owner, digest, decision)
    return decision


def remember_decision(db, mapping, digest, decision):
    if getattr(decision, 'authorization_source', None):
        db.info.setdefault('oci_pull_decisions', {})[(mapping.service_id, digest)] = (mapping, decision)


def save_unique(db, model, where, **values):
    row = db.scalar(select(model).filter_by(**where))
    if row is None:
        try:
            with db.begin_nested():
                row = model(**where, **values)
                db.add(row)
                db.flush()
        except IntegrityError:
            row = db.scalar(select(model).filter_by(**where))
    return row


def manifest(db, mapping, transport, reference):
    row = None
    if DIGEST.fullmatch(reference):
        query = select(OCIManifest).filter_by(repository_id=mapping.id, digest=reference)
        if isinstance(mapping, ProjectMapping):
            # Reuse immutable bytes only after observing them in this concrete repo.
            link, scope = link_scope(mapping)
            query = query.where(select(link.root_digest).filter_by(**scope, object_digest=reference)
                                .where(link.kind.in_(('manifest', 'signature', 'attestation'))).exists())
        row = db.scalar(query)
    if row:
        raw, media, digest = row.content.encode('utf-8'), row.media_type, row.digest
        if 'sha256:' + hashlib.sha256(raw).hexdigest() != digest:
            raise RegistryError('Retained manifest integrity failure')
    else:
        raw, media, digest = transport.fetch_manifest(mapping.upstream_repository, reference)
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get('schemaVersion') != 2 or media not in MANIFEST_TYPES:
            raise ValueError()
        content = raw.decode('utf-8')
    except (ValueError, UnicodeError):
        raise RegistryError('Invalid OCI manifest') from None
    if not row:
        save_unique(db, OCIManifest, dict(repository_id=mapping.id, digest=digest), media_type=media, content=content)
    return raw, media, digest, doc


def descriptor(value):
    if not isinstance(value, dict) or not DIGEST.fullmatch(str(value.get('digest', ''))) or type(value.get('size')) is not int or value['size'] < 0:
        raise RegistryError('Invalid OCI descriptor')
    if value.get('urls'):
        raise RegistryError('Externally fetched layers are not distributable through CATS')
    return value['digest']


def link_scope(mapping):
    if isinstance(mapping, ProjectMapping):
        if not mapping.request_repository or mapping.service_id is None:
            raise Denied('Service-scoped repository is required')
        return OCIProjectObjectLink, dict(repository_id=mapping.id, repository_path=mapping.request_repository)
    return OCIObjectLink, dict(repository_id=mapping.id)


def link_object(db, mapping, root, digest, kind):
    model, scope = link_scope(mapping)
    save_unique(db, model, dict(**scope, root_digest=root, object_digest=digest, kind=kind))


def check_project_tag(db, mapping, reference, digest):
    if isinstance(mapping, ProjectMapping) and not DIGEST.fullmatch(reference):
        if not project_tag_allowed(db, mapping, reference, digest):
            raise Denied('Tag is not bound to this digest in the active release')


def graph(db, mapping, transport, reference, root=None, seen=None, depth=0):
    seen = set() if seen is None else seen
    if depth > 8 or len(seen) >= 256:
        raise RegistryError('Manifest graph limit exceeded', 413)
    raw, media, digest, doc = manifest(db, mapping, transport, reference)
    root = root or digest
    if digest in seen:
        return raw, media, digest
    seen.add(digest)
    mapping = service_mapping(db, mapping, digest)
    require(db, mapping, digest)
    check_project_tag(db, mapping, reference, digest)
    link_object(db, mapping, root, digest, 'manifest')
    if 'manifests' in doc:
        if not isinstance(doc['manifests'], list) or len(doc['manifests']) > 256:
            raise RegistryError('Invalid artifact index')
        for item in doc['manifests']:
            child = descriptor(item)
            child_raw, _, _ = graph(db, mapping, transport, child, root, seen, depth + 1)
            if len(child_raw) != item['size']:
                raise RegistryError('Manifest descriptor size mismatch')
    else:
        if not isinstance(doc.get('layers'), list) or len(doc['layers']) > 512:
            raise RegistryError('Invalid or oversized layer list')
        blobs = [doc.get('config'), *doc['layers']]
        for item in blobs:
            blob = descriptor(item)
            link_object(db, mapping, root, blob, 'blob')
    return raw, media, digest


def authorize_object(db, mapping, digest, kind):
    mapping = getattr(mapping, '_mapping', mapping)
    model, scope = link_scope(mapping)
    kinds = (kind, 'attestation_blob') if kind == 'blob' else (kind,)
    roots = db.execute(select(model.root_digest, model.kind).filter_by(**scope, object_digest=digest)
                       .where(model.kind.in_(kinds))).all()
    last_denial = None
    for root, association_kind in roots:
        try:
            owner = service_mapping(db, mapping, root)
        except Denied:
            continue
        decision = authorize(db, owner, root)
        if not decision.allowed:
            last_denial = decision
            continue
        if association_kind in ('attestation', 'attestation_blob'):
            routed = effective_mapping(db, owner, root)
            inventory = oci_attestation_inventory.inventory(db, routed, root, decision)
            if inventory is None or (digest != inventory.get('digest') if association_kind == 'attestation'
                                     else digest not in inventory.get('blobs', [])):
                continue
        # Index children must remain authorized after graph construction too.
        members = db.scalars(select(model.object_digest).filter_by(**scope, root_digest=root, kind='manifest')).all()
        decisions = [(member, authorize(db, owner, member)) for member in members]
        if all(item.allowed for _, item in decisions):
            remember_decision(db, owner, root, decision)
            for member, member_decision in decisions:
                remember_decision(db, owner, member, member_decision)
            return root
    raise Denied('Object has no currently authorized image association', decision=last_denial,
                 context=pull_context(mapping, digest))


def audit(db, machine, mapping, digest, outcome, request_repository=None, request=None):
    actor = dict(principal_id=machine.id if machine is not None else None,
                 authentication='machine' if machine is not None else 'anonymous',
                 client_address=request.client.host if request is not None and request.client else None)
    effective = []
    if request_repository is None:
        try:
            request_repository = (mapping.request_repository if isinstance(mapping, ProjectMapping)
                                  else service_repository(mapping.public_repository, mapping.service_id))
        except ValueError:
            # A concurrently changed mapping must not prevent recording its denial.
            request_repository = None
    requested_service_id = mapping.service_id
    if request_repository is not None:
        try:
            requested_service_id, _ = parse_service_repository(request_repository)
        except ValueError:
            pass
    remembered = db.info.pop('oci_pull_decisions', {})
    if outcome in {'allowed', 'referrers'}:
        from .local_cyber_overrides import lock_for_use
        for owner, previous in remembered.values():
            override_id = getattr(previous, 'override_id', None)
            if override_id is not None:
                try:
                    lock_for_use(db, override_id)
                except ValueError as exc:
                    raise Denied(str(exc)) from None
            current = authorize(db, owner, previous.artifact_digest)
            if not current.allowed:
                raise Denied(current.reason, decision=current)
            detail = dict(service_id=current.service_id, digest=current.artifact_digest,
                release_id=current.release_id, override_id=current.override_id,
                authorization_source=current.authorization_source, approval_status=current.approval_status,
                override_status=current.override_status, effective_policy=current.effective_policy,
                reason=current.reason, decision_at=current.decision_at)
            effective.append(detail)
            if current.override_id is not None:
                # A new override discovered during reauthorization also gets the
                # final row lock before its use and the response are committed.
                try:
                    lock_for_use(db, current.override_id)
                except ValueError as exc:
                    raise Denied(str(exc)) from None
                record_audit(db, None, 'local_override.used', 'local_cyber_override', current.override_id,
                    **actor, repository=mapping.public_repository,
                    request_repository=request_repository, **detail)
    record_audit(db, None, 'oci.pull', 'oci_repository', mapping.id,
                 **actor, repository=mapping.public_repository, digest=digest,
                 request_repository=request_repository, service_id=requested_service_id,
                 mapped_service_id=mapping.service_id,
                 outcome=outcome, decisions=effective)
    db.commit()


@app.api_route('/v2/', methods=['GET', 'HEAD'])
def ping(request: Request):
    with SessionLocal() as db:
        principal(db, request, allow_anonymous=True)
    return Response(headers=V2)


@app.get('/healthz')
def health():
    with SessionLocal() as db:
        db.execute(text('SELECT 1'))
    return {'status': 'ready'}


@app.api_route('/v2/{repository:path}/manifests/{reference}', methods=['GET', 'HEAD'])
def get_manifest(repository: str, reference: str, request: Request):
    with SessionLocal() as db:
        mapping = mapping_for(db, repository)
        machine = principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
        try:
            signature_root = legacy_subject(reference)
            attestation_root = legacy_attestation_subject(reference)
            binding = None
            if not isinstance(mapping, ProjectMapping) and not signature_root and not attestation_root and not DIGEST.fullmatch(reference):
                try:
                    binding = resolve_distribution_tag(db, mapping, reference)
                except ValueError as exc:
                    raise Denied(str(exc)) from None
                if binding:
                    require(db, mapping, binding['digest'])
            transport = client(mapping)
            if DIGEST.fullmatch(reference):
                for root in oci_attestation_inventory.candidate_subjects(db, mapping, reference):
                    try:
                        owner = service_mapping(db, mapping, root)
                        routed = effective_mapping(db, owner, root)
                        inventory = attestation_inventory(db, routed, root)
                        if inventory and inventory.get('digest') == reference:
                            attestation_root = root
                            break
                    except Denied:
                        continue
                try:
                    if not attestation_root:
                        signature_root = authorize_object(db, mapping, reference, 'signature')
                except Denied:
                    pass
                if not signature_root and not attestation_root:
                    mapping = service_mapping(db, mapping, reference)
            mapping = effective_mapping(db, mapping, attestation_root or signature_root or (binding['digest'] if binding else reference), binding)
            if attestation_root:
                require(db, mapping, attestation_root)
                attestation = retained_attestation(db, mapping, transport, attestation_root,
                    attestation_inventory(db, mapping, attestation_root))
                raw, media, digest = attestation.raw, attestation.media_type, attestation.digest
            elif signature_root:
                require(db, mapping, signature_root)
                raw, media, digest, _ = manifest(db, mapping, transport, reference)
                signature = verify_legacy_signature(raw, media, digest, transport, mapping.upstream_repository, signature_root, content_cache())
                save_signature(db, mapping, signature_root, signature)
            else:
                raw, media, digest = graph(db, mapping, transport, binding['digest'] if binding else reference)
                if binding and digest != binding['digest']:
                    raise Denied('Resolved artifact differs from signed tag binding')
            db.commit()
            db.expire_all()
            mapping = mapping_for(db, repository)
            principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
            if not signature_root and not attestation_root and not DIGEST.fullmatch(reference):
                if isinstance(mapping, ProjectMapping):
                    check_project_tag(db, service_mapping(db, mapping, digest), reference, digest)
                else:
                    try:
                        current_binding = resolve_distribution_tag(db, mapping, reference)
                    except ValueError as exc:
                        raise Denied(str(exc)) from None
                    if current_binding != binding:
                        raise Denied('Active release changed during retrieval; retry')
            authorize_object(db, mapping, digest, 'attestation' if attestation_root else 'signature' if signature_root else 'manifest')
            audit(db, machine, mapping, digest, 'allowed', repository, request)
        except Denied as exc:
            db.rollback()
            audit(db, machine, mapping, reference, exc.reason, repository, request)
            raise
    return Response(raw if request.method == 'GET' else b'', media_type=media,
        headers={**V2, 'Docker-Content-Digest': digest, 'ETag': '"' + digest + '"', 'Content-Length': str(len(raw))})


@app.get('/v2/{repository:path}/referrers/{digest}')
def referrers(repository: str, digest: str, request: Request):
    with SessionLocal() as db:
        mapping = mapping_for(db, repository)
        machine = principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
        require(db, mapping, digest)
        mapping = effective_mapping(db, mapping, digest)
        transport = client(mapping)
        try:
            document = transport.referrers(mapping.upstream_repository, digest)
        except RegistryError as exc:
            if exc.status not in (404, 405):
                raise
            document = {'manifests': []}
        if not isinstance(document.get('manifests'), list) or len(document['manifests']) > 256:
            raise RegistryError('Referrer count exceeds limit', 413)
        retained = []
        for item in document.get('manifests', []):
            reference = descriptor(item)
            # A registry subject pointer alone cannot authorize arbitrary blobs.
            # Only supported, payload-bound signatures are exposed as referrers.
            from .oci_signatures import SIGNATURE_TYPE
            if item.get('artifactType') != SIGNATURE_TYPE:
                continue
            raw, media, actual, doc = manifest(db, mapping, transport, reference)
            if descriptor(doc.get('subject')) != digest:
                raise RegistryError('Signature subject mismatch')
            verified = verify_legacy_signature(raw, media, actual, transport,
                mapping.upstream_repository, digest, content_cache())
            if len(raw) != item['size']:
                raise RegistryError('Referrer descriptor size mismatch')
            save_signature(db, mapping, digest, verified)
            if not request.query_params.get('artifactType') or item.get('artifactType') == request.query_params['artifactType']:
                retained.append(item)
        signature = discover_legacy_signature(transport, mapping.upstream_repository, digest, content_cache())
        if signature:
            save_signature(db, mapping, digest, signature)
            if (not request.query_params.get('artifactType') or signature.descriptor.get('artifactType') == request.query_params['artifactType']) and not any(item['digest'] == signature.digest for item in retained):
                retained.append(signature.descriptor)
        inventory = attestation_inventory(db, mapping, digest)
        if inventory:
            attestation = retained_attestation(db, mapping, transport, digest, inventory)
            if not request.query_params.get('artifactType') or request.query_params['artifactType'] == ATTESTATION_TYPE:
                retained.append(attestation.descriptor)
        db.commit()
        db.expire_all()
        mapping = mapping_for(db, repository)
        principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
        require(db, mapping, digest)
        for item in retained:
            if item.get('artifactType') == ATTESTATION_TYPE:
                authorize_object(db, mapping, item['digest'], 'attestation')
        audit(db, machine, mapping, digest, 'referrers', repository, request)
    return JSONResponse({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': retained},
                        media_type='application/vnd.oci.image.index.v1+json', headers=V2)


@app.get('/.well-known/cats/signing-keys')
def signing_keys():
    from .oci_lifecycle import public_keys
    with SessionLocal() as db:
        result = public_keys(db)
        db.commit()
        return result


def byte_range(header, size):
    if not header:
        return 0, size - 1, False
    match = re.fullmatch(r'bytes=(\d*)-(\d*)', header)
    if not match or not any(match.groups()) or size == 0:
        raise Denied('Requested range is not satisfiable', 416, 'RANGE_INVALID')
    left, right = match.groups()
    if left:
        start, end = int(left), min(int(right), size - 1) if right else size - 1
    else:
        start, end = max(0, size - int(right)), size - 1
    if start > end or start >= size:
        raise Denied('Requested range is not satisfiable', 416, 'RANGE_INVALID')
    return start, end, True


@app.api_route('/v2/{repository:path}/blobs/{digest}', methods=['GET', 'HEAD'])
def get_blob(repository: str, digest: str, request: Request):
    if not DIGEST.fullmatch(digest):
        raise Denied('Invalid digest', 400, 'DIGEST_INVALID')
    stream = None
    try:
        with SessionLocal() as db:
            mapping = mapping_for(db, repository)
            machine = principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
            root = authorize_object(db, mapping, digest, 'blob')
            mapping = effective_mapping(db, mapping, root)
            cache = content_cache()
            path = client(mapping).fetch_blob(mapping.upstream_repository, digest, cache)
            try:
                stream = path.open('rb')
            except FileNotFoundError:
                raise RegistryError('Cached object was evicted; retry request', 429) from None
            size = os.fstat(stream.fileno()).st_size
            db.commit()
            db.expire_all()
            mapping = mapping_for(db, repository)
            principal(db, request, mapping.id, allow_anonymous=True, service_id=mapping.service_id)
            authorize_object(db, mapping, digest, 'blob')
            audit(db, machine, mapping, digest, 'allowed', repository, request)
        header = request.headers.get('range') if request.method == 'GET' else None
        if request.headers.get('if-range') not in (None, '"' + digest + '"'):
            header = None
        try:
            start, end, partial = byte_range(header, size)
        except Denied as exc:
            stream.close()
            return diagnostic_response(request, exc, 416, 'RANGE_INVALID', 'Unsatisfiable range',
                                       {'Content-Range': f'bytes */{size}'})
        headers = {**V2, 'Docker-Content-Digest': digest, 'ETag': '"' + digest + '"',
                   'Accept-Ranges': 'bytes', 'Content-Length': str(end - start + 1)}
        if partial:
            headers['Content-Range'] = f'bytes {start}-{end}/{size}'
        if request.method == 'HEAD':
            stream.close()
            return Response(headers=headers, media_type='application/octet-stream')
        def chunks():
            try:
                stream.seek(start)
                remaining = end - start + 1
                while remaining:
                    part = stream.read(min(1024 * 1024, remaining))
                    if not part:
                        raise OSError('Cached object ended before the declared content length')
                    remaining -= len(part)
                    yield part
            except Exception as exc:
                pull_diagnostic(request, exc, 500, 'UNKNOWN')
                raise
            finally:
                stream.close()
        return StreamingResponse(chunks(), status_code=206 if partial else 200, headers=headers,
                                 media_type='application/octet-stream', background=BackgroundTask(stream.close))
    except BaseException:
        if stream:
            stream.close()
        raise
