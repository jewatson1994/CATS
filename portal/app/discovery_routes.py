"""Group-scoped Discovery: source review and confirmation precede scan admission."""
import hashlib
import errno
from functools import wraps
import hmac
import json
import os
from pathlib import Path
import re
import threading
import uuid
import yaml
from starlette.datastructures import UploadFile
from starlette.concurrency import run_in_threadpool
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import case, select, update
from .auth import AuthContext, require_user, record_audit
from .database import get_db
from .models import Service, Group, ServiceGroup, PortalSetting, utcnow
from . import discovery_gitlab as gitlab
from .durable_jobs import DurableJob, submit
from .discovery_models import DiscoveryInventory, DiscoveryConfirmation, DiscoveryScan
from .discovery_engine import inventory_helm_assessments
from .discovery_worker import upload_root
from .helm_assessment_values import MAX_VALUES_BYTES, MAX_VALUES_FILES, PRIVATE_INPUT, save_job_values, submitted_values
from .discovery_sources import encrypted_writer, storage_key, SourceStorageError

router = APIRouter(prefix='/api/discovery', tags=['Discovery'])
_GITLAB_REQUEST_SLOTS = threading.BoundedSemaphore(4)


def upload_resource_diagnostics(endpoint):
    """Report exhausted upload storage/memory without exposing local paths."""
    @wraps(endpoint)
    async def wrapped(*args, **kwargs):
        try:
            return await endpoint(*args, **kwargs)
        except MemoryError:
            raise HTTPException(503, 'Discovery upload exhausted available memory; increase upload service memory and retry.') from None
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, getattr(errno, 'EDQUOT', -1)):
                raise HTTPException(507, 'Discovery upload storage is full or its quota is exhausted; free storage and retry.') from None
            if exc.errno == errno.ENOMEM:
                raise HTTPException(503, 'Discovery upload exhausted available memory; increase upload service memory and retry.') from None
            raise
    return wrapped

def permitted_group(auth, group_id):
    return any(a.service_id is None and a.group_id in (None, group_id) and
        ('service.edit' in (a.role.permissions or []) or 'config.manage' in (a.role.permissions or []))
        for a in auth.effective_assignments)

def group_scope(db, auth, group_id):
    if not isinstance(group_id, int) or not permitted_group(auth, group_id) or not db.get(Group, group_id):
        raise HTTPException(403, 'Deployment management permission required for this owning group')

def get_job(db, auth, job_id, lock=False, *, read_claimed=False):
    query = select(DurableJob).where(DurableJob.id == job_id, DurableJob.kind == 'discovery')
    if lock: query = query.with_for_update()
    job = db.scalar(query)
    if job and job.payload.get('topic_revision_id') is not None:
        from .topic_intake_models import TopicProject, TopicRevision
        target = db.scalar(select(TopicProject.service_id).join(TopicRevision, TopicRevision.project_id == TopicProject.id)
                           .where(TopicRevision.discovery_job_id == job.id, TopicProject.claimed_at.is_not(None)))
        if read_claimed and target is not None and auth.has('service.view', target):
            return job
        raise HTTPException(404, 'Discovery not found')
    if not job or not permitted_group(auth, job.payload.get('group_id')):
        raise HTTPException(404, 'Discovery not found')
    return job

def job_view(job):
    view = {key: getattr(job, key) for key in ('id', 'status', 'stage', 'progress', 'result', 'error', 'created_at', 'completed_at', 'cancel_requested')}
    view.update(group_id=job.payload['group_id'], filename=job.payload.get('filename'))
    view.update(workspace_id=job.payload.get('workspace_id', job.id),
                previous_job_id=job.payload.get('previous_job_id'),
                last_inventory_job_id=job.payload.get('last_inventory_job_id'),
                options=job.payload.get('options', {}))
    if job.payload.get('helm_values_configured'):
        view['helm_values_configured'] = True
    if 'gitlab_source' in job.payload:
        view['gitlab_source'] = job.payload['gitlab_source']
    return view

def csrf(auth, supplied):
    if not isinstance(supplied, str) or not hmac.compare_digest(supplied, auth.csrf_token):
        raise HTTPException(403, 'Invalid CSRF token')

def gitlab_trust(db):
    configured_ca = db.scalar(select(PortalSetting.value).where(
        PortalSetting.group_id.is_(None), PortalSetting.key == 'trusted_ca_certificates'))
    try:
        trusted = json.loads(configured_ca or '[]')
        if not isinstance(trusted, list) or not all(isinstance(row, dict) for row in trusted):
            raise ValueError()
    except (TypeError, ValueError):
        raise HTTPException(503, 'The configured trusted CA certificates could not be read') from None
    # Release the database connection while waiting for GitLab.
    db.rollback()
    return trusted

async def gitlab_request(operation, *args, **kwargs):
    if not _GITLAB_REQUEST_SLOTS.acquire(blocking=False):
        raise HTTPException(503, 'GitLab requests are busy. Try again shortly.', headers={'Retry-After': '5'})
    try:
        return await run_in_threadpool(operation, *args, **kwargs)
    except gitlab.GitLabSourceError as exc:
        raise HTTPException(exc.status_code, str(exc)) from None
    finally:
        _GITLAB_REQUEST_SLOTS.release()

async def body(request, auth, max_bytes=65536):
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > max_bytes: raise HTTPException(413, 'Request too large')
    try:
        data = json.loads(raw)
        if not isinstance(data, dict): raise ValueError()
    except (ValueError, UnicodeError): raise HTTPException(422, 'Expected JSON object') from None
    csrf(auth, data.get('csrf_token', request.headers.get('X-CSRF-Token', '')))
    return data

def options(value):
    if not isinstance(value, dict) or len(json.dumps(value)) > 32768:
        raise HTTPException(422, 'Invalid discovery configuration')
    allowed = {'environment', 'values_files', 'profiles', 'compose_files', 'chart_map', 'source_map', 'reference_kind', 'reference_version', 'component_values', 'component_overrides'}
    if set(value) - allowed: raise HTTPException(422, 'Unsupported discovery option')
    for key in ('values_files', 'profiles', 'compose_files'):
        if key in value and (not isinstance(value[key], list) or len(value[key]) > 100 or any(not isinstance(v, str) or len(v)>512 for v in value[key])):
            raise HTTPException(422, 'Invalid configuration selection')
    if 'component_values' in value and (not isinstance(value['component_values'], dict) or len(value['component_values']) > 100 or any(not isinstance(k, str) or not k or len(k) > 128 or not isinstance(v, list) or len(v) > 100 or any(not isinstance(item, str) or len(item) > 512 for item in v) for k, v in value['component_values'].items())):
        raise HTTPException(422, 'Invalid component values selection')
    overrides = value.get('component_overrides', {})
    if not isinstance(overrides, dict) or len(overrides) > 100:
        raise HTTPException(422, 'Invalid component overrides')
    for component_id, text in overrides.items():
        if not isinstance(component_id, str) or not component_id or len(component_id) > 128 or not isinstance(text, str) or len(text) > 16384:
            raise HTTPException(422, 'Invalid component overrides')
        if not text.strip():
            continue
        try:
            # Reject references before construction so aliases cannot amplify input.
            if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
                raise ValueError()
            parsed = yaml.safe_load(text)
            if not isinstance(parsed, dict) or any(key in parsed for key in ('apiVersion', 'kind')):
                raise ValueError()
            remaining = 2048
            def validate(item, depth=0):
                nonlocal remaining
                remaining -= 1
                if remaining < 0 or depth > 24:
                    raise ValueError()
                if isinstance(item, dict):
                    if any(not isinstance(key, str) for key in item):
                        raise ValueError()
                    for child in item.values(): validate(child, depth + 1)
                elif isinstance(item, list):
                    for child in item: validate(child, depth + 1)
                elif item is not None and not isinstance(item, (str, bool, int, float)):
                    raise ValueError()
            validate(parsed)
            json.dumps(parsed, allow_nan=False)
        except (ValueError, TypeError, RecursionError, yaml.YAMLError):
            raise HTTPException(422, 'Component overrides must be one ordinary YAML values mapping without aliases or Kubernetes resources') from None
    if 'environment' in value and (not isinstance(value['environment'], str) or len(value['environment']) > 128):
        raise HTTPException(422, 'Invalid environment selection')
    if 'source_map' in value and (not isinstance(value['source_map'], dict) or len(value['source_map']) > 100 or any(not isinstance(k, str) or not isinstance(v, str) or len(k) > 512 or len(v) > 512 for k,v in value['source_map'].items())):
        raise HTTPException(422, 'Invalid local source mapping')
    if 'chart_map' in value and (not isinstance(value['chart_map'], dict) or len(value['chart_map']) > 100 or any(not isinstance(k, str) or not isinstance(v, str) or len(k) > 512 or len(v) > 512 for k,v in value['chart_map'].items())):
        raise HTTPException(422, 'Invalid local chart mapping')
    if 'reference_version' in value and (not isinstance(value['reference_version'], str) or not value['reference_version'] or len(value['reference_version']) > 512):
        raise HTTPException(422, 'Provide an exact artifact version')
    if 'reference_kind' in value and value['reference_kind'] not in ('image', 'chart', 'helm'):
        raise HTTPException(422, 'Invalid artifact kind')
    # Only local non-secret files can be selected; credentials are never accepted here.
    return value


def merge_options(previous, patch):
    """Refinement changes one component without discarding other selections."""
    patch = options(patch)
    merged = {**previous, **patch}
    for key in ('component_values', 'component_overrides', 'source_map', 'chart_map'):
        if key in patch:
            merged[key] = {**previous.get(key, {}), **patch[key]}
    return options(merged)


def refinement_payload(db, old, selected):
    payload = {**old.payload, 'options': selected, 'previous_job_id': old.id,
               'workspace_id': old.payload.get('workspace_id', old.id)}
    previous = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id == old.id))
    if previous is not None and previous.inventory.get('completeness') != 'invalid':
        payload['last_inventory_job_id'] = old.id
    return payload


def acknowledge_overrides(selected, acknowledged):
    if any(text.strip() for text in selected.get('component_overrides', {}).values()) and not acknowledged:
        raise HTTPException(422, 'Confirm that component overrides contain no secrets or credentials')


def previous_inventory(db, job):
    """Recover a workspace's latest usable result without crossing source/group scope."""
    previous_id = job.payload.get('last_inventory_job_id') or job.payload.get('previous_job_id')
    visited = {job.id}
    for _ in range(20):
        if not previous_id or previous_id in visited:
            return None
        visited.add(previous_id)
        previous = db.scalar(select(DurableJob).where(DurableJob.id == previous_id,
            DurableJob.kind == 'discovery',
            DurableJob.payload['group_id'].as_integer() == job.payload['group_id'],
            DurableJob.payload['source_id'].as_string() == job.payload['source_id']))
        if previous is None:
            return None
        item = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id == previous.id,
            DiscoveryInventory.group_id == job.payload['group_id']))
        if item is not None and item.inventory.get('completeness') != 'invalid':
            return item
        previous_id = previous.payload.get('last_inventory_job_id') or previous.payload.get('previous_job_id')
    return None

def can_stage(db, auth, group_id):
    # Match Accounts' existing staging authority; discovery permission alone is insufficient.
    from .access_requests import can_manage_accounts, authorized_claim_groups
    if not can_manage_accounts(auth) and not auth.has('role.manage'):
        return False
    allowed = auth.has('user.manage') or group_id in {g.id for g in authorized_claim_groups(db, auth)}
    scan = any(a.service_id is None and a.group_id in (None, group_id)
        and a.role.name != 'Administrator' and 'scan.ingest' in (a.role.permissions or [])
        for a in auth.effective_assignments)
    return allowed and scan

def visible_groups(db, auth):
    return [g for g in db.scalars(select(Group).order_by(Group.name)) if permitted_group(auth, g.id)]


def discovery_jobs(group_ids):
    return select(DurableJob).where(DurableJob.kind == 'discovery',
        DurableJob.payload['group_id'].as_integer().in_(group_ids)
    ).order_by(DurableJob.created_at.desc(), DurableJob.id.desc())


@router.get('')
def listing(auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    groups = visible_groups(db, auth)
    ids = {g.id for g in groups}
    jobs = db.scalars(discovery_jobs(ids).limit(100))
    services = [{'id': s.id, 'service_key': s.service_key, 'name': s.name, 'group_id': g} for s,g in db.execute(select(Service, ServiceGroup.group_id).join(ServiceGroup)) if g in ids and auth.has('scan.ingest', s.id)]
    return {'jobs': [job_view(j) for j in jobs if j.payload.get('group_id') in ids], 'groups': [{'id':g.id,'name':g.name,'can_stage':can_stage(db,auth,g.id)} for g in groups], 'services': services}


@router.get('/ongoing')
def ongoing(auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    ids = {g.id for g in visible_groups(db, auth)}
    jobs = db.scalars(discovery_jobs(ids).where(DurableJob.status.in_(('queued', 'running'))))
    return {'jobs': [job_view(j) for j in jobs if j.payload.get('group_id') in ids]}

@router.post('/gitlab/refs')
async def gitlab_refs(request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    data = await body(request, auth)
    group_scope(db, auth, data.get('group_id'))
    return await gitlab_request(gitlab.list_gitlab_refs, data.get('repository_url'),
        token=data.get('git_token') or None, search=data.get('search', ''), trusted_ca_certificates=gitlab_trust(db))

@router.post('')
@upload_resource_diagnostics
async def create(request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    # Enforce an optional operator budget while multipart files spool to disk.
    from .discovery_limits import limit as discovery_limit
    maximum = discovery_limit('UPLOAD_BYTES')
    limit = maximum + 131072 + MAX_VALUES_BYTES
    receive, received = request._receive, 0
    async def bounded_receive():
        nonlocal received
        message = await receive()
        received += len(message.get('body', b''))
        if maximum and received > limit: raise HTTPException(413, 'Discovery upload exceeds size limit')
        return message
    request._receive = bounded_receive
    form = await request.form(max_files=1 + MAX_VALUES_FILES, max_fields=10, max_part_size=MAX_VALUES_BYTES)
    try:
        csrf(auth, form.get('csrf_token', request.headers.get('X-CSRF-Token', '')))
        try: group_id = int(form.get('group_id', ''))
        except (ValueError, TypeError): raise HTTPException(422, 'Choose an owning group') from None
        group_scope(db, auth, group_id)
        try: selected = options(json.loads(str(form.get('options', '{}'))))
        except (ValueError, TypeError): raise HTTPException(422, 'Invalid discovery options') from None
        acknowledge_overrides(selected, form.get('acknowledge_non_secret') == 'true')
        private_values = submitted_values(form.get('assessment_values'), form.getlist('assessment_values_files'))
        if len(form.getlist('upload')) > 1:
            raise HTTPException(422, 'Choose one Discovery source')
        upload, reference = form.get('upload'), str(form.get('reference', '')).strip()
        repository_url = form.get('repository_url', '')
        if sum(map(bool, (upload, reference, repository_url))) != 1:
            raise HTTPException(422, 'Choose one file, OCI reference, or GitLab repository URL')
        if private_values and reference and not reference.startswith('oci://'):
            raise HTTPException(422, 'Private assessment values require Helm chart input')
        source_kind = 'gitlab' if repository_url else 'upload' if upload else 'reference'
        if form.get('input_kind', source_kind) != source_kind:
            raise HTTPException(422, 'The selected source does not match the supplied input')
        if not repository_url and any(key in form for key in ('git_token', 'git_ref', 'git_ref_kind')):
            raise HTTPException(422, 'GitLab credentials and revisions require a GitLab repository URL')
        if upload and not isinstance(upload, UploadFile):
            raise HTTPException(422, 'Upload must be a file')
        if repository_url:
            if form.get('acknowledge_non_secret') != 'true':
                raise HTTPException(422, 'Confirm that the repository contents are suitable for Discovery')
            try:
                repository_url = gitlab.validate_gitlab_project(repository_url)
                git_ref = gitlab.validate_gitlab_ref(form.get('git_ref', ''))
                git_ref_kind = form.get('git_ref_kind', '')
            except gitlab.GitLabSourceError as exc:
                raise HTTPException(exc.status_code, str(exc)) from None
            trusted_ca_certificates = gitlab_trust(db)
        try:
            storage_key()
        except SourceStorageError:
            raise HTTPException(503, 'Discovery source encryption is not configured') from None
        source_id = uuid.uuid4().hex
        folder = upload_root() / source_id
        folder.mkdir(parents=True, mode=0o750)
        if os.name == 'posix':
            os.chown(folder, -1, int(os.getenv('CATS_DISCOVERY_GID', '10003')))
        filename = 'repository.zip' if repository_url else 'images.txt'
        if upload:
            filename = Path(str(upload.filename or 'source.zip').replace('\\','/')).name
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,180}', filename) or filename.casefold() == PRIVATE_INPUT: filename = 'source.zip'
        target = folder / filename
        digest, size = hashlib.sha256(), 0
        gitlab_source = None
        try:
            with encrypted_writer(target, source_id) as stream:
                if repository_url:
                    commit_sha, source_hash = await gitlab_request(gitlab.fetch_gitlab_archive,
                        repository_url, git_ref, stream, token=form.get('git_token') or None,
                        trusted_ca_certificates=trusted_ca_certificates, ref_kind=git_ref_kind)
                    gitlab_source = {'repository_url': repository_url, 'requested_ref': git_ref, 'commit_sha': commit_sha}
                    if git_ref_kind:
                        gitlab_source['ref_kind'] = git_ref_kind
                elif reference:
                    if len(reference)>1024 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@+-]*', reference) or '@' in reference.split('/')[0]:
                        raise HTTPException(422, 'Provide an image reference without credentials')
                    data = (reference+'\n').encode()
                    if reference.startswith('oci://'):
                        filename = 'chart-reference.txt'
                        selected = {**selected, 'reference_kind': 'helm'}
                    stream.write(data); digest.update(data)
                else:
                    while chunk := await upload.read(1024*1024):
                        size += len(chunk)
                        if maximum and size > maximum:
                            raise HTTPException(413, 'Discovery upload exceeds size limit')
                        stream.write(chunk); digest.update(chunk)
            if os.name == 'posix':
                os.chown(target, -1, int(os.getenv('CATS_DISCOVERY_GID', '10003')))
                target.chmod(0o640)
            if target.name != filename:
                target.rename(folder / filename)
                target = folder / filename
            payload = {'source_id': source_id, 'filename': filename, 'group_id': group_id, 'options': selected}
            if private_values:
                save_job_values(folder, source_id, private_values)
                if os.name == 'posix':
                    os.chown(folder / PRIVATE_INPUT, -1, int(os.getenv('CATS_DISCOVERY_GID', '10003')))
                    (folder / PRIVATE_INPUT).chmod(0o640)
                payload['helm_values_configured'] = True
            if gitlab_source:
                group_scope(db, auth, group_id)
                payload.update(source_hash=source_hash, gitlab_source=gitlab_source)
            else:
                payload['source_hash'] = digest.hexdigest()
            job = submit(db, kind='discovery', payload=payload, requested_by_id=auth.user.id, commit=False)
            record_audit(db, auth, 'discovery.submitted', 'discovery', job.id, group_id=group_id)
            db.commit()
            return {'job_id': job.id}
        except BaseException:
            target.unlink(missing_ok=True)
            (folder / PRIVATE_INPUT).unlink(missing_ok=True)
            folder.rmdir()
            raise
        finally:
            if upload: await upload.close()
    finally:
        await form.close()

@router.get('/{job_id}')
def detail(job_id: str, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    job = get_job(db, auth, job_id, read_claimed=True)
    item = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id == job.id))
    view = job_view(job)
    if item is not None and item.inventory.get('completeness') != 'invalid':
        view['last_inventory_job_id'] = job.id
    retained = previous_inventory(db, job) if item is None or item.inventory.get('completeness') == 'invalid' else None
    if retained is not None:
        view['last_inventory_job_id'] = retained.job_id
    return {'job':view, 'inventory':item.inventory if item else None,
            'previous_inventory': retained.inventory if retained else None,
            'previous_inventory_job_id': retained.job_id if retained else None}

@router.post('/{job_id}/cancel')
async def cancel(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    await body(request, auth)
    job = get_job(db, auth, job_id, True)
    # A queued job may have been claimed since the authorization read. Decide
    # against the current state and leave any running worker's lease intact.
    queued = DurableJob.status == 'queued'
    changed = db.execute(update(DurableJob).where(DurableJob.id == job.id,
        DurableJob.status.in_(('queued', 'running')), DurableJob.cancel_requested.is_(False),
        DurableJob.result['inventory_id'].as_string().is_(None)).values(
            cancel_requested=True, status=case((queued, 'cancelled'), else_=DurableJob.status),
            stage=case((queued, 'Cancelled'), else_=DurableJob.stage),
            completed_at=case((queued, utcnow()), else_=DurableJob.completed_at)))
    if changed.rowcount:
        record_audit(db, auth, 'discovery.cancel_requested', 'discovery', job.id, group_id=job.payload['group_id'])
    db.commit()
    db.refresh(job)
    if job.status in ('running', 'queued') and job.result.get('inventory_id'):
        raise HTTPException(409, 'Discovery has already produced its inventory and is finishing.')
    return {'job_id': job.id, 'job': job_view(job)}

@router.post('/{job_id}/retry')
async def retry(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    data = await body(request, auth)
    old = get_job(db, auth, job_id, True)
    if old.result.get('source_expired') or not (upload_root() / old.payload['source_id'] / old.payload['filename']).is_file():
        raise HTTPException(410, 'Discovery source expired. Submit the source again.')
    if old.status in ('queued','running'): raise HTTPException(409, 'Discovery is still running')
    patch = options(data.get('options', {}))
    acknowledge_overrides(patch, data.get('acknowledge_non_secret') is True)
    selected = merge_options(old.payload.get('options', {}), patch)
    payload = refinement_payload(db, old, selected)
    job = submit(db, kind='discovery', payload=payload, requested_by_id=auth.user.id, commit=False)
    record_audit(db, auth, 'discovery.refinement.submitted', 'discovery', job.id,
                 parent_job_id=old.id, workspace_id=payload['workspace_id'])
    db.commit()
    return {'job_id':job.id}

@router.post('/{job_id}/supplements')
@upload_resource_diagnostics
async def supplement(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    from .discovery_limits import limit as discovery_limit
    from .compose_ingestion import _relative, ComposeInputError
    old = get_job(db, auth, job_id, True)
    parent = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id == old.id))
    if old.status not in ('completed', 'failed', 'cancelled'):
        raise HTTPException(409, 'Discovery must finish before supplying dependencies')
    if parent is None or parent.inventory.get('completeness') == 'invalid':
        parent = previous_inventory(db, old) or parent
    if parent is None:
        raise HTTPException(409, 'An earlier discovery inventory is required before supplying dependencies')
    chain = old.payload.get('supplements', [])
    if old.result.get('source_expired') or not (upload_root() / old.payload['source_id'] / old.payload['filename']).is_file():
        raise HTTPException(410, 'Discovery source expired. Submit the source again.')
    maximum = discovery_limit('UPLOAD_BYTES')
    receive, received = request._receive, 0
    async def bounded_receive():
        nonlocal received
        message = await receive()
        received += len(message.get('body', b''))
        if maximum and received > maximum + 131072:
            raise HTTPException(413, 'Discovery upload exceeds size limit')
        return message
    request._receive = bounded_receive
    form = await request.form(max_files=1, max_fields=5, max_part_size=65536)
    try:
        csrf(auth, form.get('csrf_token', request.headers.get('X-CSRF-Token', '')))
        if form.get('acknowledge_non_secret') != 'true':
            raise HTTPException(422, 'Confirm that supplemental files contain no secrets or credentials')
        try:
            target_path = _relative(str(form.get('target_path', '.')))
            selected = merge_options(old.payload.get('options', {}), json.loads(str(form.get('options', '{}'))))
        except (ValueError, TypeError, ComposeInputError):
            raise HTTPException(422, 'Invalid supplemental path or options') from None
        upload = form.get('upload')
        if not isinstance(upload, UploadFile):
            raise HTTPException(422, 'Supply one dependency file or archive')
        filename = str(upload.filename or '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,180}', filename) or filename in ('.', '..'):
            raise HTTPException(422, 'Supply a simple filename without directories')
        try:
            storage_key()
        except SourceStorageError:
            raise HTTPException(503, 'Discovery source encryption is not configured') from None
        identity = uuid.uuid4().hex
        folder = upload_root() / identity
        folder.mkdir(parents=True, mode=0o750)
        target = folder / filename
        try:
            digest, size = hashlib.sha256(), 0
            with encrypted_writer(target, identity) as stream:
                while chunk := await upload.read(1024*1024):
                    size += len(chunk)
                    if maximum and size > maximum:
                        raise HTTPException(413, 'Discovery upload exceeds size limit')
                    stream.write(chunk)
                    digest.update(chunk)
            if not size:
                raise HTTPException(422, 'Supplemental upload is empty')
            if os.name == 'posix':
                gid = int(os.getenv('CATS_DISCOVERY_GID', '10003'))
                os.chown(folder, -1, gid)
                os.chown(target, -1, gid)
                target.chmod(0o640)
            record = dict(source_id=identity, filename=filename, source_hash=digest.hexdigest(), target_path=target_path,
                          parent_job_id=parent.job_id, parent_inventory_id=parent.id, parent_content_hash=parent.content_hash)
            payload = {**refinement_payload(db, old, selected), 'supplements': [*chain, record]}
            job = submit(db, kind='discovery', payload=payload, requested_by_id=auth.user.id, commit=False)
            record_audit(db, auth, 'discovery.supplement.submitted', 'discovery', job.id, parent_job_id=old.id, parent_inventory_id=parent.id, source_hash=digest.hexdigest())
            db.commit()
            return {'job_id': job.id}
        except BaseException:
            target.unlink(missing_ok=True)
            folder.rmdir()
            raise
    finally:
        await form.close()

@router.post('/{job_id}/confirm')
async def confirm(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    data = await body(request, auth)
    job = get_job(db, auth, job_id, True)
    item = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id == job.id))
    if not item or job.status != 'completed': raise HTTPException(409, 'Discovery must finish before confirmation')
    service = db.get(Service, data.get('service_id')) if isinstance(data.get('service_id'), int) else None
    owner = db.scalar(select(ServiceGroup.group_id).where(ServiceGroup.service_id == service.id)) if service else None
    new_key = data.get('new_service_key')
    if new_key is not None:
        if data.get('service_id') is not None or not isinstance(new_key, str) or not new_key.strip() or len(new_key.strip()) > 120:
            raise HTTPException(422, 'Provide one new service key or select an existing service')
        new_key = new_key.strip()
        if not can_stage(db, auth, item.group_id):
            raise HTTPException(403, 'Service staging and scan permission required in this owning group')
        if db.scalar(select(Service.id).where(Service.service_key == new_key)):
            raise HTTPException(409, 'Service key already exists')
    elif not service or owner != item.group_id or not auth.has('scan.ingest', service.id):
        raise HTTPException(403, 'Choose a service in this owning group with scan permission')
    roots = data.get('root_ids')
    known = {r['id'] for r in item.inventory.get('roots', [])}
    if not isinstance(roots,list) or not roots or any(not isinstance(r,str) for r in roots) or not set(roots)<=known:
        raise HTTPException(422, 'Select the deployment roots that belong to this service')
    completeness = str(item.inventory.get('completeness', 'blocked')).lower()
    if completeness in ('blocked','invalid'): raise HTTPException(409, 'Blocked or invalid inventories cannot be confirmed')
    partial = completeness != 'complete'
    if partial and data.get('acknowledge_partial') is not True: raise HTTPException(422, 'Explicitly acknowledge the incomplete inventory')
    if new_key is not None:
        service = Service(service_key=new_key, name=f'Staged — {new_key}', lifecycle_status='staged',
            staging_original_name=new_key, staging_name_generated=True)
        service.groups.append(db.get(Group, item.group_id))
        db.add(service)
        db.flush()
        record_audit(db, auth, 'service.staged', 'service', service.id, discovery_inventory_id=item.id)
    confirmation = DiscoveryConfirmation(id=uuid.uuid4().hex, inventory_id=item.id, service_id=service.id,
        confirmed_by=auth.user.id, root_ids=sorted(set(roots)), acknowledge_partial=partial)
    db.add(confirmation)
    job.result = {**job.result, 'confirmed_inventory_id': confirmation.id}
    record_audit(db, auth, 'discovery.confirmed', 'service', service.id, inventory_id=item.id, confirmation_id=confirmation.id, partial=partial)
    db.commit()
    return {'inventory_id': confirmation.id, 'confirmed_inventory_id': confirmation.id}

@router.post('/{job_id}/scan')
async def scan(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    from . import main
    data = await body(request, auth)
    job = get_job(db, auth, job_id, True)
    confirmation_id = data.get('confirmation_id') or job.result.get('confirmed_inventory_id')
    confirmation = db.get(DiscoveryConfirmation, confirmation_id) if confirmation_id else None
    item = db.get(DiscoveryInventory, confirmation.inventory_id) if confirmation else None
    if not item or item.job_id != job.id: raise HTTPException(409, 'Confirm the inventory before scanning')
    service = db.get(Service, confirmation.service_id)
    owner = db.scalar(select(ServiceGroup.group_id).where(ServiceGroup.service_id == service.id)) if service else None
    if not service or owner != item.group_id or not auth.has('scan.ingest', service.id): raise HTTPException(403, 'Scan permission required in the owning group')
    existing = db.get(DiscoveryScan, confirmation.id)
    if existing: return {'job_id':existing.scan_job_id, 'url':'/scan?job_id='+existing.scan_job_id}
    # Admission persists in its own transaction. Recover the association if the
    # portal stopped after admission but before this transaction committed.
    from .scan_coordination import ScanJob
    admitted = db.scalar(select(ScanJob).where(
        ScanJob.payload['definition_context']['discovery_confirmation_id'].as_string() == confirmation.id,
        ScanJob.payload['definition_context']['distribution_id'].as_string().is_(None),
        ScanJob.service_key == service.service_key).order_by(ScanJob.created_at).limit(1))
    if admitted:
        db.add(DiscoveryScan(confirmation_id=confirmation.id, scan_job_id=admitted.id))
        db.commit()
        return {'job_id': admitted.id, 'url': '/scan?job_id=' + admitted.id}
    images = sorted({i['reference'] for i in item.inventory.get('images',[]) if i.get('root_id') in confirmation.root_ids})
    if not images: raise HTTPException(422, 'Selected roots have no resolved images to scan')
    configuration = main.get_global_configuration(db)
    scan_id = await main._prepare_public_scan('\n'.join(images), ingest_service_id=service.service_key,
        ingest_service_version='discovery-'+item.id, ingest_scope='service', owner_user_id=auth.user.id,
        trusted_ca_certificates=main.parse_json(configuration.get('trusted_ca_certificates'), []),
        definition_context={'discovery_inventory_id':item.id, 'discovery_confirmation_id':confirmation.id,
            'source_hash':item.source_hash,'content_hash':item.content_hash,'root_ids':confirmation.root_ids,
            'discovery_completeness':item.inventory.get('completeness'),
            'helm_assessments':[row for row in inventory_helm_assessments(item.inventory) if row.get('root_id') in confirmation.root_ids],
            'discovery_images':[image for image in item.inventory.get('images', []) if image.get('root_id') in confirmation.root_ids]})
    db.add(DiscoveryScan(confirmation_id=confirmation.id, scan_job_id=scan_id))
    record_audit(db, auth, 'discovery.scan.queued', 'service', service.id, inventory_id=item.id, scan_job_id=scan_id)
    db.commit()
    return {'job_id':scan_id, 'url':'/scan?job_id='+scan_id}

@router.get('/{job_id}/compare/{previous_job_id}')
def compare(job_id: str, previous_job_id: str, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    inventories = []
    for identity in (previous_job_id, job_id):
        job = get_job(db, auth, identity, read_claimed=True)
        item = db.scalar(select(DiscoveryInventory).where(DiscoveryInventory.job_id==job.id))
        if not item: raise HTTPException(409, 'Both inventories must exist')
        inventories.append({n['id']:n for n in item.inventory.get('nodes',[])})
    old,new = inventories
    return {'added': sorted(new.keys()-old.keys()), 'removed': sorted(old.keys()-new.keys()),
        'changed': sorted(k for k in new.keys() & old.keys() if new[k] != old[k])}


@router.post('/{job_id}/forget-source')
async def forget_source(job_id: str, request: Request, auth: AuthContext = Depends(require_user), db=Depends(get_db)):
    await body(request, auth)
    job = get_job(db, auth, job_id, True)
    source_id = job.payload['source_id']
    siblings = db.scalars(select(DurableJob).where(DurableJob.kind == 'discovery', DurableJob.payload['source_id'].as_string() == source_id)).all()
    if any(j.payload.get('source_id') == source_id and j.status in ('queued','running') for j in siblings):
        raise HTTPException(409, 'Source is still in use')
    from .discovery_render_cache import remove_source_cache
    try:
        remove_source_cache(source_id)
    except OSError:
        raise HTTPException(503, 'Retained render outputs could not be removed. Check cache storage access and retry.') from None
    path = upload_root() / source_id / job.payload['filename']
    if not path.is_symlink() and path.resolve().is_relative_to(upload_root().resolve()):
        path.unlink(missing_ok=True)
        (path.parent / PRIVATE_INPUT).unlink(missing_ok=True)
    from .discovery_supplements import remove_supplement_sources
    remove_supplement_sources(upload_root(), siblings)
    record_audit(db, auth, 'discovery.source.removed', 'discovery', job.id)
    db.commit()
    return {'job_id': job.id, 'source_removed': True}
