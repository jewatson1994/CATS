"""Short-lived, detached authorization for an immutable Cyber-approved release."""
from datetime import datetime, timedelta
from functools import lru_cache
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from fastapi import HTTPException
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from . import cyber_approvals as approvals, release_signing, release_validity
from .continuous_approvals import Control, blocked, record, require_authority
from .models import utcnow

WINDOW = timedelta(hours=24)


def binding(row, item):
    return dict(format='cats-continuous-authorization-v1', approval_id=row.id,
                release_key=row.release_key, snapshot_digest=row.snapshot_digest,
                version=item.version, policy_digest=approvals.digest(item.policy))


def content(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()


@lru_cache(maxsize=128)
def verified(data, signature, public, fingerprint):
    return release_signing.verify_release_content(data, signature, public, fingerprint) == fingerprint


def published(row):
    receipt = row.publication or {}
    manifest = receipt.get('manifest') or {}
    return (row.publish_status == 'published' and receipt.get('status') == 'published'
            and receipt.get('verification_status') == receipt.get('signature_status') == 'verified'
            and manifest.get('approval_id') == row.id and manifest.get('release_key') == row.release_key
            and manifest.get('snapshot_digest') == row.snapshot_digest == approvals.digest(row.snapshot)
            and receipt.get('signing_fingerprint') == row.snapshot.get('signing_fingerprint'))


def valid(row, item, clock):
    if (not item or not item.lease or blocked(item.status) or item.hold or row.revoked_at
            or row.status != 'approved' or row.publish_status != 'published'
            or 'continuous_approval' not in row.snapshot or row.id != item.approval_id):
        return False
    try:
        lease = item.lease
        payload = lease['payload']
        original, _ = release_validity.dates(row.snapshot['approval_validity'])
        start = datetime.fromisoformat(payload['issued_at'])
        end = datetime.fromisoformat(payload['expires_at'])
        fingerprint = row.snapshot['signing_fingerprint']
        return bool(fingerprint and published(row) and release_validity.utc(row.decided_at) == original
                    and original <= start <= clock < end <= start + WINDOW
                    and lease['expires_at'] == payload['expires_at']
                    and all(payload[k] == v for k, v in binding(row, item).items())
                    and verified(content(payload), lease['signature'].encode(), lease['public'].encode(), fingerprint))
    except (KeyError, ValueError, TypeError, AttributeError, OSError, RuntimeError, OverflowError,
            subprocess.SubprocessError):
        return False


def renew(db, row, item, clock):
    if row.publish_status != 'published' or blocked(item.status) or item.hold or row.revoked_at:
        return
    if not published(row):
        raise ValueError('Missing verified publication')
    limit = min([clock + WINDOW] + [datetime.fromisoformat(c['grace_until'])
                for c in item.conditions if c.get('grace_until')])
    if valid(row, item, clock):
        end = datetime.fromisoformat(item.lease['expires_at'])
        if end <= limit and (end == limit or end > clock + WINDOW / 2):
            return
    start, _ = release_validity.dates(row.snapshot.get('approval_validity'))
    if (not row.decided_at or release_validity.utc(row.decided_at) != start or start > clock
            or row.snapshot_digest != approvals.digest(row.snapshot) or limit <= clock):
        raise ValueError('Invalid decision')
    material = approvals.signing.job_material(approvals._settings(db), 'push')
    if material[0]['signing_fingerprint'] != row.snapshot['signing_fingerprint']:
        raise ValueError('Signing key changed')
    payload = dict(**binding(row, item), issued_at=clock.isoformat(), expires_at=limit.isoformat())
    with tempfile.TemporaryDirectory(prefix='cats-authorization-') as folder:
        path = Path(folder) / 'release-manifest.json'
        path.write_bytes(content(payload))
        result = release_signing.sign_release_manifest(path, path.parent, material)
        if result.get('signature_status') != 'verified':
            raise ValueError('Unable to verify authorization')
        item.lease = dict(payload=payload, expires_at=payload['expires_at'],
                          signature=path.with_name(release_signing.SIGNATURE_FILENAME).read_text(),
                          public=path.with_name(release_signing.PUBLIC_KEY_FILENAME).read_text())
    record(db, item, 'renewed', 'Signed through ' + payload['expires_at'], now=clock)


def download(db, row, path):
    now = utcnow()
    try:
        require_authority(db, row, now)
    except ValueError:
        db.commit()
        raise HTTPException(409, 'Continuous approval is unavailable') from None
    item = db.get(Control, row.id)
    if not valid(row, item, now) or any(
            c.get('grace_until') and datetime.fromisoformat(c['grace_until']) < datetime.fromisoformat(item.lease['expires_at'])
            for c in item.conditions):
        db.commit()
        raise HTTPException(409, 'A current signed authorization is required. Check worker and signing status.')
    lease = item.lease
    db.commit()
    with tempfile.NamedTemporaryFile(delete=False, suffix='.zip') as out:
        target = Path(out.name)
    try:
        shutil.copyfile(path, target)
        with zipfile.ZipFile(target, 'a') as archive:
            archive.writestr('continuous-authorization.json', content(lease['payload']))
            archive.writestr('continuous-authorization.sig', lease['signature'])
        if utcnow() >= datetime.fromisoformat(lease['expires_at']):
            raise HTTPException(409, 'Authorization expired during export')
        return FileResponse(target, filename='offline-bundle.zip', media_type='application/zip',
                            background=BackgroundTask(target.unlink, missing_ok=True))
    except BaseException:
        target.unlink(missing_ok=True)
        raise
