"""Sign only a complete, freshly acquired main-branch CATS candidate."""
import base64
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
PIN = Path(__file__).with_name('intelligence-release.pem')
PACKAGE = ROOT / 'portal/app/embedded_intelligence_data'
SOURCES = frozenset('ubuntu-vex cisa-kev alpine-secdb ghsa-reviewed redhat-vex suse-vex '
                    'suse-advisories first-epss nvd-modified cisa-vulnrichment osv-go osv-pypi osv-rust'.split())


def check_candidate(manifest, lock_bytes, sequence, now):
    started = datetime.fromtimestamp(sequence / 1000, timezone.utc)
    if not now - timedelta(hours=5) <= started <= now or manifest['sequence'] != sequence:
        raise ValueError('Invalid release sequence or start time')
    if manifest['schema'] != 'cats-embedded-intelligence/v1' or not manifest['payload_bytes']:
        raise ValueError('Invalid intelligence package')
    if hashlib.sha256(lock_bytes).hexdigest() != manifest['acquisition_lock_sha256']:
        raise ValueError('Acquisition lock digest mismatch')
    lock = json.loads(lock_bytes)
    if lock['schema'] != 'cats-acquisition-lock/v1' or manifest['built_at'] != lock['built_at']:
        raise ValueError('Acquisition lock metadata mismatch')
    inputs = lock['inputs']
    built = datetime.fromisoformat(lock['built_at'])
    if not started <= built <= now:
        raise ValueError('Candidate was built outside this run')
    sources = manifest['sources']
    if len(sources) != len(SOURCES) or {s['id'] for s in sources} != SOURCES:
        raise ValueError('Missing or duplicate intelligence source')
    for item in sources:
        # Derived SUSE advisories are informational and must stay non-authoritative.
        if sum(item['counts'].values()) <= 0 or item['trusted'] is not (item['id'] != 'suse-advisories'):
            raise ValueError('Empty source or unexpected trust setting: ' + item['id'])
    for item in [*sources, *inputs.values()]:
        if not started <= datetime.fromisoformat(item['acquired_at']) <= built:
            raise ValueError('Input was not refreshed during this build')
    if any(item['tls_verified'] is not True or not item['url'].startswith('https://') or item['bytes'] <= 0
           for item in inputs.values()):
        raise ValueError('Invalid input provenance')
    # A new retrieval timestamp alone must not make an old vendor archive current.
    redhat = re.search(r'/csaf_vex_(\d{4}-\d{2}-\d{2})\.tar\.zst$', inputs['redhat-vex.tar.zst']['url'])
    if not redhat:
        raise ValueError('Invalid Red Hat VEX release date')
    vendors = {
        'Ubuntu': parsedate_to_datetime(inputs['ubuntu-vex.tar.xz']['last_modified']),
        'SUSE': parsedate_to_datetime(inputs['suse-vex-changes.csv']['last_modified']),
        'Red Hat': datetime.fromisoformat(redhat[1]).replace(tzinfo=timezone.utc),
    }
    for vendor, published in vendors.items():
        if not now - timedelta(days=14) <= published <= now + timedelta(minutes=5):
            raise ValueError('Outdated or future VEX publication: ' + vendor)
    return vendors


def signing_key(secret, pin):
    if not secret:
        raise ValueError('Missing release key. Check the workflow_call secret and intelligence-release environment.')
    key = serialization.load_pem_private_key(secret, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Expected Ed25519 signing key')
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if public != pin:
        raise ValueError('Release signing key does not match reviewed public pin')
    return key


def sign(raw, secret, pin):
    key = signing_key(secret, pin)
    signature = key.sign(raw)
    serialization.load_pem_public_key(pin).verify(signature, raw)
    return base64.b64encode(signature)


def main():
    secret = os.environ.pop('CATS_INTELLIGENCE_SIGNING_KEY', '').strip().encode()
    if sys.argv[1:] == ['--check-key']:
        signing_key(secret, PIN.read_bytes())
        print('Release key matches the reviewed pin.')
        return
    if sys.argv[1:]:
        raise ValueError('Unknown arguments')
    stage = Path(os.environ['RUNNER_TEMP']) / 'cats-current'
    raw = (stage / 'manifest.json').read_bytes()
    manifest = json.loads(raw)
    lock = (stage / 'acquisition-lock.json').read_bytes()
    vendors = check_candidate(manifest, lock, int(os.environ['CATS_SEQUENCE']), datetime.now(timezone.utc))
    if manifest['sequence'] <= json.loads((PACKAGE / 'manifest.json').read_bytes())['sequence']:
        raise ValueError('Release must supersede the repository snapshot')
    pin = PIN.read_bytes()
    (stage / 'manifest.sig').write_bytes(sign(raw, secret, pin))
    (stage / 'release-key.pem').write_bytes(pin)
    # Replace the entire checkout copy, including all old shards, in the disposable CI job.
    PACKAGE.rename(PACKAGE.with_name('.intelligence-baseline'))
    shutil.move(stage, PACKAGE)
    shutil.rmtree(PACKAGE.with_name('.intelligence-baseline'))
    report = [
        '## Embedded intelligence', '',
        'Signed manifest SHA-256 ' + hashlib.sha256(raw).hexdigest(),
        'Built ' + manifest['built_at'] + ' • sequence ' + str(manifest['sequence']),
        'Inputs fetched over HTTPS ' + str(len(json.loads(lock)['inputs'])), '',
        *[f'- {k} VEX publication {v.isoformat()}' for k, v in vendors.items()], '',
        '| Source | Acquired UTC | Records |', '|---|---|---:|',
        *[f"| {s['id']} | {s['acquired_at']} | {sum(s['counts'].values())} |" for s in manifest['sources']],
    ]
    print('\n'.join(report))
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
        print('\n'.join(report), file=summary)


if __name__ == '__main__':
    main()
