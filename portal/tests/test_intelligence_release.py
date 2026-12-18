"""Exercise CI signing against temporary keys and synthetic publisher metadata."""
import base64
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('release', ROOT / '.github/scripts/sign-intelligence.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
NOW = datetime(2026, 12, 18, 9, tzinfo=timezone.utc)
SEQ = int((NOW - timedelta(hours=2)).timestamp() * 1000)


def candidate():
    acquired = (NOW - timedelta(hours=1)).isoformat()
    inputs = {name: dict(url='https://publisher.example/' + name, bytes=42,
                         tls_verified=True, acquired_at=acquired, last_modified=format_datetime(NOW))
              for name in ('ubuntu-vex.tar.xz', 'suse-vex-changes.csv', 'redhat-vex.tar.zst')}
    inputs['redhat-vex.tar.zst']['url'] = 'https://publisher.example/csaf_vex_2026-12-13.tar.zst'
    lock = dict(schema='cats-acquisition-lock/v1', inputs=inputs, built_at=NOW.isoformat())
    sources = [dict(id=name, acquired_at=acquired, counts={'records': 1}, trusted=name != 'suse-advisories')
               for name in release.SOURCES]
    return dict(schema='cats-embedded-intelligence/v1', sources=sources, sequence=SEQ, payload_bytes=42,
                built_at=lock['built_at']), lock


def check(manifest, lock):
    raw = json.dumps(lock).encode()
    manifest['acquisition_lock_sha256'] = hashlib.sha256(raw).hexdigest()
    return release.check_candidate(manifest, raw, SEQ, NOW)


def test_fresh_signed_release():
    manifest, lock = candidate()
    assert set(check(manifest, lock)) == {'Ubuntu', 'Red Hat', 'SUSE'}
    key = Ed25519PrivateKey.generate()
    secret = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    pin = key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
    raw = json.dumps(manifest).encode()
    key.public_key().verify(base64.b64decode(release.sign(raw, secret, pin)), raw)
    with pytest.raises(ValueError, match='pin'):
        release.sign(raw, secret, release.PIN.read_bytes())


def test_preflight_rejects_missing_secret_and_accepts_matching_key(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pin = tmp_path / 'release.pem'
    pin.write_bytes(key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(release, 'PIN', pin)
    monkeypatch.setattr(sys, 'argv', ['sign-intelligence.py', '--check-key'])
    monkeypatch.setenv('CATS_INTELLIGENCE_SIGNING_KEY', '')
    with pytest.raises(ValueError, match='Missing release key'):
        release.main()
    secret = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    monkeypatch.setenv('CATS_INTELLIGENCE_SIGNING_KEY', secret.decode())
    release.main()


@pytest.mark.parametrize('fault', ['sequence', 'missing', 'empty', 'trust', 'replay', 'cached', 'tls', 'ubuntu', 'suse', 'redhat'])
def test_fail_closed(fault):
    m, lock = candidate()
    item = lock['inputs']['ubuntu-vex.tar.xz']
    old = NOW - timedelta(days=60)
    if fault == 'sequence':
        m['sequence'] -= 1
    elif fault == 'missing':
        m['sources'].pop()
    elif fault == 'empty':
        m['sources'][0]['counts'].clear()
    elif fault == 'trust':
        next(src for src in m['sources'] if src['id'] == 'suse-advisories')['trusted'] = True
    elif fault == 'replay':
        m['sources'][0]['acquired_at'] = old.isoformat()
    elif fault == 'cached':
        item['acquired_at'] = old.isoformat()
    elif fault == 'tls':
        item['tls_verified'] = False
    elif fault == 'ubuntu':
        item['last_modified'] = format_datetime(old)
    elif fault == 'suse':
        lock['inputs']['suse-vex-changes.csv']['last_modified'] = format_datetime(old)
    else:
        lock['inputs']['redhat-vex.tar.zst']['url'] = 'https://publisher.example/csaf_vex_2026-10-18.tar.zst'
    with pytest.raises(ValueError):
        check(m, lock)


def test_unsigned_preparation_cannot_target_checkout(tmp_path):
    result = subprocess.run([sys.executable, str(ROOT / 'scripts/build-embedded-intelligence.py'),
                             '--prepare-only', '--refresh', '--sequence', '1', '--version', 'test',
                             '--cache', str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 2 and 'unused external output' in result.stderr
