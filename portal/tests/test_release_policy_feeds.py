"""Exercise the policy file handoff across isolated release signing."""
from datetime import datetime, timedelta, timezone
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('feeds', ROOT / 'scripts/stage-policy-feeds.py')
feeds = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(feeds)
NOW = datetime(2026, 12, 19, 9, tzinfo=timezone.utc)


def prepare(tmp_path, *, kev_age=timedelta(days=1), epss_age=timedelta(hours=16), plain=False):
    cache, candidate, output = (tmp_path / name for name in ('cache', 'candidate', 'policy'))
    cache.mkdir()
    candidate.mkdir()
    kev = dict(dateReleased=(NOW - kev_age).isoformat(), vulnerabilities=[dict(cveID='CVE-2026-1234')])
    (cache / 'kev.json').write_bytes(json.dumps(kev).encode())
    date = (NOW - epss_age).isoformat().replace('+00:00', 'Z')
    csv = f'#model_version:v1,score_date:{date}\ncve,epss,percentile\nCVE-2026-1234,0.1,0.9\n'.encode()
    (cache / 'epss.csv.gz').write_bytes(csv if plain else gzip.compress(csv))

    inputs, sources = {}, []
    for key, name, source_id in [('kev', 'kev.json', 'cisa-kev'), ('epss', 'epss.csv.gz', 'first-epss')]:
        data = (cache / name).read_bytes()
        inputs[name] = dict(url=feeds.DEFAULT_SOURCES[key], tls_verified=True, acquired_at=NOW.isoformat(),
                            bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        sources.append(dict(id=source_id, provenance=inputs[name], trusted=True, counts={'records': 1}))
    sources[1].update(score_date=date, model_version='v1')
    lock = json.dumps(dict(inputs=inputs)).encode()
    (candidate / 'acquisition-lock.json').write_bytes(lock)
    manifest = dict(acquisition_lock_sha256=hashlib.sha256(lock).hexdigest(), sources=sources)
    (candidate / 'manifest.json').write_bytes(json.dumps(manifest).encode())
    return candidate, output, cache


def test_preserves_publisher_bytes_and_verifies_after_signing(tmp_path, monkeypatch):
    candidate, output, cache = prepare(tmp_path, kev_age=timedelta(days=14), epss_age=timedelta(hours=72))
    output.mkdir()
    (output / 'kev.json').write_bytes(b'old')
    feeds.stage_feeds(candidate, output, cache, NOW)
    assert (output / 'kev.json').read_bytes() == (cache / 'kev.json').read_bytes()
    assert (output / 'epss.csv').read_bytes() == (cache / 'epss.csv.gz').read_bytes()
    cache.rename(tmp_path / 'removed-cache')

    key = Ed25519PrivateKey.generate()
    pin = tmp_path / 'test.pem'
    pin.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(feeds, 'PIN', pin)
    manifest = candidate / 'manifest.json'
    (candidate / 'manifest.sig').write_bytes(base64.b64encode(key.sign(manifest.read_bytes())))
    feeds.stage_feeds(candidate, output, None, NOW)
    (output / 'epss.csv').write_bytes(b'old')
    with pytest.raises(ValueError, match='epss acquisition digest'):
        feeds.stage_feeds(candidate, output, None, NOW)
    assert (output / 'epss.csv').read_bytes() == b'old'
    manifest.write_bytes(manifest.read_bytes() + b' ')
    with pytest.raises(InvalidSignature):
        feeds.stage_feeds(candidate, output, None, NOW)


@pytest.mark.parametrize('options,reason', [
    ({'kev_age': timedelta(days=14, seconds=1)}, 'future kev'),
    ({'epss_age': timedelta(hours=72, seconds=1)}, 'future epss'),
    ({'kev_age': timedelta(seconds=-1)}, 'future kev'),
    ({'epss_age': timedelta(seconds=-1)}, 'future epss'),
    ({'plain': True}, 'Expected gzip'),
])
def test_rejects_invalid_publications_despite_fresh_download(tmp_path, options, reason):
    candidate, output, cache = prepare(tmp_path, **options)
    with pytest.raises(ValueError, match=reason):
        feeds.stage_feeds(candidate, output, cache, NOW)
    assert not output.exists()


@pytest.mark.parametrize('fault', ['missing', 'tampered', 'lock', 'provenance', 'count'])
def test_rejects_inconsistent_inputs_without_falling_back_or_partially_staging(tmp_path, fault):
    candidate, output, cache = prepare(tmp_path)
    output.mkdir()
    (output / 'kev.json').write_bytes(b'old')
    (output / 'epss.csv').write_bytes(b'old')
    if fault == 'missing':
        (cache / 'epss.csv.gz').unlink()
    elif fault == 'tampered':
        data = (cache / 'epss.csv.gz').read_bytes()
        (cache / 'epss.csv.gz').write_bytes(data[:-1] + b'!')
    elif fault == 'lock':
        with (candidate / 'acquisition-lock.json').open('ab') as stream:
            stream.write(b' ')
    else:
        path = candidate / 'manifest.json'
        manifest = json.loads(path.read_bytes())
        source = manifest['sources'][1]
        if fault == 'count':
            source['counts']['records'] = 2
        else:
            source['provenance']['tls_verified'] = False
        path.write_bytes(json.dumps(manifest).encode())
    with pytest.raises(FileNotFoundError if fault == 'missing' else ValueError):
        feeds.stage_feeds(candidate, output, cache, NOW)
    assert {p.name: p.read_bytes() for p in output.iterdir()} == {'kev.json': b'old', 'epss.csv': b'old'}
