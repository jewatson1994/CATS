#!/usr/bin/env python3
"""Stage or verify the exact publisher files used to build release intelligence."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / '.github/scripts/intelligence-release.pem'
sys.path.insert(0, str(ROOT / 'portal'))
from app.policy_data import parse_epss, parse_kev
from app.security_data import DEFAULT_SOURCES


def read_candidate(candidate, *, signed):
    raw = (candidate / 'manifest.json').read_bytes()
    if signed:
        key = serialization.load_pem_public_key(PIN.read_bytes())
        key.verify(base64.b64decode((candidate / 'manifest.sig').read_bytes(), validate=True), raw)
    manifest = json.loads(raw)
    lock = (candidate / 'acquisition-lock.json').read_bytes()
    if hashlib.sha256(lock).hexdigest() != manifest['acquisition_lock_sha256']:
        raise ValueError('Acquisition lock digest mismatch')
    return manifest, json.loads(lock)['inputs']


def check_feed(name, raw, source, entry, now):
    if (entry['tls_verified'] is not True or entry['url'] != DEFAULT_SOURCES[name]
            or entry != source['provenance'] or source['trusted'] is not True):
        raise ValueError(f'{name} publisher provenance mismatch')
    if len(raw) != entry['bytes'] or hashlib.sha256(raw).hexdigest() != entry['sha256']:
        raise ValueError(f'{name} acquisition digest mismatch')

    if name == 'kev':
        catalog = parse_kev(raw, strict=True)
        stamp = catalog.metadata.get('date_released')
        max_age = timedelta(days=14)
    else:
        # The historical /app/policy/epss.csv path contains the original gzip stream.
        if not raw.startswith(b'\x1f\x8b'):
            raise ValueError('Expected gzip EPSS file')
        catalog = parse_epss(raw, strict=True)
        stamp = catalog.metadata.get('score_date')
        max_age = timedelta(hours=72)
        if any(catalog.metadata.get(k) != source[k] for k in ('score_date', 'model_version')):
            raise ValueError('EPSS metadata mismatch')

    if catalog.records != sum(source['counts'].values()):
        raise ValueError(f'{name} record count mismatch')
    if not stamp:
        raise ValueError(f'Missing {name} publication date')
    published = datetime.fromisoformat(stamp)
    if published.tzinfo is None:
        published = published.replace(tzinfo=timezone.utc)
    acquired = datetime.fromisoformat(entry['acquired_at'])
    if not now - max_age <= published <= acquired <= now:
        raise ValueError(f'Outdated or future {name} publication or acquisition')
    print(f"{name.upper()} published {published.isoformat()}, {catalog.records} records, SHA-256 {entry['sha256']}")


def stage_feeds(candidate, output, cache, now):
    manifest, inputs = read_candidate(candidate, signed=cache is None)
    sources = {s['id']: s for s in manifest['sources']}
    files = {}
    for name, source_id, input_name, filename in (
        ('kev', 'cisa-kev', 'kev.json', 'kev.json'),
        ('epss', 'first-epss', 'epss.csv.gz', 'epss.csv'),
    ):
        path = output / filename if cache is None else cache / input_name
        raw = path.read_bytes()
        check_feed(name, raw, sources[source_id], inputs[input_name], now)
        files[filename] = raw

    if cache is not None:
        # Validate both inputs before touching the Docker context. Never reuse an old file.
        output.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=output) as staging:
            for filename, data in files.items():
                staged = Path(staging) / filename
                staged.write_bytes(data)
                staged.replace(output / filename)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--cache', type=Path, help='Stage the freshly acquired files before signing')
    mode.add_argument('--verify-only', action='store_true', help='Verify installed files against signed intelligence')
    args = parser.parse_args()
    stage_feeds(args.candidate, args.output, args.cache, datetime.now(timezone.utc))


if __name__ == '__main__':
    main()
