"""Real local Distribution registry. Set CATS_TEST_RUNTIME_REGISTRY=1 to enable."""
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path
import time
from uuid import uuid4

import pytest
import yaml

from app import release_oci
from app.runtime_candidates import RuntimeReleaseCandidate, assessment_for_review, reconcile
from app.runtime_registry_resolution import FAILURES, resolve_requests
from harbor_acceptance_stack import certificates
from test_runtime_candidates import application, runtime


def docker(*args, timeout=25):
    result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'Docker {args[0]} failed: {result.stderr.strip()}')
    return result.stdout.strip()


@contextmanager
def registry_server(*network):
    name = 'cats-runtime-registry-' + uuid4().hex
    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(TemporaryDirectory()))
        certificates(directory)
        tls = directory / 'tls'
        container = docker('create', '--pull=never', '--name', name, *network,
                           '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                           '--tmpfs', '/var/lib/registry',
                           '--env', 'REGISTRY_HTTP_TLS_CERTIFICATE=/tmp/registry.crt',
                           '--env', 'REGISTRY_HTTP_TLS_KEY=/tmp/registry.key', 'registry:2.8.3')
        cleanup.callback(docker, 'rm', '--force', '--volumes', container)
        docker('cp', str(tls / 'source.crt'), container + ':/tmp/registry.crt')
        docker('cp', str(tls / 'source.key'), container + ':/tmp/registry.key')
        docker('start', container)
        yield container, tls / 'ca.crt'


@pytest.fixture
def isolated_registry(monkeypatch):
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    with registry_server('--network', 'bridge', '--publish', '127.0.0.1::5000') as (container, ca_path):
        host = docker('port', container, '5000/tcp')
        address, port = host.split(':')
        assert address == '127.0.0.1' and int(port) > 0
        context = ssl.create_default_context(cafile=str(ca_path))
        deadline = time.monotonic() + 12
        while True:
            probe = http.client.HTTPSConnection(address, int(port), context=context, timeout=1)
            try:
                probe.request('GET', '/v2/')
                assert probe.getresponse().status == 200
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.2)
            finally:
                probe.close()
        yield host, ca_path


@pytest.mark.skipif(os.environ.get('CATS_TEST_RUNTIME_REGISTRY') != '1',
                    reason='requires a local Docker daemon with cached registry:2.8.3')
def test_service_mapped_runtime_manifest_resolution(runtime, isolated_registry):
    db, sessions, service, env, mapping = runtime
    host, ca = isolated_registry
    mapping.upstream.endpoint = 'https://' + host
    mapping.upstream.ca_pem = ca.read_text()
    repository = mapping.upstream_repository
    image = host + '/' + repository
    client = release_oci._Client(host, repository, {'SSL_CERT_FILE': str(ca)})
    config = client.upload(release_oci._json({'architecture': 'amd64', 'os': 'linux',
                           'rootfs': {'type': 'layers', 'diff_ids': []}}), 'application/vnd.oci.image.config.v1+json')
    manifest = release_oci._json({'schemaVersion': 2, 'mediaType': release_oci.MANIFEST_TYPE,
                                   'config': config, 'layers': []})
    manifest_digest = 'sha256:' + hashlib.sha256(manifest).hexdigest()
    status, headers, _ = client.request('PUT', client.api + '/manifests/smoke', body=manifest,
                                        media_type=release_oci.MANIFEST_TYPE)
    assert status == 201 and headers['Docker-Content-Digest'] == manifest_digest
    pin = image + '@' + manifest_digest

    def resolve(reference, image_id):
        app = application(image_id)
        app.components[0].update(image_ref=reference, desired_image=reference)
        before = reconcile(db, env, service, [app], 'default')
        db.commit()
        budget = [1]
        resolved_id = resolve_requests(sessions, before.id, budget)
        db.expire_all()
        return before.id, db.get(RuntimeReleaseCandidate, resolved_id), budget[0]

    tag = image + ':smoke'
    before, desired, remaining = resolve(tag, '')
    assert desired.id != before and remaining == 0
    evidence = desired.inventory['registry_resolutions'][tag]
    assert evidence['digest'] == manifest_digest and evidence['repository_id'] == mapping.id
    assert evidence['source'] == 'configured_oci_manifest'
    assert desired.inventory['images'] == [dict(kind='image', reference=pin, digest=manifest_digest,
                                               desired=True, observed=False)]
    assert desired.inventory['blockers'] and not assessment_for_review(db, desired, service)['ready']

    before, proven, remaining = resolve(pin, manifest_digest)
    assert proven.id != before and remaining == 0 and not proven.inventory['blockers']
    assert proven.inventory['images'] == [dict(kind='image', reference=pin, digest=manifest_digest,
                                              desired=True, observed=True)]
    assert proven.inventory['registry_resolutions'][pin]['digest'] == manifest_digest

    before, mismatch, remaining = resolve(pin, config['digest'])
    assert mismatch.id == before and remaining == 1
    assert mismatch.inventory['blockers'] and not mismatch.inventory['images'][0]['observed']
    assert not assessment_for_review(db, mismatch, service)['ready']

    missing_tag = image + ':missing'
    before, unknown, remaining = resolve(missing_tag, '')
    assert unknown.id == before and remaining == 0
    assert not unknown.inventory['images'] and unknown.inventory['blockers']
    review = assessment_for_review(db, unknown, service)
    assert not review['ready'] and unknown.resolution_diagnostics[missing_tag]['reason'] == 'not_found'
    assert f'{missing_tag}: {FAILURES["not_found"]}' in review['blockers']
    print(json.dumps({'endpoint': host, 'manifest': manifest_digest, 'config': config['digest'],
                      'manifest_bytes': len(manifest), 'desired_only': desired.id, 'verified_pin': proven.id,
                      'config_mismatch_blocked': mismatch.id, 'unknown_tag_blocked': unknown.id}))


@pytest.mark.skipif(os.environ.get('CATS_TEST_RUNTIME_REGISTRY') != '1' or not os.environ.get('CATS_TEST_SCANNER_IMAGE'),
                    reason='requires cached registry:2.8.3, alpine:3.20.0 and CATS_TEST_SCANNER_IMAGE')
def test_assessment_pin_acquired_from_tls_registry(tmp_path):
    """No external network interface, Docker socket, uploaded scan archive or registry credentials."""
    root = Path(__file__).resolve().parents[2]
    scanner = os.environ['CATS_TEST_SCANNER_IMAGE']
    repository = '127.0.0.1:5000/integration/agent'
    seed = tmp_path / 'seed'
    seed.mkdir()
    evidence = tmp_path / 'evidence'
    evidence.mkdir()
    docker('image', 'save', '--output', str(seed / 'alpine.tar'), 'alpine:3.20.0')

    def mount(source, target, *, writable=False):
        return ('--mount', f'type=bind,source={source},target={target}' + ('' if writable else ',readonly'))

    with registry_server('--network', 'none') as (registry, ca):
        # Registry and scanner communicate only over their shared loopback.
        # Native Helm and Syft additionally use CATS's normal isolated actions.
        run = ['run', '--rm', '--pull=never', '--network', 'container:' + registry,
               '--read-only', '--cap-drop=ALL', '--cap-add=SETUID', '--cap-add=SETGID',
               '--cap-add=CHOWN', '--cap-add=KILL', '--security-opt', 'no-new-privileges=true',
               '--security-opt', 'seccomp=' + str(root / 'deploy/discovery-seccomp.json'),
               '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777',
               '--env', 'SSL_CERT_FILE=/registry-ca.crt', '--env', 'NO_PROXY=127.0.0.1',
               *mount(ca, '/registry-ca.crt'), *mount(evidence, '/evidence', writable=True)]
        docker(*run, *mount(seed, '/seed'), '--entrypoint', 'skopeo', scanner, '--tmpdir', '/tmp',
               'copy', '--retry-times', '3', '--digestfile', '/evidence/seed.digest',
               'docker-archive:/seed/alpine.tar', 'docker://' + repository + ':fixture', timeout=90)
        digest = (evidence / 'seed.digest').read_text().strip()
        assert re.fullmatch(r'sha256:[0-9a-f]{64}', digest)
        pin = repository + '@' + digest
        source = tmp_path / 'source'
        chart = source / 'charts/cats-runtime'
        shutil.copytree(root / 'runtime-agent/helm/cats-runtime', chart)
        defaults = yaml.safe_load((chart / 'values.yaml').read_bytes())
        defaults['image'].update(repository=repository, digest=digest)
        (chart / 'values.yaml').write_text(yaml.safe_dump(defaults), encoding='utf-8')
        version = yaml.safe_load((chart / 'Chart.yaml').read_bytes())['version']
        chart_repository = 'oci://127.0.0.1:5000/integration/charts'
        docker(*run, *mount(chart, '/seedchart'), '--entrypoint', 'bash', scanner, '-ec',
               'helm package /seedchart --destination /tmp && '
               'helm push /tmp/*.tgz "$1" --ca-file /registry-ca.crt',
               'seed', chart_repository, timeout=60)
        check = '''
set -eu
python3 - "$1" <<'PY'
import sys
from pathlib import Path
from app.helm_archives import extract_chart
from app.helm_downloads import close_downloads
from app.scan_acquisition import _download_public_chart

downloads = _download_public_chart(sys.argv[1], [{"pem": Path("/registry-ca.crt").read_text()}])
try:
    for archive, filename in downloads:
        extract_chart(archive, filename, Path("/tmp/source/charts"))
finally:
    close_downloads(downloads)
PY
rc=0
bash /repo/scanning-main/scripts/run-scan.sh /tmp/source /tmp/report >/tmp/run.log 2>&1 || rc=$?
if [ "$rc" -ne 1 ] || [ ! -s /tmp/report/scan-summary.json ]; then
  tail -40 /tmp/run.log >&2
  exit 1
fi
cp /tmp/report/helm-images.txt /tmp/report/scan-summary.json /evidence/
cp /tmp/report/sboms/*.digest /evidence/inventory.digest
jq -r '.artifacts[] | select(.type == "apk") | .name' /tmp/report/sboms/*.json > /evidence/packages.txt
'''
        docker(*run, *mount(root / 'scanning-main', '/repo/scanning-main'),
               *mount(root / 'portal/app', '/repo/portal/app'), '--env', 'PYTHONPATH=/repo/portal',
               '--env', 'CATS_IMAGE_SOURCE=daemonless',
               '--env', 'CATS_JOB_MODE=sbom', '--env', 'HELM_ALLOW_NETWORK=false', '--entrypoint', 'bash',
               scanner, '-c', check, 'scan', f'{chart_repository}/cats-runtime:{version}', timeout=240)
    assert (evidence / 'helm-images.txt').read_text().splitlines() == [pin]
    assert (evidence / 'inventory.digest').read_text().strip() == pin
    packages = (evidence / 'packages.txt').read_text().splitlines()
    assert {'busybox', 'musl'} <= set(packages)
    report = json.loads((evidence / 'scan-summary.json').read_bytes())
    assert report['status'] == 'incomplete' and report['skipped_images'] == 0 and report['sboms'] == 1
    assessment, = report['helm_assessments']
    assert (assessment['status'], assessment['coverage']) == ('assessment', 'partial')
    assert assessment['synthetic_paths'] == ['catsUrl', 'linkingKeySecret']
    assert any(i['source'] == 'assessment_render' and i['reference'] == pin for i in assessment['images'])
    print(json.dumps({'chart': 'cats-runtime', 'coverage': 'partial', 'acquired': pin, 'apk_packages': len(packages)}))
