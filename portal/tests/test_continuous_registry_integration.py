"""Opt-in verified HTTPS through the real OCI proxy to Docker Distribution.

The approval receipt, scan and Cyber decisions are seeded locally. Neither
authorization nor the registry transport is stubbed during the pull sequence.
"""
from contextlib import contextmanager
import gzip
from io import BytesIO
import os
import socket
import ssl
import tarfile
from threading import Thread
import time
from uuid import uuid4

import httpx
import pytest
import uvicorn

from app import oci_proxy, release_oci
from app.oci_models import OCIRepository
from test_continuous_pulls import exercise_poam_recovery
from test_oci_proxy import registry, seed_project
from test_runtime_registry_integration import isolated_registry


@contextmanager
def proxy_client(ca):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        url = 'https://127.0.0.1:' + str(listener.getsockname()[1])
        server = uvicorn.Server(uvicorn.Config(
            oci_proxy.app, log_level='error', lifespan='off', ws='none',
            ssl_certfile=str(ca.with_name('target.crt')), ssl_keyfile=str(ca.with_name('target.key'))))
        thread = Thread(target=server.run, kwargs={'sockets': [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(.02)
            assert server.started, 'CATS proxy did not start'
            with httpx.Client(base_url=url, auth=('robot', 'secret'), trust_env=False,
                              verify=ssl.create_default_context(cafile=str(ca)), timeout=15) as client:
                yield client
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


def upload_image(host, ca, repository):
    client = release_oci._Client(host, repository, {'SSL_CERT_FILE': str(ca)})
    raw = BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as archive:
        entry = tarfile.TarInfo('approval-check')
        data = uuid4().bytes
        entry.size = len(data)
        archive.addfile(entry, BytesIO(data))
    layer = gzip.compress(raw.getvalue())
    blob = client.upload(layer, 'application/vnd.oci.image.layer.v1.tar+gzip')
    config = client.upload(release_oci._json({
        'architecture': 'amd64', 'os': 'linux',
        'rootfs': {'type': 'layers', 'diff_ids': [release_oci._digest(raw.getvalue())]},
    }), 'application/vnd.oci.image.config.v1+json')
    manifest = release_oci._json({'schemaVersion': 2, 'mediaType': release_oci.MANIFEST_TYPE,
                                  'config': config, 'layers': [blob]})
    status, headers, _ = client.request('PUT', client.api + '/manifests/approved', body=manifest,
                                        media_type=release_oci.MANIFEST_TYPE)
    assert status == 201 and headers['Docker-Content-Digest'] == release_oci._digest(manifest)
    return manifest, layer


@pytest.mark.skipif(os.environ.get('CATS_TEST_RUNTIME_REGISTRY') != '1',
                    reason='requires local Docker and cached registry:2.8.3')
@pytest.mark.parametrize('recovery', ['automatic', 'manual'])
def test_continuous_pulls_over_tls(registry, isolated_registry, monkeypatch, recovery):
    host, ca = isolated_registry
    # Use the same database, cache and principal as the fast tests, restoring
    # the production client before any requests to the proxy.
    monkeypatch.setattr(oci_proxy, 'client', registry.upstream_client)
    with registry.sessions() as db:
        upstream = db.get(OCIRepository, registry.mapping_id).upstream
        upstream.endpoint = 'https://' + host
        upstream.ca_pem = ca.read_text()
        db.commit()
    manifest, layer = upload_image(host, ca, 'cyber-approved/release-b/image-0')
    registry.image, registry.blob = release_oci._digest(manifest), release_oci._digest(layer)
    project = seed_project(registry, host)
    received = []

    def check_bytes(response):
        if response.status_code == 200 and response.request.method == 'GET':
            if '/manifests/' in response.url.path:
                assert response.read() == manifest
                received.append('manifest')
            elif '/blobs/' in response.url.path:
                assert response.read() == layer
                received.append('layer')

    with proxy_client(ca) as project.client:
        project.client.event_hooks['response'].append(check_bytes)
        exercise_poam_recovery(project, recovery)
    assert received == ['manifest', 'layer'] * 2  # Initial and reinstated pulls only.
