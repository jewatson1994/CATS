"""Trust, completeness and discovery of registry-replicated approved releases."""
from copy import deepcopy
from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from app import portable_release as portable, cyber_release_publication as publication, release_oci
from test_cyber_release_publication import environment, publish, descriptor


def fetch(env, receipt):
    return portable.fetch_release(receipt['release']['reference'], {}, [env.fingerprint])


def document_variant(env, receipt, *, remove=None, changed_manifest=None):
    host, repository, digest = release_oci._reference(receipt['release']['reference'])
    store = env.stores[(host, repository)]
    document = json.loads(store['manifests'][digest])
    if remove:
        document['layers'] = [item for item in document['layers']
                              if item['annotations']['org.opencontainers.image.title'] != remove]
    if changed_manifest:
        for item in document['layers']:
            if item['annotations']['org.opencontainers.image.title'] == 'release-manifest.json':
                content = portable.canonical(changed_manifest)
                item.update(descriptor(content, item['mediaType']))
                store['blobs'][item['digest']] = content
    content = portable.canonical(document)
    digest = release_oci._digest(content)
    store['manifests'][digest] = content
    return host + '/' + repository + '@' + digest


def test_sqlite_decision_time_round_trips_through_signed_release(environment):
    # SQLite returns UTC DateTime columns without their timezone information.
    decided_at = environment.approval.decided_at
    environment.approval.decided_at = decided_at.replace(tzinfo=None)
    receipt = publish(environment, [])
    result = fetch(environment, receipt)
    assert result['verified'] and result['complete']
    assert result['manifest']['approval']['decided_at'] == decided_at.isoformat()


def test_complete_mirror_uses_local_host_and_preserves_evidence(environment):
    receipt = publish(environment, [])
    for (host, repository), store in list(environment.stores.items()):
        if host == 'approved.example':
            environment.stores[('offline.example', repository)] = deepcopy(store)
        del environment.stores[(host, repository)]
    result = portable.fetch_release(receipt['release']['reference'].replace('approved.example', 'offline.example'), {}, [environment.fingerprint])
    assert result['verified'] and result['complete']
    assert result['state']['records']['services'][0]['service_key'] == 'demo'
    assert result['evidence']
    assert {item['kind'] for item in result['artifacts']} == {'image', 'chart'}
    assert all(item['reference'].startswith('offline.example/') for item in result['artifacts'])
    assert all(item['digest'] in item['manifests'] and item['blobs'] for item in result['artifacts'])
    assert all(item['attestation']['receipts'][0]['subject'].startswith('approved.example/')
               for item in result['artifacts'])


@pytest.mark.parametrize('missing', ['manifest', 'payload', 'config'])
def test_missing_attestation_graph_never_returns_complete(environment, missing):
    receipt = publish(environment, [])
    artifact = receipt['artifacts'][0]
    host, repository, _ = release_oci._reference(artifact['reference'])
    store = environment.stores[host, repository]
    attestation = artifact['attestation']
    manifest = json.loads(store['manifests'][attestation['digest']])
    if missing == 'manifest':
        del store['manifests'][attestation['digest']]
    else:
        target = manifest['config'] if missing == 'config' else manifest['layers'][0]
        del store['blobs'][target['digest']]
    with pytest.raises(ValueError):
        fetch(environment, receipt)


def test_moved_native_attestation_tag_cannot_substitute_signed_inventory(environment):
    receipt = publish(environment, [])
    artifact = receipt['artifacts'][0]
    host, repository, _ = release_oci._reference(artifact['reference'])
    environment.stores[host, repository]['manifests'][artifact['attestation']['tag']] = b'wrong tag content'
    assert fetch(environment, receipt)['complete']


def test_delayed_tag_only_replication_retains_both_same_artifact_approvals(environment, tmp_path):
    first = publish(environment, [])
    approval = environment.approval
    approval.id, approval.release_key = 8, 'approval-successor'
    approval.snapshot = deepcopy(approval.snapshot)
    next_evidence = tmp_path / 'successor' / 'evidence.zip'
    next_evidence.parent.mkdir()
    next_evidence.write_bytes(Path(approval.snapshot['evidence']['path']).read_bytes())
    approval.snapshot['evidence']['path'] = str(next_evidence)
    approval.snapshot['portable_release'].update(release_uuid='8', release_sequence=2, supersedes_release_uuid='7')
    approval.snapshot_digest = release_oci._digest(publication.canonical(approval.snapshot))
    second = publish(environment, [])
    for before, after in zip(first['artifacts'], second['artifacts']):
        assert before['reference'] == after['reference']
        host, repository, _ = release_oci._reference(before['reference'])
        stored = environment.stores[host, repository]['manifests']
        for kind in ('signature', 'attestation'):
            old, new = before[kind], after[kind]
            assert old['digest'] != new['digest']
            assert release_oci._digest(stored[old['tag']]) == new['digest']
            assert release_oci._digest(stored[old['retention_tag']]) == old['digest']
            assert release_oci._digest(stored[new['retention_tag']]) == new['digest']
    published = deepcopy(environment.stores)

    def replicate_tagged_graphs(retain):
        mirrored = {}
        for (host, repository), source in published.items():
            if host != 'approved.example':
                continue
            target = mirrored['offline.example', repository] = {'manifests': {}, 'blobs': {}}
            def copy_graph(identity):
                if identity in target['manifests']:
                    return
                content = source['manifests'][identity]
                target['manifests'][identity] = content
                document = json.loads(content)
                for child in document.get('manifests', []):
                    copy_graph(child['digest'])
                for item in ([document['config']] if 'config' in document else []) + document.get('layers', []):
                    target['blobs'][item['digest']] = source['blobs'][item['digest']]
            for tag, content in source['manifests'].items():
                if tag.startswith('sha256:') or (not retain and tag.startswith(('cats-signature-', 'cats-attestation-'))):
                    continue
                identity = release_oci._digest(content)
                copy_graph(identity)
                target['manifests'][tag] = content
        environment.stores.clear()
        environment.stores.update(mirrored)

    # A mirror first created after both approvals must recover historical graphs
    # from immutable tags; current native tags only retain the successor graph.
    replicate_tagged_graphs(False)
    with pytest.raises(ValueError):
        portable.fetch_release(first['release']['reference'].replace('approved.example', 'offline.example'), {}, [environment.fingerprint])
    replicate_tagged_graphs(True)
    for receipt in (first, second):
        assert portable.fetch_release(receipt['release']['reference'].replace('approved.example', 'offline.example'), {}, [environment.fingerprint])['complete']


def _resign_release(environment, receipt, manifest):
    reference = document_variant(environment, receipt, changed_manifest=manifest)
    host, repository, digest = release_oci._reference(reference)
    store = environment.stores[host, repository]
    document = json.loads(store['manifests'][digest])
    signature = environment.sign(portable.canonical(manifest)).encode()
    for item in document['layers']:
        if item['annotations']['org.opencontainers.image.title'] == 'release-manifest.sig':
            item.update(descriptor(signature, item['mediaType']))
            store['blobs'][item['digest']] = signature
    content = portable.canonical(document)
    digest = release_oci._digest(content)
    store['manifests'][digest] = content
    return host + '/' + repository + '@' + digest


@pytest.mark.parametrize('kind', ['signature', 'attestation'])
@pytest.mark.parametrize('legacy', [False, True])
def test_attachment_retention_metadata_is_optional_but_exact(environment, kind, legacy):
    receipt = publish(environment, [])
    manifest = deepcopy(receipt['manifest'])
    inventory = manifest['artifacts'][0][kind]
    if legacy:
        del inventory['retention_tag']
        reference = _resign_release(environment, receipt, manifest)
        assert portable.fetch_release(reference, {}, [environment.fingerprint])['complete']
    else:
        inventory['retention_tag'] = 'cats-' + kind + '-' + 'f' * 64
        reference = _resign_release(environment, receipt, manifest)
        with pytest.raises(ValueError, match='retention tag'):
            portable.fetch_release(reference, {}, [environment.fingerprint])


@pytest.mark.parametrize('tamper', ['signature', 'subject', 'evidence', 'receipt', 'missing_receipt', 'extra_layer', 'config'])
def test_signed_inventory_cannot_substitute_invalid_attestations(environment, tamper):
    import base64
    receipt = publish(environment, [])
    manifest = deepcopy(receipt['manifest'])
    artifact = manifest['artifacts'][0]
    inventory = artifact['attestation']
    host, repository, _ = release_oci._reference(artifact['reference'])
    store = environment.stores[host, repository]
    attested = json.loads(store['manifests'][inventory['digest']])
    layer = attested['layers'][0]
    envelope = json.loads(store['blobs'][layer['digest']])
    statement = json.loads(base64.b64decode(envelope['payload']))
    if tamper == 'signature':
        envelope['signatures'][0]['sig'] = base64.b64encode(b'invalid signature').decode()
    elif tamper == 'subject':
        statement['subject'][0]['digest']['sha256'] = 'f' * 64
    elif tamper == 'evidence':
        statement['predicate']['evidence']['evidence.zip'] = 'sha256:' + 'f' * 64
    elif tamper == 'receipt':
        inventory['receipts'][0]['evidence']['evidence.zip'] = 'sha256:' + 'f' * 64
    elif tamper == 'missing_receipt':
        missing = deepcopy(inventory['receipts'][0])
        missing['evidence']['evidence.zip'] = 'sha256:' + 'f' * 64
        inventory['receipts'].append(missing)
    elif tamper == 'config':
        config = portable.canonical({'config': {'Cmd': ['unapproved']}})
        attested['config'] = descriptor(config, 'application/vnd.oci.image.config.v1+json')
        store['blobs'][attested['config']['digest']] = config
    else:
        attested['layers'].append(descriptor(b'unsigned unrelated data'))
        store['blobs'][attested['layers'][-1]['digest']] = b'unsigned unrelated data'
    envelope['payload'] = base64.b64encode(portable.canonical(statement)).decode()
    content = portable.canonical(envelope)
    layer.update(descriptor(content, layer['mediaType']))
    store['blobs'][layer['digest']] = content
    content = portable.canonical(attested)
    inventory.update(descriptor(content, inventory['mediaType']))
    inventory['retention_tag'] = 'cats-attestation-' + inventory['digest'][7:]
    inventory['blobs'] = sorted({attested['config']['digest'], *(item['digest'] for item in attested['layers'])})
    store['manifests'][inventory['digest']] = content
    reference = _resign_release(environment, receipt, manifest)
    with pytest.raises(ValueError, match='attestation'):
        portable.fetch_release(reference, {}, [environment.fingerprint])


def test_pre_attestation_release_remains_valid(environment):
    receipt = publish(environment, [])
    manifest = deepcopy(receipt['manifest'])
    for artifact in manifest['artifacts']:
        del artifact['attestation']
        del artifact['signature']['retention_tag']
    reference = _resign_release(environment, receipt, manifest)
    assert portable.fetch_release(reference, {}, [environment.fingerprint])['complete']


@pytest.mark.parametrize('missing', ['layer', 'signature', 'evidence_signature'])
def test_missing_replicated_content_never_returns_verified(environment, missing):
    receipt = publish(environment, [])
    reference = receipt['release']['reference']
    artifact = receipt['artifacts'][0]
    host, repository, _ = release_oci._reference(artifact['reference'])
    if missing == 'layer':
        del environment.stores[(host, repository)]['blobs'][environment.layer['digest']]
    elif missing == 'signature':
        # A surviving mutable Cosign tag must not substitute for the signed digest.
        del environment.stores[(host, repository)]['manifests'][artifact['signature']['digest']]
    else:
        reference = document_variant(environment, receipt, remove='evidence.zip.sig')
    with pytest.raises(ValueError):
        portable.fetch_release(reference, {}, [environment.fingerprint])


def test_untrusted_publisher_rejected_even_with_valid_signatures(environment):
    receipt = publish(environment, [])
    with pytest.raises(ValueError, match='independently trusted'):
        portable.fetch_release(receipt['release']['reference'], {}, ['sha256:' + '0' * 64])


def test_unsigned_higher_sequence_cannot_override_release(environment):
    receipt = publish(environment, [])
    manifest = deepcopy(receipt['manifest'])
    manifest['portable']['release_sequence'] = 99999
    reference = document_variant(environment, receipt, changed_manifest=manifest)
    with pytest.raises(ValueError, match='signature verification failed'):
        portable.fetch_release(reference, {}, [environment.fingerprint])


def test_corrupt_blob_with_unchanged_digest_is_rejected(environment):
    receipt = publish(environment, [])
    host, repository, _ = release_oci._reference(receipt['artifacts'][0]['reference'])
    environment.stores[(host, repository)]['blobs'][environment.layer['digest']] = b'tampered'
    with pytest.raises(ValueError, match='corrupt'):
        fetch(environment, receipt)


def test_verification_checks_every_child_of_multiarchitecture_index(environment):
    source = environment.source
    image = environment.approval.snapshot['artifacts'][0]
    original = source.data['manifests'][image['digest']]
    index = portable.canonical({'schemaVersion': 2, 'mediaType': release_oci.INDEX_TYPE,
        'manifests': [descriptor(original, release_oci.MANIFEST_TYPE)]})
    index_digest = release_oci._digest(index)
    source.data['manifests'][index_digest] = index
    image.update(reference='source.example/app@' + index_digest, digest=index_digest)
    environment.approval.snapshot_digest = release_oci._digest(portable.canonical(environment.approval.snapshot))
    receipt = publish(environment, [])
    result = fetch(environment, receipt)
    assert set(result['artifacts'][0]['manifests']) == {index_digest, release_oci._digest(original)}
    host, repository, _ = release_oci._reference(receipt['artifacts'][0]['reference'])
    del environment.stores[(host, repository)]['manifests'][release_oci._digest(original)]
    with pytest.raises(ValueError):
        fetch(environment, receipt)


def test_signed_revocation_is_discoverable_without_original_release(environment):
    approval = environment.approval
    approval.revoked_at = datetime.now(timezone.utc)
    approval.revocation_reason = 'Withdrawn after Cyber review'
    metadata = {**approval.snapshot['portable_release'], 'kind': 'revocation', 'release_sequence': 2,
        'supersedes_release_uuid': '7', 'target_release_uuid': '7', 'revoked_by_id': 4,
        'revoked_at': approval.revoked_at.isoformat(), 'reason': approval.revocation_reason}
    receipt = publication.publish_revocation(environment.db, approval, environment.destination, metadata, lambda receipt: None)
    result = fetch(environment, receipt)
    assert result['verified'] and result['complete'] and result['state'] is None
    assert result['manifest']['portable']['target_release_uuid'] == '7'
    assert result['revoked_at'] == approval.revoked_at
    retry = publication.publish_revocation(environment.db, approval, environment.destination, metadata, lambda receipt: None)
    assert retry['release'] == receipt['release']


def test_discovery_follows_all_pages_and_orders_release_and_revocation(monkeypatch):
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.base, self.api = 'https://' + host, 'https://' + host + '/v2/' + repository
        def request(self, method, url):
            if '/tags/list' in url:
                page = 'last=' in url
                tags = ['release-00000000000000000003-c'] if page else ['release-00000000000000000001-a', 'revocation-00000000000000000002-b']
                headers = {} if page else {'Link': '</v2/team/demo/releases/tags/list?n=100&last=b>; rel="next"'}
                return 200, headers, portable.canonical({'tags': tags})
            return 200, {}, portable.canonical({'tag': url.rsplit('/', 1)[-1]})
    monkeypatch.setattr(release_oci, '_Client', Registry)
    rows = portable.discover_releases('registry.example/team/demo/releases', {})
    assert [int(row['tag'].split('-')[1]) for row in rows] == [1, 2, 3]


@pytest.mark.parametrize('link', ['https://attacker.example/v2/team/releases/tags/list?n=100',
                                '/v2/other/releases/tags/list?n=100', '/v2/team/releases/tags/list?n=100'])
def test_discovery_rejects_cross_origin_cross_repository_and_cycles(monkeypatch, link):
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.api = 'https://' + host + '/v2/' + repository
        def request(self, method, url):
            return 200, {'Link': '<' + link + '>; rel="next"'}, b'{"tags":[]}'
    monkeypatch.setattr(release_oci, '_Client', Registry)
    with pytest.raises(ValueError):
        portable.discover_releases('registry.example/team/releases', {})


def test_project_discovery_catalog_pagination_and_scope(monkeypatch):
    calls = []
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.base = 'https://' + host
        def request(self, method, url):
            if 'last=' in url:
                return 200, {}, b'{"repositories":["team/b/releases","outside/c/releases"]}'
            return 200, {'Link': '</v2/_catalog?n=100&last=a>; rel="next"'}, b'{"repositories":["team/a/releases","team/a/images"]}'
    monkeypatch.setattr(release_oci, '_Client', Registry)
    monkeypatch.setattr(portable, 'discover_releases', lambda repository, env, **kwargs: calls.append(repository) or [{'reference': repository + '@sha256:' + 'a' * 64}])
    assert len(list(portable.discover_release_references('registry.example', 'team/*', {}))) == 2
    assert calls == ['registry.example/team/a/releases', 'registry.example/team/b/releases']


@pytest.mark.parametrize('catalog', [False, True])
def test_discovery_bounds_non_repeating_pagination(monkeypatch, catalog):
    requests = []
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.base, self.api = 'https://' + host, 'https://' + host + '/v2/' + repository
        def request(self, method, url):
            requests.append(url)
            path = '/v2/_catalog' if catalog else '/v2/team/releases/tags/list'
            return 200, {'Link': f'<{path}?page={len(requests)}>; rel="next"'}, portable.canonical(
                {'repositories' if catalog else 'tags': []})
    monkeypatch.setattr(release_oci, '_Client', Registry)
    env = {'CATS_REPLICA_DISCOVERY_MAX_PAGES': '2'}
    with pytest.raises(ValueError, match='pages limit'):
        list(portable.discover_release_references('registry.example', 'team/*' if catalog else 'team/releases', env))
    assert len(requests) == 2


@pytest.mark.parametrize('catalog', [False, True])
def test_discovery_bounds_oversized_listing_before_resolving_tags(monkeypatch, catalog):
    requests = []
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.base, self.api = 'https://' + host, 'https://' + host + '/v2/' + repository
        def request(self, method, url):
            requests.append(url)
            return 200, {}, portable.canonical({'repositories' if catalog else 'tags':
                ['team/a/releases', 'team/b/releases'] if catalog else ['release-1-a', 'release-2-b']})
    monkeypatch.setattr(release_oci, '_Client', Registry)
    with pytest.raises(ValueError, match='entries limit'):
        list(portable.discover_release_references('registry.example', 'team/*' if catalog else 'team/releases',
            {'CATS_REPLICA_DISCOVERY_MAX_ENTRIES': '1'}))
    assert len(requests) == 1


def test_project_discovery_shares_release_budget_across_repositories(monkeypatch):
    requests = []
    class Registry:
        def __init__(self, host, repository, env, **kwargs):
            self.base, self.api = 'https://' + host, 'https://' + host + '/v2/' + repository
        def request(self, method, url):
            requests.append(url)
            if '/_catalog' in url:
                return 200, {}, portable.canonical({'repositories': ['team/a/releases', 'team/b/releases']})
            if '/tags/list' in url:
                return 200, {}, portable.canonical({'tags': ['release-1-a']})
            return 200, {}, b'{}'
    monkeypatch.setattr(release_oci, '_Client', Registry)
    discoveries = portable.discover_release_references('registry.example', 'team/*',
        {'CATS_REPLICA_DISCOVERY_MAX_RELEASES': '1'})
    assert next(discoveries).startswith('registry.example/team/a/releases@sha256:')
    with pytest.raises(ValueError, match='releases limit'):
        next(discoveries)
    assert sum('/manifests/' in request for request in requests) == 1


@pytest.mark.parametrize('name', ['PAGES', 'ENTRIES', 'RELEASES'])
@pytest.mark.parametrize('limit', ['0', '-1', 'invalid'])
def test_discovery_rejects_invalid_budgets(name, limit):
    with pytest.raises(ValueError):
        portable._DiscoveryBudget({'CATS_REPLICA_DISCOVERY_MAX_' + name: limit})


def test_legacy_approval_requires_new_frozen_capture(environment):
    del environment.approval.snapshot['portable_release']
    environment.approval.snapshot_digest = release_oci._digest(portable.canonical(environment.approval.snapshot))
    with pytest.raises(publication.PublicationError, match='Request Cyber approval again'):
        publish(environment, [])


def test_capture_rejects_missing_record_category_even_with_consistent_counts(environment):
    evidence = Path(environment.approval.snapshot['evidence']['path']).read_bytes()
    with ZipFile(BytesIO(evidence)) as archive:
        state = json.loads(archive.read(portable.CAPTURE_NAME))
    del state['records']['findings']
    del state['counts']['findings']
    output = BytesIO()
    with ZipFile(output, 'w') as archive:
        archive.writestr(portable.CAPTURE_NAME, portable.canonical(state))
    with pytest.raises(ValueError, match='Missing or unsupported record categories'):
        portable.evidence_capture(output.getvalue())


@pytest.mark.parametrize('category', portable._CAPTURE_LISTS + ('approval_context', 'display'))
def test_capture_requires_explicit_context_categories(environment, category):
    evidence = Path(environment.approval.snapshot['evidence']['path']).read_bytes()
    state = portable.evidence_capture(evidence)
    del state['extension'][category]
    output = BytesIO()
    with ZipFile(output, 'w') as archive:
        archive.writestr(portable.CAPTURE_NAME, portable.canonical(state))
    with pytest.raises(ValueError, match='frozen .* evidence'):
        portable.evidence_capture(output.getvalue())


@pytest.mark.parametrize('field,value', [('configuration', []), ('services_row', {}),
    ('cyber_row', None), ('captured_at', 'not-a-date'), ('captured_at', '2026-11-05T00:00:00')])
def test_capture_rejects_invalid_frozen_display(environment, field, value):
    state = portable.evidence_capture(Path(environment.approval.snapshot['evidence']['path']).read_bytes())
    state['extension']['display'][field] = value
    output = BytesIO()
    with ZipFile(output, 'w') as archive:
        archive.writestr(portable.CAPTURE_NAME, portable.canonical(state))
    with pytest.raises(ValueError, match='frozen dashboard'):
        portable.evidence_capture(output.getvalue())


def test_verifier_checks_more_than_one_hundred_inventory_entries(environment):
    artifacts = []
    for number in range(101):
        source = environment.Registry('source.example', f'app-{number}')
        config = source.upload(portable.canonical({'architecture': 'amd64', 'test': number}),
                               'application/vnd.oci.image.config.v1+json')
        layer = source.upload(f'layer-{number}'.encode(), 'application/vnd.oci.image.layer.v1.tar')
        content = portable.canonical({'schemaVersion': 2, 'mediaType': release_oci.MANIFEST_TYPE,
                                      'config': config, 'layers': [layer]})
        digest = release_oci._digest(content)
        source.data['manifests'][digest] = content
        artifacts.append({'kind': 'image', 'reference': f'source.example/app-{number}@{digest}', 'digest': digest})
    environment.approval.snapshot['artifacts'] = artifacts
    environment.approval.snapshot_digest = release_oci._digest(portable.canonical(environment.approval.snapshot))
    receipt = publish(environment, [])
    assert len(fetch(environment, receipt)['artifacts']) == 101
    host, repository, digest = release_oci._reference(receipt['artifacts'][-1]['reference'])
    del environment.stores[(host, repository)]['manifests'][digest]
    with pytest.raises(ValueError):
        fetch(environment, receipt)


def test_interrupted_discovery_reuses_exact_retained_signed_package(environment, monkeypatch):
    original = publication._Transport.tag
    interrupted = []
    def stop_after_package(self, client, descriptor, tag):
        if tag.startswith('release-'):
            interrupted.append(descriptor['digest'])
            raise RuntimeError('worker stopped before discovery')
        return original(self, client, descriptor, tag)
    monkeypatch.setattr(publication._Transport, 'tag', stop_after_package)
    with pytest.raises(publication.PublicationError):
        publish(environment, [])
    monkeypatch.setattr(publication._Transport, 'tag', original)
    receipt = publish(environment, [])
    assert receipt['release']['digest'] == interrupted[0]
    assert fetch(environment, receipt)['complete'] is True
