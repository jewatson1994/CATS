"""Growth limits and transient acquisition failures, with no live feeds."""
import hashlib
import io
import json
import ssl
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from app import embedded_intelligence as loader
from test_embedded_intelligence_build import SCRIPT, archive, builder, cached, run


URL = 'https://example.test/feed'


def response(data, **headers):
    result = io.BytesIO(data)
    result.url = URL
    result.status = 200
    result.headers = headers
    return result


@pytest.fixture
def network(builder, monkeypatch):
    opener = Mock()
    monkeypatch.setattr(builder, 'build_opener', lambda *args: opener)
    monkeypatch.setattr(builder.time, 'sleep', Mock())
    return opener.open


def test_retry_restarts_partial_response_and_hashes_only_success(builder, network, tmp_path):
    target = tmp_path / 'feed'
    network.side_effect = [
        HTTPError(URL, 429, 'Busy', {'Retry-After': '4'}, None),
        response(b'partial', **{'Content-Length': '17'}),
        response(b'complete', **{'Content-Length': '8', 'Last-Modified': 'today'}),
    ]
    info = builder._download(target, URL, 17)
    assert target.read_bytes() == b'complete'
    assert info['sha256'] == hashlib.sha256(b'complete').hexdigest()
    assert info['bytes'] == 8 and info['tls_verified'] is True
    assert info['url'] == URL and info['last_modified'] == 'today'
    assert [call.args[0] for call in builder.time.sleep.call_args_list] == [4, 2]
    assert not (tmp_path / 'feed.part').exists()


def test_attempts_are_bounded_and_preserve_prior_input(builder, network, tmp_path):
    target = tmp_path / 'feed'
    target.write_bytes(b'previous')
    network.side_effect = URLError(TimeoutError('timeout'))
    with pytest.raises(URLError):
        builder._download(target, URL, 50)
    assert network.call_count == 3
    assert builder.time.sleep.call_count == 2
    assert target.read_bytes() == b'previous'


@pytest.mark.parametrize('failure', [
    HTTPError(URL, 404, 'Missing', {}, None),
    HTTPError(URL, 503, 'Busy', {'Retry-After': '600'}, None),
    URLError(ssl.SSLCertVerificationError('untrusted certificate')),
    ValueError('Redirect leaves HTTPS publisher scope'),
])
def test_permanent_errors_are_not_retried(builder, network, tmp_path, failure):
    network.side_effect = failure
    with pytest.raises(type(failure)):
        builder._download(tmp_path / 'feed', URL, 50)
    assert network.call_count == 1
    builder.time.sleep.assert_not_called()


@pytest.mark.parametrize('status, headers', [(206, {}), (200, {'Content-Range': 'bytes 0-4/60'})])
def test_unsolicited_partial_response_never_replaces_cache(builder, network, tmp_path, status, headers):
    target = tmp_path / 'feed'
    target.write_bytes(b'previous')
    network.return_value = response(b'first', **headers)
    network.return_value.status = status
    with pytest.raises(ValueError, match='complete HTTP response'):
        builder._download(target, URL, 60)
    assert network.call_count == 1
    assert target.read_bytes() == b'previous'


@pytest.mark.parametrize('headers', [{}, {'Content-Length': '5'}, {'Content-Length': '2'}])
def test_declared_and_streamed_limits_preserve_cache(builder, network, tmp_path, headers):
    target = tmp_path / 'feed'
    target.write_bytes(b'old')
    network.return_value = response(b'large', **headers)
    with pytest.raises(ValueError, match='acquisition byte bound'):
        builder._download(target, URL, 4)
    assert network.call_count == 1
    assert list(tmp_path.iterdir()) == [target]
    assert target.read_bytes() == b'old'


def test_builder_and_loader_share_distribution_bounds(builder, cached, tmp_path, monkeypatch):
    assert loader.MAX_UNCOMPRESSED == 12 * 1024**3
    assert loader.MAX_LINE == 8 * 1024**2
    assert loader.MAX_COMPRESSED == 2 * 1024**3
    assert builder.MAX_REDHAT_ARCHIVE_BYTES == 1024**3
    assert builder.MAX_INPUT_BYTES == 512 * 1024**2
    output = tmp_path / 'output'
    run(builder, cached, output, monkeypatch)
    manifest = loader._manifest(output, output / 'release-key.pem')
    monkeypatch.setattr(loader, 'MAX_UNCOMPRESSED', manifest['uncompressed_bytes'] - 1)
    with pytest.raises(ValueError, match='uncompressed_bytes'):
        loader._manifest(output, output / 'release-key.pem')
    with pytest.raises(ValueError, match='size bounds'):
        run(builder, cached, tmp_path / 'rejected', monkeypatch)


def test_ghsa_counts_all_entries_without_retaining_their_headers(builder, cached, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from embedded_tar import bounded_tar_open
    cache = cached[0]
    path = cache / 'ghsa.tar.gz'
    archive(path, 'w:gz', [(f'repo/advisories/unreviewed/{i}.json', {}) for i in range(12)])
    with bounded_tar_open(path, 'r|gz') as stream:
        for index, member in enumerate(stream):
            assert member.name.endswith(f'/{index}.json')
            assert len(stream.members) <= 1
            assert stream.extractfile(member).read() == b'{}'
        assert index == 11
    lock_path = cache / 'acquisition-lock.json'
    lock = json.loads(lock_path.read_bytes())
    lock['inputs'][path.name].update(sha256=builder.sha(path), bytes=path.stat().st_size)
    lock_path.write_bytes(builder.canonical(lock))
    assert 782_730 < builder.MAX_GHSA_MEMBERS <= 1_500_000
    monkeypatch.setattr(builder, 'MAX_GHSA_MEMBERS', 11)
    with pytest.raises(ValueError, match='GHSA archive exceeds aggregate bounds'):
        run(builder, cached, tmp_path / 'rejected', monkeypatch)
