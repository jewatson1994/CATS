"""Offline checks against the reviewed publisher HTML shipped with CATS."""
import gzip
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'portal/app/embedded_intelligence_data'
sys.path.insert(0, str(ROOT / 'scripts'))
import embedded_redhat as redhat
import embedded_supplemental as supplemental
import intelligence_terms as terms


@pytest.mark.parametrize('name,phrase', [
    ('LICENSE-redhat.html', b'must provide attribution'),
    ('TERMS-epss.html', b'Attribution is requested'),
    ('TERMS-nvd.html', b'Permission to use this data is contingent'),
])
def test_only_unambiguous_reviewed_sections_survive_page_changes(tmp_path, name, phrase):
    expected = {**redhat.LICENSE_SHA256, **supplemental.LICENSE_SHA256}[name]
    page = (DATA / name).read_bytes()
    path = tmp_path / name
    updated = b'<!-- changed navigation -->' + page + b'<!-- new analytics -->'
    path.write_bytes(updated)
    assert terms.matches_reviewed_terms(name, path, expected)
    assert path.read_bytes() == updated
    assert not terms.matches_reviewed_terms('unreviewed.html', path, expected)
    start, end, _ = terms.REVIEWED_SECTIONS[name]
    assert phrase in page
    for changed in (
        updated.replace(phrase, b'new condition'),
        updated.replace(end, b'<p>Additional restriction</p>' + end),
        updated.replace(start, b''), updated.replace(end, b''),
        updated + start, updated + end, end + start,
        updated + b'x' * terms.MAX_TERMS_BYTES,
    ):
        path.write_bytes(changed)
        assert not terms.matches_reviewed_terms(name, path, expected)


def test_plain_text_still_requires_exact_bytes(tmp_path):
    name = 'LICENSE-redhat-CC-BY-4.0.txt'
    path = tmp_path / name
    path.write_bytes((DATA / name).read_bytes())
    assert terms.matches_reviewed_terms(name, path, redhat.LICENSE_SHA256[name])
    path.write_bytes(path.read_bytes() + b' ')
    assert not terms.matches_reviewed_terms(name, path, redhat.LICENSE_SHA256[name])


def test_adapters_keep_complete_html_and_download_hashes(tmp_path):
    archive = 'csaf_vex_2026-12-13.tar.zst'
    (tmp_path / 'redhat-archive-latest.txt').write_text(archive)
    (tmp_path / 'redhat-vex.tar.zst').write_bytes(b'fixture')
    (tmp_path / 'redhat-vex.sha256').write_text(hashlib.sha256(b'fixture').hexdigest() + '  ' + archive)
    (tmp_path / 'epss.csv.gz').write_bytes(gzip.compress(b'#model_version:test,score_date:2026-12-13\n'))
    for name in terms.REVIEWED_SECTIONS:
        (tmp_path / name).write_bytes(b'<!-- changed menu -->' + (DATA / name).read_bytes())

    def acquire(name, url):
        path = tmp_path / name
        if not path.exists():
            path = DATA / name
        meta = dict(url=url, acquired_at='2026-12-14T00:00:00+00:00')
        if name in terms.REVIEWED_SECTIONS:
            meta['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        return path, meta

    sources, redhat_state = redhat.prepare_sources(acquire)
    extra, extra_state = supplemental.prepare_supplemental_sources(acquire)
    evidence = dict(sources[0]['provenance']['license_evidence'])
    for source in extra:
        evidence.update({item['filename']: item for item in source['license_evidence']})
    files = {**redhat_state['license_files'], **extra_state['license_files']}
    for name in terms.REVIEWED_SECTIONS:
        assert files[name] == tmp_path / name
        assert evidence[name]['sha256'] == hashlib.sha256(files[name].read_bytes()).hexdigest()
        prepare = redhat.prepare_sources if name == 'LICENSE-redhat.html' else supplemental.prepare_supplemental_sources
        original = files[name].read_bytes()
        files[name].write_bytes(b'new terms')
        with pytest.raises(ValueError, match='review required'):
            prepare(acquire)
        files[name].write_bytes(original)
