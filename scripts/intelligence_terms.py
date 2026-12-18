"""Check reviewed publisher terms without pinning site navigation or analytics.

The acquisition lock still authenticates each complete, unmodified download.
Only the HTML pages below may also match a reviewed section. Pin markup and
link targets as well as text, and require both boundaries to be unambiguous.
"""
import hashlib


MAX_TERMS_BYTES = 1024 * 1024
REVIEWED_SECTIONS = {
    # Security Data introduction, redistribution terms and CSAF/VEX links.
    'LICENSE-redhat.html': (
        b'<h1>Security Data</h1>', b'<h3>OSV Records</h3>',
        {'4156e365ee9fc442ed077046371728dc295d889e571422ebbd806c6a7d0b078f'},
    ),
    # FIRST's maintainer information and entire EPSS use/attribution answer.
    'TERMS-epss.html': (
        b'<h3 id="Who-maintains-EPSS">', b'<h2 id="Reading-the-score">',
        {'eeba538391da1489257f6d24b75fd343e68d6f967c2dd2c68d68c36f28a9a7dd'},
    ),
    # Complete NIST licensing article. The December snapshot changed anchor
    # markup and extramural submission criteria. Non-SRD terms are unchanged.
    'TERMS-nvd.html': (
        b'<h3><a href="#srd">', b'<div data-elastic-exclude="" class="nist-tags">',
        {
            'c11ad4266149c800304ea0c2c7295ee026cfcd596fee62385e2444e35abb947e',
            'ce51a6d0cdaf96a915de5ca6183df0e0adea03823bd2e471d825ebdc776953a0',
        },
    ),
}


def matches_reviewed_terms(name, path, expected):
    with path.open('rb') as stream:
        raw = stream.read(MAX_TERMS_BYTES + 1)
    if len(raw) > MAX_TERMS_BYTES:
        return False
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    if name not in REVIEWED_SECTIONS:
        return False
    start, end, digests = REVIEWED_SECTIONS[name]
    if raw.count(start) != 1 or raw.count(end) != 1:
        return False
    first, last = raw.index(start), raw.index(end)
    if first >= last:
        return False
    section = raw[first:last].strip()
    return hashlib.sha256(section).hexdigest() in digests
