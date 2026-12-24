"""Publication and evidence checks without pulling a live image."""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("image_security", ROOT / ".github/scripts/image_security.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)
STAMP = NOW.isoformat()
ID = "CVE-2026-12345"
EXCEPTION = dict(arch="amd64", id=ID, package="lib", version="1", expires="2026-12-29T12:00:00Z",
                 ticket="SEC-7", owner="Cyber", reason="Reviewed temporary mitigation")


@pytest.mark.parametrize("level,fixed,known,expected", [
    ("LOW", False, True, "KEV"), ("CRITICAL", False, False, "block"),
    ("HIGH", True, False, "block"), ("HIGH", False, False, "warn"),
    ("MEDIUM", True, False, "report"), ("UNKNOWN", False, False, "report"),
])
def test_policy(level, fixed, known, expected):
    assert policy.decision(level, fixed, known) == expected


@pytest.mark.parametrize("change", [
    {"owner": ""}, {"arch": "*"}, {"package": "lib*"}, {"version": ""},
    {"expires": STAMP}, {"expires": "2027-12-23T00:00:00Z"},
])
def test_reject_broad_or_expired_exceptions(change):
    with pytest.raises(ValueError):
        policy.overrides([dict(EXCEPTION, **change)], NOW)


def test_merge_evidence_and_never_waive_kev():
    tri = {"Results": [{"Target": "/lib", "Vulnerabilities": [
        dict(VulnerabilityID=ID, PkgName="lib", InstalledVersion="1", Severity="MEDIUM", FixedVersion="2")]}]}
    gry = {"matches": [dict(vulnerability=dict(id="GHSA-test", severity="High", fix=dict(state="unknown")),
                            relatedVulnerabilities=[dict(id=ID)],
                            artifact=dict(name="lib", version="1", locations=[dict(path="/other")]))]}
    exceptions = policy.overrides([EXCEPTION], NOW)
    row, = policy.findings("amd64", tri, gry, {ID}, exceptions)
    assert row["paths"] == ["/lib", "/other"]
    assert row["severity"] == "HIGH" and row["action"] == "KEV" and row["fixes"] == ["2"]
    assert next(policy.findings("amd64", tri, gry, set(), exceptions))["action"] == "excepted"
    assert next(policy.findings("arm64", tri, gry, set(), exceptions))["action"] == "block"


def save(path, data):
    blob = json.dumps(data).encode()
    path.write_bytes(blob)
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def test_go_stdlib_version_aliases_count_once():
    tri = {"Results": [{"Target": "usr/bin/tool", "Vulnerabilities": [
        dict(VulnerabilityID=ID, PkgName="stdlib", InstalledVersion="v1.26.1", Severity="HIGH")]}]}
    gry = {"matches": [dict(vulnerability=dict(id=ID, severity="High", fix=dict(state="unknown")),
                            artifact=dict(name="stdlib", version="go1.26.1", locations=[dict(path="/usr/bin/tool")]))]}
    row, = policy.findings("amd64", tri, gry, set(), {})
    assert row["scanners"] == ["grype", "trivy"] and row["paths"] == ["/usr/bin/tool"]


@pytest.fixture
def evidence(tmp_path):
    save(tmp_path / "trivy-db.json", dict(Version=2, UpdatedAt=STAMP))
    save(tmp_path / "grype-status.json", dict(valid=True, built=STAMP))
    save(tmp_path / "kev.json", dict(count=1, dateReleased=STAMP, vulnerabilities=[dict(cveID=ID)]))
    root = tmp_path / "after"
    root.mkdir()
    members = []
    for arch in policy.ARCHES:
        config = "sha256:" + hashlib.sha256(arch.encode()).hexdigest()
        (root / f"{arch}.config").write_text(config)
        child = save(root / f"{arch}.manifest.json", dict(config=dict(digest=config)))
        members.append(dict(digest=child, platform=dict(architecture=arch, os="linux")))
        save(root / f"{arch}.trivy.json",
             dict(Metadata=dict(ImageID=config, ImageConfig=dict(architecture=arch)),
                  Results=[dict(Class="os-pkgs", Packages=[{}])]))
        save(root / f"{arch}.syft.json",
             dict(source=dict(metadata=dict(imageID=config, architecture=arch)), artifacts=[{}]))
        save(root / f"{arch}.cdx.json", dict(components=[{}]))
        save(root / f"{arch}.grype.json", dict(matches=[], source=dict(target=dict(imageID=config)),
                                               descriptor=dict(db=dict(status=dict(built=STAMP)))))
    (root / "digest").write_text(save(root / "index.json", dict(manifests=members)))
    return tmp_path


def test_daily_and_comparison(evidence):
    import shutil
    assert not policy.report(evidence, [], NOW)
    shutil.copytree(evidence / "after", evidence / "before")
    path = evidence / "after/arm64.trivy.json"
    data = policy.read(path)
    data["Results"][0].update(Target="os", Vulnerabilities=[
        dict(VulnerabilityID=ID, PkgName="lib", InstalledVersion="1", Severity="LOW")])
    save(path, data)
    assert policy.report(evidence, [], NOW)
    result = policy.read(evidence / "report.json")
    assert result["blocked"] == 1 and result["new"] == [ID] and result["resolved"] == []


@pytest.mark.parametrize("filename,value", [
    ("grype-status.json", dict(valid=True, built="2026-10-01T00:00:00Z")),
    ("trivy-db.json", dict(Version=2, UpdatedAt="2027-10-01T00:00:00Z")),
    ("kev.json", dict(vulnerabilities=[], count=0)),
    ("kev.json", dict(vulnerabilities=[dict(cveID=ID)], count=1, dateReleased="2026-10-01T00:00:00Z")),
    ("after/index.json", {}), ("after/arm64.manifest.json", {}), ("after/amd64.cdx.json", dict(components=[])),
])
def test_incomplete_reports_are_errors(evidence, filename, value):
    save(evidence / filename, value)
    with pytest.raises(ValueError):
        policy.report(evidence, [], NOW)
    assert not (evidence / "report.json").exists()


def test_cannot_reuse_the_wrong_grype_results(evidence):
    path = evidence / "after/arm64.grype.json"
    path.write_bytes((evidence / "after/amd64.grype.json").read_bytes())
    with pytest.raises(ValueError, match="arm64"):
        policy.report(evidence, [], NOW)
