import base64
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import pytest


SCRIPTS = Path(__file__).parents[1] / "scripts"
spec = importlib.util.spec_from_file_location("binding_identity", SCRIPTS / "sbom_identity.py")
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)


def native():
    config = json.dumps({"os": "linux", "architecture": "arm64", "variant": "v8"}).encode()
    manifest = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"digest": identity._digest(config), "size": len(config)}}).encode()
    digest = identity._digest(manifest)
    artifact = {"id": "syft-original-id", "name": "libexample", "version": "1", "type": "deb",
                "purl": "pkg:deb/ubuntu/libexample@1?arch=arm64", "metadataType": "dpkg-db-entry",
                "metadata": {"package": "libexample", "version": "1", "source": "source", "sourceVersion": None},
                "locations": [{"path": "/var/lib/dpkg/status", "annotations": {"evidence": "primary"}}]}
    return {"artifacts": [artifact], "distro": {"id": "ubuntu", "versionID": "22.04"},
        "descriptor": {"name": "syft", "version": "1.31.0"},
        "source": {"type": "image", "metadata": {"manifest": base64.b64encode(manifest).decode(),
            "config": base64.b64encode(config).decode(), "manifestDigest": digest,
            "mediaType": "application/vnd.oci.image.manifest.v1+json", "imageID": identity._digest(config),
            "os": "linux", "architecture": "arm64"}}}, digest


def index_for(document):
    metadata = document["source"]["metadata"]
    return {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{"mediaType": metadata["mediaType"], "digest": metadata["manifestDigest"],
                           "size": len(base64.b64decode(metadata["manifest"])),
                           "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}}]}


@pytest.mark.parametrize("media", sorted(identity.INDEX_TYPES))
def test_index_pin_retains_original_bytes_and_only_binds_the_scanned_child(tmp_path, media):
    document, digest = native()
    index = index_for(document)
    index["mediaType"] = media
    index["manifests"].append({"digest": "sha256:" + "c" * 64, "platform": {"architecture": "amd64"}})
    raw = json.dumps(index, indent=2).encode()
    requested = "registry:5000/team/image@" + identity._digest(raw)
    child = "registry:5000/team/image@" + digest
    sbom = tmp_path / "one.json"
    sbom.write_text(json.dumps(document))
    path = tmp_path / "raw-index"
    path.write_bytes(raw)
    assert identity.image_identity(requested, document) is None
    identity.record_index_member(sbom, requested, path)
    assert sbom.with_suffix(".index").read_bytes() == raw
    assert sbom.with_suffix(".digest").read_text().strip() == child
    assert sbom.with_suffix(".image").read_text().strip() == child
    assert identity.inventory_identity(sbom.with_suffix(".image")) == {
        **identity.image_identity(child, document), "index_digest": identity._digest(raw),
        "requested_reference": requested}
    assert identity.binding_from_files(sbom, child)["image_digest"] == digest
    assert "image_digest" not in identity.binding_from_files(sbom, requested)
    with pytest.raises(ValueError, match="requested digest"):
        identity.index_member(requested, raw + b"\n", document)
    sbom.with_suffix(".image").write_text(requested)
    with pytest.raises(ValueError, match="Selected platform"):
        identity.inventory_identity(sbom.with_suffix(".image"))


@pytest.mark.parametrize("invalid", ["digest", "mediaType", "size", "os", "architecture", "variant",
                                     "duplicate", "missing", "config", "type", "schema"])
def test_rejects_unproven_platform_even_with_matching_index_digest(invalid):
    document, _ = native()
    index = index_for(document)
    entry = index["manifests"][0]
    if invalid in ("os", "architecture", "variant"):
        entry["platform"][invalid] = "different"
    elif invalid == "duplicate":
        index["manifests"].append(entry)
    elif invalid == "missing":
        del entry["platform"]
    elif invalid == "config":
        document["source"]["metadata"]["config"] = "e30="
    elif invalid == "type":
        index["mediaType"] = entry["mediaType"]
    elif invalid == "schema":
        index["schemaVersion"] = 1
    else:
        entry[invalid] = "different"
    raw = json.dumps(index).encode()
    with pytest.raises(ValueError):
        identity.index_member("example@" + identity._digest(raw), raw, document)


def test_document_binding_hashes_original_bytes_and_verified_platform():
    document, digest = native()
    raw = json.dumps(document, indent=2).encode()
    result = identity.document_binding(raw, document, "example:tag")
    assert result["sbom_digest"] == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert result["sbom_format"] == "syft-json"
    assert result["image_digest"] == result["image_manifest_digest"] == digest
    assert result["image_platform"] == "linux/arm64/v8"
    assert json.loads(result["sbom_distro"]) == document["distro"]
    assert json.loads(result["sbom_descriptor"]) == document["descriptor"]
    source = json.loads(result["sbom_source"])
    assert source["metadata"]["manifestDigest"] == digest
    assert "manifest" not in source["metadata"] and "config" not in source["metadata"]
    assert identity.document_binding(raw + b"\n", document, "example:tag")["sbom_digest"] != result["sbom_digest"]
    for image, contradictory in (("example@sha256:" + "f" * 64, document), ("example:tag", deepcopy(document))):
        if image == "example:tag":
            contradictory["source"]["metadata"]["architecture"] = "amd64"
        rejected = identity.document_binding(json.dumps(contradictory).encode(), contradictory, image)
        assert not {"image_digest", "image_manifest_digest", "image_platform"} & rejected.keys()


def test_artifact_projection_keeps_original_presence_and_rejects_overflow():
    document, _ = native()
    artifact = document["artifacts"][0]
    projection = json.loads(identity.artifact_projection(artifact))
    assert projection == artifact
    del artifact["metadata"]["sourceVersion"]
    assert "sourceVersion" not in json.loads(identity.artifact_projection(artifact))["metadata"]
    artifact["metadata"]["sourceVersion"] = ""
    assert json.loads(identity.artifact_projection(artifact))["metadata"]["sourceVersion"] == ""
    artifact["locations"][0]["path"] = "x" * 65536
    assert identity.artifact_projection(artifact) == ""
    artifact = {"id": "x", "metadata": None}
    assert json.loads(identity.artifact_projection(artifact)) == artifact


def test_extractor_and_report_binding_share_exact_inventory_identity(tmp_path):
    document, digest = native()
    document["artifacts"].append({**document["artifacts"][0], "id": "second-occurrence"})
    sboms = tmp_path / "sboms"
    sboms.mkdir()
    path = sboms / "one.json"
    raw = json.dumps(document, indent=2).encode()
    path.write_bytes(raw)
    (sboms / "one.image").write_text("example:tag")
    (sboms / "one.digest").write_text("example@sha256:" + "f" * 64)
    output = tmp_path / "components.json"
    subprocess.run([sys.executable, str(SCRIPTS / "extract-sbom-components.py"), str(sboms), str(output)], check=True)
    rows = json.loads(output.read_text())["components"]
    binding = json.loads(subprocess.check_output([sys.executable, str(SCRIPTS / "sbom_identity.py"), str(path), "example:tag"], text=True))
    assert len(rows) == 2 and rows[0]["purl"] == rows[1]["purl"]
    assert {row["component_id"] for row in rows} == {"syft-original-id", "second-occurrence"}
    for row in rows:
        for key in ("sbom_digest", "sbom_format", "image_manifest_digest", "image_digest", "image_platform",
                    "sbom_descriptor", "sbom_source", "sbom_distro"):
            assert row[key] == binding[key]
        assert row["image_digest"] == digest
        assert json.loads(row["sbom_artifact"])["id"] == row["component_id"]


def test_unverified_format_identity_does_not_invent_image_platform():
    for field, format_name in (("components", "cyclonedx-json"), ("packages", "spdx-json")):
        document = {field: [{"name": "libexample", "purl": "pkg:deb/ubuntu/libexample@1?arch=arm64"}]}
        binding = identity.document_binding(json.dumps(document).encode(), document, "example@sha256:" + "f" * 64)
        assert binding["sbom_format"] == format_name
        assert not {"image_digest", "image_manifest_digest", "image_platform"} & binding.keys()


def test_scanner_snapshot_binds_consumed_bytes_and_rejects_replacement(tmp_path, monkeypatch):
    sys.path.insert(0, str(SCRIPTS))
    scanner_spec = importlib.util.spec_from_file_location("scan_sbom", SCRIPTS / "scan-sbom.py")
    scanner = importlib.util.module_from_spec(scanner_spec)
    scanner_spec.loader.exec_module(scanner)
    document, digest = native()
    raw = json.dumps(document).encode()
    sbom, report = tmp_path / "image.json", tmp_path / "result.json"
    sbom.write_bytes(raw)
    sbom.with_suffix(".image").write_text("example:tag")
    from app import scanner_actions
    database = tmp_path / "db"
    database.mkdir()
    (database / "vulnerability.db").write_bytes(b"retained")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(database))
    def run(tool, command, cwd, **options):
        snapshot = cwd / "inventory.json"
        assert snapshot.read_bytes() == raw
        assert snapshot != sbom
        sbom.write_bytes(raw + b"\n")
        return {"stdout": '{"matches": []}', "version": "test"}
    monkeypatch.setattr(scanner_actions, "offline_runner", run)
    assert scanner.scan(sbom, report) == 0
    binding_path = report.with_suffix(".binding")
    recorded = json.loads(binding_path.read_text())
    assert recorded["sbom_digest"] == identity._digest(raw)
    assert recorded["scanner_report_digest"] == identity._digest(report.read_bytes())
    assert identity.binding_from_files(sbom, "example:tag", None, binding_path, report) == {}
    sbom.write_bytes(raw)
    assert identity.binding_from_files(sbom, "example:tag", None, binding_path, report)["image_digest"] == digest
    assert identity.binding_from_files(sbom, "another:tag", None, binding_path, report) == {}
    report.write_text('{"matches": [{"artifact": {"id": "replacement"}}]}')
    assert identity.binding_from_files(sbom, "example:tag", None, binding_path, report) == {}
    assert identity.binding_from_files(sbom, "example:tag", None, tmp_path / "missing.binding", report) == {}


def test_failed_scanner_discards_previous_binding(tmp_path, monkeypatch):
    sys.path.insert(0, str(SCRIPTS))
    scanner_spec = importlib.util.spec_from_file_location("failed_scan_sbom", SCRIPTS / "scan-sbom.py")
    scanner = importlib.util.module_from_spec(scanner_spec)
    scanner_spec.loader.exec_module(scanner)
    sbom, report = tmp_path / "image.json", tmp_path / "result.json"
    sbom.write_text('{"artifacts": []}')
    report.with_suffix(".binding").write_text('{"stale": true}')
    from app import scanner_actions
    database = tmp_path / "db"
    database.mkdir()
    (database / "vulnerability.db").write_bytes(b"retained")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(database))
    def run(*args, **kwargs):
        raise scanner_actions.RendererError("Scanner failed")
    monkeypatch.setattr(scanner_actions, "offline_runner", run)
    assert scanner.scan(sbom, report) == 2
    assert not report.exists() and not report.with_suffix(".binding").exists()
