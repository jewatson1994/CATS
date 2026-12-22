"""Bounded scanner identity preservation; never infer applicability equivalence."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qs, urlsplit

IDENTITY_LIMITS = {
    "architecture": 120, "component_id": 1500, "distro_id": 120, "distro_version": 200,
    "distro_codename": 120, "distro_cpe": 700, "distro_variant": 200,
    "package_origin": 300, "source_package": 300, "source_version": 200,
    "source_rpm": 700, "package_vendor": 300, "package_epoch": 80,
    "package_release": 200, "package_modularity": 300,
    "package_metadata_type": 120, "package_found_by": 200,
    "package_db_path": 1000, "package_db_name": 300, "package_db_version": 200,
    "package_nevra": 1000, "package_metadata": 8192,
    "scanner_name": 80, "scanner_version": 120, "scanner_schema_version": 80,
    "scanner_timestamp": 120,
    "scanner_source_type": 80, "scanner_source_name": 1000,
    "image_id": 180, "image_manifest_digest": 180,
    "image_architecture": 120, "image_os": 120,
}
BINDING_LIMITS = {
    "sbom_digest": 80, "sbom_format": 80, "sbom_artifact": 65536,
    "sbom_descriptor": 2048, "sbom_distro": 2048, "sbom_source": 4096,
    "image_platform": 180,
}
PROPERTY_PREFIX = "cats:identity:"
COMMENT_PREFIX = "CATS identity: "
# Keep actual field presence, empty strings and nulls in the original projection.
# Flat display fields alone cannot establish source-package equivalence.
PACKAGE_METADATA_FIELDS = frozenset((
    "package", "name", "version", "architecture", "source", "sourceVersion", "sourceRpm",
    "originPackage", "vendor", "modularityLabel", "epoch", "release",
))


def scalar(value):
    return str(value).strip() if isinstance(value, (str, int, float)) else ""


def bounded(fields):
    return {key: scalar(value) for key, value in fields.items()
            if key in IDENTITY_LIMITS and scalar(value)
            and len(scalar(value)) <= IDENTITY_LIMITS[key]}


def saved_identity(value):
    result = {}
    for item in value.get("properties") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            if item["name"].startswith(PROPERTY_PREFIX):
                result[item["name"][len(PROPERTY_PREFIX):]] = item.get("value")
    for line in scalar(value.get("comment") or value.get("documentComment")).splitlines():
        if line.startswith(COMMENT_PREFIX):
            try:
                parsed = json.loads(line[len(COMMENT_PREFIX):])
                if isinstance(parsed, dict):
                    result.update(parsed)
            except (ValueError, TypeError):
                pass
    return bounded(result)


def package_purl(artifact):
    candidates = [artifact.get("purl")]
    for item in artifact.get("externalRefs") or []:
        if isinstance(item, dict) and item.get("referenceType") == "purl":
            candidates.append(item.get("referenceLocator"))
    values = set(value for value in candidates if isinstance(value, str) and value)
    # Ambiguous or oversized identifiers must not be truncated into another identity.
    return next(iter(values)) if len(values) == 1 and len(next(iter(values))) <= 1500 else ""


def primary_database_path(artifact):
    locations = artifact.get("locations")
    paths = set()
    for location in locations if isinstance(locations, list) else []:
        if not isinstance(location, dict):
            continue
        annotations = location.get("annotations")
        if isinstance(annotations, dict) and annotations.get("evidence") == "primary":
            value = location.get("path") or location.get("accessPath")
            if isinstance(value, str) and value:
                paths.add(value)
    return next(iter(paths)) if len(paths) == 1 else ""


def rpm_nevra(artifact, metadata):
    # Descriptive composition of the observed binary record, never a source identity.
    if artifact.get("metadataType") != "rpm-db-entry":
        return ""
    parts = [metadata.get(key) for key in ("name", "version", "release", "architecture")]
    if not all(isinstance(part, str) and part for part in parts):
        return ""
    epoch = metadata.get("epoch")
    if epoch is not None and (isinstance(epoch, bool) or not re.fullmatch(r"[0-9]+", str(epoch))):
        return ""
    name, version, release, architecture = parts
    prefix = str(epoch) + ":" if epoch is not None else ""
    return f"{name}-{prefix}{version}-{release}.{architecture}"


def package_identity(artifact):
    metadata = artifact.get("metadata") if isinstance(artifact.get("metadata"), dict) else {}
    result = saved_identity(artifact)
    original_metadata = {key: value for key, value in metadata.items() if key in PACKAGE_METADATA_FIELDS}
    result.update(bounded({
        "component_id": result.get("component_id") or artifact.get("id") or artifact.get("bom-ref") or artifact.get("SPDXID"),
        "architecture": metadata.get("architecture") or artifact.get("architecture"),
        "package_origin": metadata.get("originPackage"),
        "source_package": metadata.get("source"), "source_version": metadata.get("sourceVersion"),
        "source_rpm": metadata.get("sourceRpm"), "package_vendor": metadata.get("vendor"),
        "package_epoch": metadata.get("epoch"), "package_release": metadata.get("release"),
        "package_modularity": metadata.get("modularityLabel"),
        "package_metadata_type": artifact.get("metadataType"),
        "package_found_by": artifact.get("foundBy"),
        "package_db_path": primary_database_path(artifact),
        "package_db_name": metadata.get("package") or metadata.get("name"),
        "package_db_version": metadata.get("version"),
        "package_nevra": rpm_nevra(artifact, metadata),
        "package_metadata": json.dumps(original_metadata, sort_keys=True, separators=(",", ":")) if original_metadata else "",
    }))
    return result


def purl_fields(purl):
    # These are descriptive fields only. The evaluator validates the full PURL.
    if not isinstance(purl, str) or not re.match(r"^pkg:[a-z][a-z0-9.+-]*/", purl):
        return {}
    try:
        query = parse_qs(urlsplit(purl).query, keep_blank_values=True, max_num_fields=64)
    except ValueError:
        return {}
    fields = {"ecosystem": purl.split(":", 1)[1].split("/", 1)[0]}
    if len(query.get("arch", [])) == 1:
        fields["architecture"] = query["arch"][0]
    return fields


def document_identity(raw):
    result = saved_identity(raw)
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    result.update(saved_identity(metadata))
    distro = raw.get("distro") if isinstance(raw.get("distro"), dict) else {}
    source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
    image = source.get("metadata") if isinstance(source.get("metadata"), dict) else {}
    descriptor = raw.get("descriptor") if isinstance(raw.get("descriptor"), dict) else {}
    schema = raw.get("schema") if isinstance(raw.get("schema"), dict) else {}
    result.update(bounded({
        "distro_id": distro.get("id"), "distro_version": distro.get("versionID"),
        "distro_codename": distro.get("versionCodename"), "distro_cpe": distro.get("cpeName"),
        "distro_variant": distro.get("variantID") or distro.get("variant"),
        "scanner_source_type": source.get("type"), "scanner_source_name": source.get("name"),
        "image_id": image.get("imageID"), "image_manifest_digest": image.get("manifestDigest"),
        "image_architecture": image.get("architecture"), "image_os": image.get("os"),
        "scanner_name": descriptor.get("name"), "scanner_version": descriptor.get("version"),
        "scanner_schema_version": schema.get("version"), "scanner_timestamp": descriptor.get("timestamp"),
    }))
    return result


def identity_properties(fields):
    return [{"name": PROPERTY_PREFIX + key, "value": value} for key, value in bounded(fields).items()]


def identity_comment(fields):
    return COMMENT_PREFIX + json.dumps(bounded(fields), sort_keys=True, separators=(",", ":"))


DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
MANIFEST_TYPES = {'application/vnd.oci.image.manifest.v1+json',
                  'application/vnd.docker.distribution.manifest.v2+json'}
INDEX_TYPES = {'application/vnd.oci.image.index.v1+json',
               'application/vnd.docker.distribution.manifest.list.v2+json'}
MAX_INDEX_BYTES = 4 * 1024 * 1024


def _digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _platform(config):
    parts = [config.get('os'), config.get('architecture')]
    if config.get('variant'):
        parts.append(config['variant'])
    if any(not isinstance(v, str) or not re.fullmatch(r'[a-z0-9_.-]+', v) for v in parts):
        raise ValueError('Missing or invalid platform')
    return '/'.join(parts)


def image_identity(image, document, provenance=None):
    try:
        source = document.get('source', {})
        metadata = source.get('metadata', {})
        if source.get('type') == 'image' and metadata.get('manifest') and metadata.get('config'):
            raw = base64.b64decode(metadata['manifest'], validate=True)
            config_raw = base64.b64decode(metadata['config'], validate=True)
            manifest, config = json.loads(raw), json.loads(config_raw)
            digest = _digest(raw)
            media = manifest.get('mediaType')
            descriptor = manifest['config']
            if (digest != metadata.get('manifestDigest') or media != metadata.get('mediaType')
                    or descriptor.get('digest') != _digest(config_raw)
                    or descriptor.get('size') != len(config_raw)
                    or metadata.get('imageID') != _digest(config_raw)
                    or (metadata.get('os') and metadata['os'] != config.get('os'))
                    or (metadata.get('architecture') and metadata['architecture'] != config.get('architecture'))):
                raise ValueError('Contradictory native OCI evidence')
            platform = _platform(config)
        else:
            # Directory SBOMs use the exact image inspected before filesystem
            # materialization. Older Docker engines omit Descriptor: no guessing.
            if source.get('type') != 'directory' or not isinstance(provenance, dict):
                return None
            descriptor = provenance.get('descriptor') or {}
            digest, media = descriptor.get('digest'), descriptor.get('mediaType')
            if (not provenance.get('imageID') or not DIGEST.fullmatch(provenance['imageID'])
                    or not any(isinstance(r, str) and r.endswith('@' + str(digest))
                               for r in provenance.get('repoDigests', []))):
                return None
            platform = _platform(provenance)
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or media not in MANIFEST_TYPES:
            return None
        if '@' in image and image.rsplit('@', 1)[1] != digest:
            return None
        return {'image': image, 'digest': digest, 'platform': platform, 'media_type': media}
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def index_member(requested, raw_index, document):
    """Prove the native Syft manifest belongs to exactly this immutable index."""
    repository, _, pin = requested.partition('@')
    if not repository or len(raw_index) > MAX_INDEX_BYTES or _digest(raw_index) != pin:
        raise ValueError("Registry index differs from the requested digest")
    index = json.loads(raw_index)
    if (not isinstance(index, dict) or index.get('schemaVersion') != 2
            or index.get('mediaType') not in INDEX_TYPES or not isinstance(index.get('manifests'), list)):
        raise ValueError("Expected a Docker manifest list or OCI index")
    # Verify the native child manifest and config independently. A digest
    # mismatch alone is never sufficient to treat an input as an index.
    child = image_identity(repository, document)
    if not child:
        raise ValueError("Invalid acquired platform manifest or config")
    matches = [entry for entry in index['manifests']
               if isinstance(entry, dict) and entry.get('digest') == child['digest']]
    if len(matches) != 1:
        raise ValueError("Acquired manifest is not a unique member of the requested index")
    entry = matches[0]
    platform = entry.get('platform')
    manifest = base64.b64decode(document['source']['metadata']['manifest'], validate=True)
    if (entry.get('mediaType') != child['media_type'] or entry.get('size') != len(manifest)
            or not isinstance(platform, dict)):
        raise ValueError("Index descriptor differs from the acquired manifest")
    declared = _platform(platform).split('/')
    actual = child['platform'].split('/')
    if ('unknown' in declared[:2] or declared[:2] != actual[:2]
            or (len(declared) == len(actual) == 3 and declared[2] != actual[2])):
        raise ValueError("Index platform differs from the acquired config")
    return {**child, 'image': repository + '@' + child['digest'],
            'requested_reference': requested, 'index_digest': pin}


def record_index_member(sbom_path, requested, index_path):
    path = Path(sbom_path)
    with Path(index_path).open('rb') as stream:
        raw = stream.read(MAX_INDEX_BYTES + 1)
    identity = index_member(requested, raw, json.loads(path.read_bytes()))
    # Keep the original index bytes for independent verification. All scanner
    # consumers use the selected manifest, never the unscanned sibling images.
    path.with_suffix('.index').write_bytes(raw)
    for suffix in ('.image', '.digest'):
        path.with_suffix(suffix).write_text(identity['image'] + '\n', encoding='utf-8')
    print(f"Verified {requested} -> {identity['platform']} {identity['image']}")


def inventory_identity(mapping):
    image = mapping.read_text(encoding='utf-8').strip()
    document = json.loads(mapping.with_suffix('.json').read_bytes())
    index_path = mapping.with_suffix('.index')
    if index_path.is_file():
        with index_path.open('rb') as stream:
            raw = stream.read(MAX_INDEX_BYTES + 1)
        requested = image.partition('@')[0] + '@' + _digest(raw)
        identity = index_member(requested, raw, document)
        if identity['image'] != image:
            raise ValueError("Selected platform image differs from the acquired manifest")
        return identity
    provenance_path = mapping.with_suffix('.provenance')
    provenance = json.loads(provenance_path.read_bytes()) if provenance_path.exists() else None
    return image_identity(image, document, provenance)


def bounded_json(value, limit):
    """Retain an original structured value in full or omit it; never truncate."""
    if not isinstance(value, dict):
        return ""
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return encoded if len(encoded.encode("utf-8")) <= limit else ""


def artifact_projection(artifact):
    """Keep installed-package evidence, including missing/null field distinctions."""
    if not isinstance(artifact, dict):
        return ""
    keys = ("id", "bom-ref", "SPDXID", "name", "version", "versionInfo", "purl", "type",
            "language", "metadataType", "foundBy", "locations", "upstreams", "cpes", "externalRefs")
    result = {key: artifact[key] for key in keys if key in artifact}
    if "metadata" in artifact:
        metadata = artifact["metadata"]
        result["metadata"] = ({key: value for key, value in metadata.items() if key in PACKAGE_METADATA_FIELDS}
                              if isinstance(metadata, dict) else metadata)
    return bounded_json(result, BINDING_LIMITS["sbom_artifact"])


def source_projection(source):
    if not isinstance(source, dict):
        return None
    fields = ("userInput", "imageID", "manifestDigest", "repoDigests", "architecture", "os", "variant",
              "labels", "annotations")
    result = {key: source[key] for key in ("type", "name") if key in source}
    for key in ("target", "metadata"):
        if key in source:
            value = source[key]
            result[key] = ({field: value[field] for field in fields if field in value}
                           if isinstance(value, dict) else value)
    return result


def document_binding(raw_bytes, document, image, provenance=None):
    """Bind retained observations to these bytes and independently verified OCI identity."""
    if not isinstance(document, dict):
        return {}
    if isinstance(document.get("artifacts"), list):
        format_name = "syft-json"
    elif isinstance(document.get("components"), list):
        format_name = "cyclonedx-json"
    elif isinstance(document.get("packages"), list):
        format_name = "spdx-json"
    else:
        return {}
    result = {"sbom_digest": _digest(raw_bytes), "sbom_format": format_name}
    descriptor = document.get("descriptor")
    if isinstance(descriptor, dict):
        descriptor = {key: descriptor[key] for key in ("name", "version", "timestamp") if key in descriptor}
    values = {"sbom_descriptor": descriptor, "sbom_distro": document.get("distro"),
              "sbom_source": source_projection(document.get("source"))}
    for key, value in values.items():
        serialized = bounded_json(value, BINDING_LIMITS[key])
        if serialized:
            result[key] = serialized
    verified = image_identity(image, document, provenance)
    if verified:
        result.update(image_digest=verified["digest"], image_manifest_digest=verified["digest"],
                      image_platform=verified["platform"])
    return result


def binding_from_files(sbom_path, image, provenance_path=None, scan_binding_path=None, report_path=None):
    try:
        raw_bytes = Path(sbom_path).read_bytes()
        document = json.loads(raw_bytes)
        provenance = None
        if provenance_path and Path(provenance_path).is_file():
            provenance = json.loads(Path(provenance_path).read_bytes())
        binding = document_binding(raw_bytes, document, image, provenance)
        if scan_binding_path is not None:
            recorded = json.loads(Path(scan_binding_path).read_bytes())
            if (not isinstance(recorded, dict) or not report_path
                    or recorded.get("scanner_report_digest") != _digest(Path(report_path).read_bytes())
                    or recorded.get("image") != image
                    or any(recorded.get(key) != binding.get(key) for key in
                           ("sbom_digest", "sbom_format", "image_digest", "image_manifest_digest", "image_platform"))):
                return {}
        return binding
    except (OSError, ValueError, UnicodeError):
        return {}


if __name__ == "__main__":
    if sys.argv[1] == "--verify-index":
        try:
            record_index_member(*sys.argv[2:])
        except (ValueError, OSError) as exc:
            sys.exit(f"Image index verification failed: {exc}")
    else:
        print(json.dumps(binding_from_files(*sys.argv[1:]), separators=(",", ":")))
