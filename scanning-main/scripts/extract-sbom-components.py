#!/usr/bin/env python3
"""Retain bounded, evidence-backed software identity from Syft/CDX/SPDX SBOMs."""

import json
from pathlib import Path
import sys

from sbom_identity import (BINDING_LIMITS, IDENTITY_LIMITS, artifact_projection, document_binding,
                           document_identity, package_identity, package_purl, purl_fields)


LIMITS = {"name": 300, "version": 200, "ecosystem": 80, "purl": 1500,
          "image": 1000, "cpe": 700, "supplier": 300, "author": 300,
          "architecture": 120, "hashes": 1000, "copyright": 500,
          "license_declared": 500, "license_detected": 500,
          "license_expression": 500, "license_source": 120,
          "location": 1000, "sbom": 300, "image_digest": 180,
          "dependency_parents": 1000, "dependency_children": 1000, **IDENTITY_LIMITS, **BINDING_LIMITS}


def text(value):
    return str(value).strip() if isinstance(value, (str, int, float)) else ""


def license_text(items):
    if isinstance(items, str):
        return items
    values = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, dict):
            value = item.get("license") or item.get("spdxExpression") or item.get("expression") or item.get("value")
            if isinstance(value, dict):
                value = value.get("id") or value.get("name")
            if value:
                values.append(str(value))
    return "; ".join(dict.fromkeys(values))


def normalize(artifact, image, digest, sbom_name, source, graph=None, image_identity=None):
    if not isinstance(artifact, dict):
        return None
    name = artifact.get("name") or artifact.get("PackageName")
    if not name:
        return None
    metadata = artifact.get("metadata") if isinstance(artifact.get("metadata"), dict) else {}
    supplier = artifact.get("supplier") or ""
    if isinstance(supplier, dict):
        supplier = supplier.get("name") or ""
    cpe = artifact.get("cpe") or ""
    for item in artifact.get("cpes") or artifact.get("externalRefs") or []:
        candidate = item if isinstance(item, str) else item.get("referenceLocator", "") if isinstance(item, dict) else ""
        if not cpe and str(candidate).startswith("cpe:"):
            cpe = candidate
    hashes = artifact.get("hashes") or artifact.get("checksums") or []
    hash_text = "; ".join(f"{item.get('alg') or item.get('algorithm')}:{item.get('content') or item.get('checksumValue')}"
                          for item in hashes[:8] if isinstance(item, dict)
                          and (item.get("alg") or item.get("algorithm")) and (item.get("content") or item.get("checksumValue")))
    licenses = artifact.get("licenses") or []
    declared = artifact.get("licenseDeclared") or license_text(licenses)
    detected = ""
    if source == "Syft" and isinstance(licenses, list):
        declared_items = [item.get("spdxExpression") or item.get("value") for item in licenses
                          if isinstance(item, dict) and item.get("type") == "declared"]
        detected_items = [item.get("spdxExpression") or item.get("value") for item in licenses
                          if isinstance(item, dict) and item.get("type") == "concluded"]
        declared = "; ".join(dict.fromkeys(filter(None, declared_items))) or declared
        detected = "; ".join(dict.fromkeys(filter(None, detected_items)))
    expression = artifact.get("licenseExpression") or artifact.get("licenseConcluded") or ""
    locations = artifact.get("locations") or []
    location = locations[0].get("path") if locations and isinstance(locations[0], dict) else ""
    reference = artifact.get("bom-ref") or artifact.get("SPDXID") or artifact.get("id")
    parents, children = (graph or {}).get(reference, ((), ()))
    purl = package_purl(artifact)
    described = purl_fields(purl)
    fields = {"name": name, "version": artifact.get("version") or artifact.get("versionInfo"),
              "ecosystem": described.get("ecosystem") or artifact.get("type") or artifact.get("primaryPackagePurpose"),
              "purl": purl, "image": image, "image_digest": digest,
              "cpe": cpe, "supplier": supplier, "author": artifact.get("author") or artifact.get("originator"),
              "architecture": metadata.get("architecture") or artifact.get("architecture") or described.get("architecture"),
              "hashes": hash_text, "copyright": artifact.get("copyright") or artifact.get("copyrightText"),
              "license_declared": declared, "license_detected": detected, "license_expression": expression,
              "license_source": source if declared or detected or expression else "",
              "location": location, "sbom": sbom_name,
              "dependency_parents": "; ".join(parents[:12]),
              "dependency_children": "; ".join(children[:12])}
    fields.update(image_identity or {})
    fields.update(package_identity(artifact))
    fields["sbom_artifact"] = artifact_projection(artifact)
    # Omit oversized identity values rather than alter them by truncation.
    result = {key: text(value) for key, value in fields.items()
              if key != "purl" and text(value) and len(text(value)) <= LIMITS[key]}
    if purl:
        result["purl"] = purl
    return result


def main(root: Path, output: Path, images_only=False) -> None:
    components = []
    images = []
    for path in sorted(root.glob("*.json")):
        image_path = path.with_suffix(".image")
        if not image_path.is_file():
            continue
        image = image_path.read_text(encoding="utf-8").strip()
        if not image or len(image) > LIMITS["image"]:
            continue
        digest_path = path.with_suffix(".digest")
        digest = digest_path.read_text(encoding="utf-8").strip() if digest_path.is_file() else ""
        if len(digest) > LIMITS["image_digest"]:
            digest = ""
        try:
            raw_bytes = path.read_bytes()
            sbom = json.loads(raw_bytes)
            if not isinstance(sbom, dict):
                continue
            if isinstance(sbom.get("artifacts"), list):
                artifacts, source = sbom["artifacts"], "Syft"
            elif isinstance(sbom.get("components"), list):
                artifacts, source = sbom["components"], "CycloneDX"
            elif isinstance(sbom.get("packages"), list):
                artifacts, source = sbom["packages"], "SPDX"
            else:
                continue
            if images_only:
                images.append(image)
                continue
            edges = []
            if source == "CycloneDX":
                for relation in sbom.get("dependencies") or []:
                    if isinstance(relation, dict) and isinstance(relation.get("ref"), str):
                        edges.extend((relation["ref"], child) for child in relation.get("dependsOn") or []
                                     if isinstance(child, str))
            elif source == "SPDX":
                for relation in sbom.get("relationships") or []:
                    if not isinstance(relation, dict):
                        continue
                    kind = relation.get("relationshipType")
                    source_ref, target_ref = relation.get("spdxElementId"), relation.get("relatedSpdxElement")
                    if isinstance(source_ref, str) and isinstance(target_ref, str):
                        if kind == "DEPENDS_ON":
                            edges.append((source_ref, target_ref))
                        elif kind == "DEPENDENCY_OF":
                            edges.append((target_ref, source_ref))
            graph = {}
            for parent, child in edges[:100000]:
                graph.setdefault(parent, [[], []])[1].append(child)
                graph.setdefault(child, [[], []])[0].append(parent)
            image_identity = document_identity(sbom)
            provenance = None
            provenance_path = path.with_suffix(".provenance")
            if provenance_path.is_file():
                try:
                    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
                    if isinstance(provenance, dict):
                        image_identity.update(document_identity({"source": {"metadata": provenance}}))
                except (OSError, ValueError, UnicodeError):
                    pass
            image_identity.update(document_binding(raw_bytes, sbom, image, provenance))
            images.append(image)
            for artifact in artifacts:
                if len(components) >= 50000:
                    break
                row = normalize(artifact, image, digest, path.name, source, graph, image_identity)
                if row:
                    components.append(row)
        except (OSError, ValueError, UnicodeError):
            continue
    if images_only:
        print(json.dumps(sorted(set(images))))
    else:
        output.write_text(json.dumps({"components": components, "images": sorted(set(images))}), encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), "--images-only" in sys.argv[3:])
